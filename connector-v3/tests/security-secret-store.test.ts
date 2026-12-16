import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";

import { StateDb } from "../src/storage/state-db.js";
import {
  MacKeychainBackend,
  MemorySecretBackend,
  SecretStore,
  SecretToolBackend,
  resetDefaultSecretStore,
  resolveDefaultBackend,
  type SecretBackend,
  type SecretCommandResult,
  type SecretCommandRunner,
} from "../src/storage/secret-store.js";
import {
  buildProfileSecretRef,
  profileSecretPrefix,
  PROFILE_SECRET_FIELDS,
  type ProfileSecretRefs,
} from "../src/storage/profile-secrets.js";

// ---------------------------------------------------------------------------
// M19 — long-lived credentials (device secret, E2E private key, OAuth tokens) must live in the OS credential
// store, not in plaintext SQLite. Everything below injects a fake backend, so no test touches a real keychain.
// ---------------------------------------------------------------------------

const PROFILE_ID = "prof-m19";
const SERVER = "https://connector.test";
const USER_ID = "usr_m19";

const ACCESS_TOKEN = "aart_access_2f8c1d7e4b";
const REFRESH_TOKEN = "aart_refresh_9a3e5b1c6d";
const DEVICE_SECRET = "aadev_device_51c9ef02ab";
const E2E_PRIVATE_KEY = "e2epriv_key_7b4d2a91cc";
/** JWT-shaped access token: the `eyJ` prefix is what a naive "tokens are JWTs" assumption would leave behind. */
const JWT_ACCESS_TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c3JfbTE5In0.c2lnbmF0dXJlLW0xOQ";

const SECRET_MARKERS = [
  ACCESS_TOKEN,
  REFRESH_TOKEN,
  DEVICE_SECRET,
  E2E_PRIVATE_KEY,
  JWT_ACCESS_TOKEN,
  "aadev_",
  "e2epriv_",
  "aart_",
  "eyJ",
];

function makeTempDir(t: test.TestContext): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), "aa-connector-v3-m19-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/** Concatenation of `state.db`, `-wal` and `-shm`: a secret in any of them is a secret on disk. */
function stateDbBytes(dir: string): Buffer {
  const parts: Buffer[] = [];
  for (const suffix of ["", "-wal", "-shm"]) {
    const file = path.join(dir, `state.db${suffix}`);
    if (existsSync(file)) parts.push(readFileSync(file));
  }
  return Buffer.concat(parts);
}

/** Which secret-looking markers still appear as raw bytes in the database and its WAL/SHM sidecars. */
function secretBytesPresent(dir: string): string[] {
  const bytes = stateDbBytes(dir);
  return SECRET_MARKERS.filter((marker) => bytes.includes(Buffer.from(marker, "utf8")));
}

function rawProfileRow(dir: string, profileId = PROFILE_ID): {
  auth_json: string | null;
  binding_json: string | null;
  secret_refs_json: string | null;
} {
  const db = new DatabaseSync(path.join(dir, "state.db"));
  try {
    const row = db
      .prepare("SELECT auth_json, binding_json, secret_refs_json FROM profiles WHERE profile_id = ?")
      .get(profileId) as
      | { auth_json: string | null; binding_json: string | null; secret_refs_json: string | null }
      | undefined;
    return row ?? { auth_json: null, binding_json: null, secret_refs_json: null };
  } finally {
    db.close();
  }
}

function parsedRefs(dir: string): ProfileSecretRefs {
  const raw = rawProfileRow(dir).secret_refs_json;
  return raw ? (JSON.parse(raw) as ProfileSecretRefs) : {};
}

function workingStore(warnings: string[] = []): { store: SecretStore; backend: MemorySecretBackend } {
  const backend = new MemorySecretBackend();
  const store = new SecretStore({ backend, cacheTtlMs: 0, warn: (message) => warnings.push(message) });
  return { store, backend };
}

/** The pre-M19 layout: no credential store at all, everything inline in the JSON columns. */
function plaintextStore(warnings: string[] = []): SecretStore {
  return new SecretStore({ backend: null, warn: (message) => warnings.push(message) });
}

function writeProfile(db: StateDb, accessToken = ACCESS_TOKEN, refreshToken = REFRESH_TOKEN): void {
  db.upsertProfileAuth(PROFILE_ID, SERVER, USER_ID, {
    accessToken,
    refreshToken,
    accessLevel: "full",
    expiresAt: "2026-12-16T00:00:00.000Z",
    user: { id: USER_ID, email: "alice@example.test", name: "Alice" },
  });
  db.upsertProfileBinding(PROFILE_ID, SERVER, USER_ID, {
    enrollOnline: true,
    mode: "encrypted",
    deviceId: "dev-m19",
    deviceSecret: DEVICE_SECRET,
    e2ePublicKey: "e2epub_public_material",
    e2ePrivateKey: E2E_PRIVATE_KEY,
    allowMcp: false,
    allowLocalMcp: false,
    allowCloudMcp: false,
    deviceName: "Alice Mac",
  });
}

function assertProfileRoundTrip(db: StateDb, accessToken = ACCESS_TOKEN): void {
  const profile = db.getProfile(PROFILE_ID);
  assert.ok(profile, "profile should exist");
  assert.equal(profile.auth?.accessToken, accessToken, "access token round-trips");
  assert.equal(profile.auth?.refreshToken, REFRESH_TOKEN, "refresh token round-trips");
  assert.equal(profile.auth?.accessLevel, "full");
  assert.equal(profile.auth?.user.email, "alice@example.test");
  assert.equal(profile.binding?.deviceSecret, DEVICE_SECRET, "device secret round-trips");
  assert.equal(profile.binding?.e2ePrivateKey, E2E_PRIVATE_KEY, "E2E private key round-trips");
  assert.equal(profile.binding?.e2ePublicKey, "e2epub_public_material");
}

/**
 * Isolation guard: the suite must never run against the developer's real keychain/Secret Service. `yarn test`
 * loads `tests/secret-store-test-env.ts`, which selects the plaintext backend; every credential-store test here
 * injects its own fake instead.
 */
test("M19: connector test suite runs without a real OS credential store", () => {
  const backend = process.env.AA_CONNECTOR_SECRET_BACKEND;
  assert.ok(
    backend !== undefined && backend !== "auto",
    "run the suite via `yarn test` (AA_CONNECTOR_SECRET_BACKEND must be pinned so tests cannot touch a real keychain)",
  );
});

test("M19: state.db carries no plaintext OAuth token, device secret, or E2E private key", (t) => {
  const dir = makeTempDir(t);
  const { store, backend } = workingStore();
  const db = new StateDb(dir, { secretStore: store, onWarn: () => {} });
  t.after(() => db.close());

  writeProfile(db);
  assertProfileRoundTrip(db);

  // Scanned while the connection is still open: the WAL/SHM sidecars only exist in that state.
  assert.deepEqual(secretBytesPresent(dir), [], "no secret marker may appear in state.db, -wal, or -shm");

  const refs = parsedRefs(dir);
  assert.deepEqual(
    Object.keys(refs).sort(),
    [
      PROFILE_SECRET_FIELDS.accessToken,
      PROFILE_SECRET_FIELDS.refreshToken,
      PROFILE_SECRET_FIELDS.deviceSecret,
      PROFILE_SECRET_FIELDS.e2ePrivateKey,
    ].sort(),
    "every migrated field gets a reference",
  );
  assert.equal(backend.get(refs[PROFILE_SECRET_FIELDS.accessToken]!), ACCESS_TOKEN);
  assert.equal(backend.get(refs[PROFILE_SECRET_FIELDS.refreshToken]!), REFRESH_TOKEN);
  assert.equal(backend.get(refs[PROFILE_SECRET_FIELDS.deviceSecret]!), DEVICE_SECRET);
  assert.equal(backend.get(refs[PROFILE_SECRET_FIELDS.e2ePrivateKey]!), E2E_PRIVATE_KEY);

  // Non-secret material stays in SQLite on purpose: losing the profile would break the Connector, and the E2E
  // *public* key is not confidential.
  const row = rawProfileRow(dir);
  assert.match(row.binding_json ?? "", /"e2ePublicKey":"e2epub_public_material"/);
  assert.match(row.auth_json ?? "", /"accessLevel":"full"/);
  assert.match(row.auth_json ?? "", /alice@example\.test/);
  assert.equal((row.auth_json ?? "").includes("accessToken"), false, "auth_json must not keep the token key");
  assert.equal((row.binding_json ?? "").includes("deviceSecret"), false, "binding_json must not keep the secret");
  assert.equal(
    (row.binding_json ?? "").includes("e2ePrivateKey"),
    false,
    "binding_json must not keep the private key",
  );
});

test("M19: JWTs (eyJ…) are externalized too, not just prefixed opaque tokens", (t) => {
  const dir = makeTempDir(t);
  const { store } = workingStore();
  const db = new StateDb(dir, { secretStore: store, onWarn: () => {} });
  t.after(() => db.close());

  db.upsertProfileAuth(PROFILE_ID, SERVER, USER_ID, {
    accessToken: JWT_ACCESS_TOKEN,
    accessLevel: "device",
    user: { id: USER_ID },
  });
  const profile = db.getProfile(PROFILE_ID);
  assert.equal(profile?.auth?.accessToken, JWT_ACCESS_TOKEN);
  assert.equal(profile?.auth?.refreshToken, undefined, "device-level auth keeps no refresh token");
  assert.deepEqual(secretBytesPresent(dir), []);
  assert.equal(
    Object.prototype.hasOwnProperty.call(parsedRefs(dir), PROFILE_SECRET_FIELDS.refreshToken),
    false,
    "a missing refresh token must not produce a dangling reference",
  );
});

test("M19: pre-M19 plaintext rows migrate on first read and leave no secret bytes behind", (t) => {
  const dir = makeTempDir(t);

  // 1. Reproduce the shipped layout: secrets written inline, no credential store.
  const legacy = new StateDb(dir, { secretStore: plaintextStore(), onWarn: () => {} });
  writeProfile(legacy);
  legacy.close();
  const before = secretBytesPresent(dir);
  assert.ok(before.includes("aadev_") && before.includes("aart_"), "legacy database really is plaintext");

  // 2. Upgrade: the very first read moves them into the store.
  const { store, backend } = workingStore();
  const upgraded = new StateDb(dir, { secretStore: store, onWarn: () => {} });
  assertProfileRoundTrip(upgraded);
  assert.deepEqual(secretBytesPresent(dir), [], "migration must also scrub the WAL/SHM sidecars");

  const refs = parsedRefs(dir);
  assert.equal(backend.get(refs[PROFILE_SECRET_FIELDS.accessToken]!), ACCESS_TOKEN);
  assert.equal(backend.get(refs[PROFILE_SECRET_FIELDS.e2ePrivateKey]!), E2E_PRIVATE_KEY);
  upgraded.close();

  // 3. A later process (same store) reads it back without any plaintext.
  const reopened = new StateDb(dir, { secretStore: store, onWarn: () => {} });
  t.after(() => reopened.close());
  assertProfileRoundTrip(reopened);
  assert.deepEqual(secretBytesPresent(dir), []);
});

test("M19: hidden profiles are migrated by listProfiles too, not only by an explicit getProfile", (t) => {
  const dir = makeTempDir(t);
  const legacy = new StateDb(dir, { secretStore: plaintextStore(), onWarn: () => {} });
  writeProfile(legacy);
  legacy.close();

  const { store } = workingStore();
  const upgraded = new StateDb(dir, { secretStore: store, onWarn: () => {} });
  t.after(() => upgraded.close());
  const profiles = upgraded.listProfiles();
  const target = profiles.find((profile) => profile.profileId === PROFILE_ID);
  assert.ok(target, "profile is listed");
  assert.equal(target.auth?.accessToken, ACCESS_TOKEN);
  assert.deepEqual(secretBytesPresent(dir), []);
});

test("M19: without a credential store the Connector keeps the plaintext layout and only warns once", (t) => {
  const dir = makeTempDir(t);
  const warnings: string[] = [];
  const db = new StateDb(dir, {
    secretStore: plaintextStore(warnings),
    onWarn: (message) => warnings.push(message),
  });
  t.after(() => db.close());

  writeProfile(db);
  assertProfileRoundTrip(db);
  assertProfileRoundTrip(db);

  assert.equal(parsedRefs(dir) && Object.keys(parsedRefs(dir)).length, 0, "no references without a store");
  const unavailableWarnings = warnings.filter((message) => message.includes("no OS credential store available"));
  assert.equal(unavailableWarnings.length, 1, "the degradation warning is logged exactly once");

  // Documented degradation, not a regression: the values stay inline exactly like before M19.
  assert.ok(secretBytesPresent(dir).includes("aadev_"), "plaintext fallback keeps the old on-disk layout");
});

test("M19: a failing credential store keeps credentials in the database instead of losing them", (t) => {
  const dir = makeTempDir(t);
  const warnings: string[] = [];
  const failing: SecretBackend = {
    kind: "memory",
    isAvailable: () => true,
    get: () => {
      throw new Error("secret service unavailable");
    },
    set: () => {
      throw new Error("secret service unavailable");
    },
    delete: () => {
      throw new Error("secret service unavailable");
    },
  };
  const store = new SecretStore({ backend: failing, cacheTtlMs: 0, warn: (message) => warnings.push(message) });

  assert.doesNotThrow(() => {
    const db = new StateDb(dir, { secretStore: store, onWarn: (message) => warnings.push(message) });
    t.after(() => db.close());
    writeProfile(db);
    assertProfileRoundTrip(db);
    assert.equal(db.listProfiles().length, 1);
  }, "a broken credential store must never break startup or profile reads");

  assert.equal(parsedRefs(dir).constructor, Object, "no references are recorded");
  assert.equal(Object.keys(parsedRefs(dir)).length, 0, "no reference may point at a store that refused the write");
  assert.ok(
    warnings.some((message) => message.includes("keeping credentials in state.db")),
    `a degradation warning should name the fallback, got: ${JSON.stringify(warnings)}`,
  );
});

test("M19: a failure halfway through migration loses no credential", (t) => {
  const dir = makeTempDir(t);
  const inner = new MemorySecretBackend();
  let writes = 0;
  const flaky: SecretBackend = {
    kind: "memory",
    isAvailable: () => true,
    get: (ref) => inner.get(ref),
    set: (ref, value) => {
      writes += 1;
      if (writes > 2) throw new Error("vault full");
      inner.set(ref, value);
    },
    delete: (ref) => inner.delete(ref),
  };
  const warnings: string[] = [];
  const store = new SecretStore({ backend: flaky, cacheTtlMs: 0, warn: (message) => warnings.push(message) });
  const db = new StateDb(dir, { secretStore: store, onWarn: (message) => warnings.push(message) });
  t.after(() => db.close());

  writeProfile(db);

  // The OAuth tokens made it into the store; the binding values stayed inline. Both must still be readable.
  assertProfileRoundTrip(db);
  const refs = parsedRefs(dir);
  assert.equal(refs[PROFILE_SECRET_FIELDS.accessToken], buildProfileSecretRef(profileSecretPrefix(dir), PROFILE_ID, PROFILE_SECRET_FIELDS.accessToken));
  assert.equal(refs[PROFILE_SECRET_FIELDS.refreshToken] !== undefined, true);
  assert.equal(refs[PROFILE_SECRET_FIELDS.deviceSecret], undefined);
  assert.match(rawProfileRow(dir).binding_json ?? "", /aadev_device_51c9ef02ab/);

  // And a restart (same partially-migrated database) still returns everything.
  db.close();
  const reopened = new StateDb(dir, { secretStore: store, onWarn: () => {} });
  t.after(() => reopened.close());
  assertProfileRoundTrip(reopened);
});

test("M19: a lost store entry falls back to surviving plaintext and re-populates the store", (t) => {
  const dir = makeTempDir(t);
  const legacy = new StateDb(dir, { secretStore: plaintextStore(), onWarn: () => {} });
  writeProfile(legacy);
  legacy.close();

  // Simulate "migrated, then the keychain item disappeared" — reference present, value gone, plaintext intact.
  const prefixes = profileSecretPrefix(dir);
  const refs: ProfileSecretRefs = {
    [PROFILE_SECRET_FIELDS.accessToken]: buildProfileSecretRef(prefixes, PROFILE_ID, PROFILE_SECRET_FIELDS.accessToken),
    [PROFILE_SECRET_FIELDS.e2ePrivateKey]: buildProfileSecretRef(prefixes, PROFILE_ID, PROFILE_SECRET_FIELDS.e2ePrivateKey),
  };
  const raw = new DatabaseSync(path.join(dir, "state.db"));
  raw.prepare("UPDATE profiles SET secret_refs_json = ? WHERE profile_id = ?").run(JSON.stringify(refs), PROFILE_ID);
  raw.close();

  const { store, backend } = workingStore();
  const db = new StateDb(dir, { secretStore: store, onWarn: () => {} });
  t.after(() => db.close());

  assertProfileRoundTrip(db);
  assert.equal(backend.get(refs[PROFILE_SECRET_FIELDS.accessToken]!), ACCESS_TOKEN, "the store is repaired");
  assert.deepEqual(secretBytesPresent(dir), [], "the repaired row is stripped again");
});

test("M19: token rotation, logout, unbind, and delete retire exactly the right credentials", (t) => {
  const dir = makeTempDir(t);
  const { store, backend } = workingStore();
  const db = new StateDb(dir, { secretStore: store, onWarn: () => {} });
  t.after(() => db.close());

  writeProfile(db);
  const refs = parsedRefs(dir);
  const tokenRef = refs[PROFILE_SECRET_FIELDS.accessToken]!;
  const refreshRef = refs[PROFILE_SECRET_FIELDS.refreshToken]!;
  const secretRef = refs[PROFILE_SECRET_FIELDS.deviceSecret]!;
  const privateKeyRef = refs[PROFILE_SECRET_FIELDS.e2ePrivateKey]!;

  // Rotation (refresh token exchange) overwrites in place instead of leaving the old token behind.
  writeProfile(db, "aart_access_rotated", "aart_refresh_rotated");
  assert.equal(backend.get(tokenRef), "aart_access_rotated");
  assert.equal(backend.get(refreshRef), "aart_refresh_rotated");
  assert.deepEqual(secretBytesPresent(dir), []);

  // Logout keeps the device binding (and its secrets) but drops the tokens.
  db.clearProfileAuth(PROFILE_ID);
  assert.equal(backend.get(tokenRef), null);
  assert.equal(backend.get(refreshRef), null);
  assert.equal(db.getProfile(PROFILE_ID)?.auth, null);
  assert.equal(db.getProfile(PROFILE_ID)?.binding?.deviceSecret, DEVICE_SECRET, "binding survives logout");
  assert.deepEqual(Object.keys(parsedRefs(dir)).sort(), [
    PROFILE_SECRET_FIELDS.deviceSecret,
    PROFILE_SECRET_FIELDS.e2ePrivateKey,
  ].sort());

  // Unbind drops device keys but keeps the user session.
  writeProfile(db);
  db.clearProfileBinding(PROFILE_ID);
  assert.equal(backend.get(secretRef), null);
  assert.equal(backend.get(privateKeyRef), null);
  assert.equal(db.getProfile(PROFILE_ID)?.binding, null);
  assert.equal(db.getProfile(PROFILE_ID)?.auth?.accessToken, ACCESS_TOKEN, "auth survives unbind");

  // Deleting the profile leaves nothing in the credential store.
  db.deleteProfile(PROFILE_ID);
  assert.equal(backend.get(tokenRef), null);
  assert.equal(backend.get(refreshRef), null);
  assert.equal(backend.get(secretRef), null);
  assert.equal(backend.get(privateKeyRef), null);
});

test("M19: unrelated profile updates keep the references and do not re-write secrets", (t) => {
  const dir = makeTempDir(t);
  const { store, backend } = workingStore();
  const db = new StateDb(dir, { secretStore: store, onWarn: () => {} });
  t.after(() => db.close());

  writeProfile(db);
  db.setActiveProfileId(PROFILE_ID);
  const refsBefore = rawProfileRow(dir).secret_refs_json;

  // Device rename goes through `updateSettings`, which re-upserts the *hydrated* binding (secrets included).
  db.updateSettings({ deviceName: "Alice MacBook" });
  db.setPendingLogin(PROFILE_ID, SERVER, USER_ID, {
    deviceCode: "dev-code",
    userCode: "USER-CODE",
    verificationUri: "https://connector.test/claim",
    accessLevel: "full",
    expiresAt: "2026-12-16T00:00:00.000Z",
    intervalSeconds: 5,
  });

  assert.equal(rawProfileRow(dir).secret_refs_json, refsBefore, "references stay stable");
  const profile = db.getProfile(PROFILE_ID);
  assert.equal(profile?.binding?.deviceName, "Alice MacBook");
  assert.equal(profile?.binding?.deviceSecret, DEVICE_SECRET);
  assert.equal(backend.get(parsedRefs(dir)[PROFILE_SECRET_FIELDS.deviceSecret]!), DEVICE_SECRET);
  assert.deepEqual(secretBytesPresent(dir), []);
});

// ---------------------------------------------------------------------------
// Backend protocol tests — the CLIs, driven through an injected runner.
// ---------------------------------------------------------------------------

interface FakeCommandLog {
  args: string[];
  input?: string;
}

/**
 * Emulates the parts of the macOS `security` CLI the Connector relies on, including the two-step stdin password
 * prompt. Records every argv so a test can prove the secret never appears there.
 */
function fakeSecurityKeychain() {
  const items = new Map<string, string>();
  const calls: FakeCommandLog[] = [];
  const runner: SecretCommandRunner = (_command, args, input): SecretCommandResult => {
    calls.push(input === undefined ? { args } : { args, input });
    const serviceIndex = args.indexOf("-s");
    const accountIndex = args.indexOf("-a");
    const service = serviceIndex >= 0 ? String(args[serviceIndex + 1]) : "";
    const account = accountIndex >= 0 ? String(args[accountIndex + 1]) : "";
    const key = `${service}\u0000${account}`;
    switch (args[0]) {
      case "find-generic-password": {
        const value = items.get(key);
        return value === undefined
          ? { status: 44, stdout: "", stderr: "The specified item could not be found in the keychain." }
          : { status: 0, stdout: `${value}\n`, stderr: "" };
      }
      case "add-generic-password": {
        if (items.has(key) && !args.includes("-U")) {
          return { status: 45, stdout: "", stderr: "The specified item already exists in the keychain." };
        }
        const lines = String(input ?? "").split("\n");
        if (lines[0] === "" || lines[0] !== lines[1]) {
          return { status: 51, stdout: "", stderr: "passwords don't match" };
        }
        items.set(key, lines[0]!);
        return { status: 0, stdout: "", stderr: "" };
      }
      case "delete-generic-password": {
        if (!items.has(key)) {
          return { status: 44, stdout: "", stderr: "The specified item could not be found in the keychain." };
        }
        items.delete(key);
        return { status: 0, stdout: "password has been deleted.\n", stderr: "" };
      }
      default:
        return { status: 1, stdout: "", stderr: "unexpected command" };
    }
  };
  return {
    items,
    calls,
    runner,
    locate: (name: string): string | null => (name === "security" ? "/usr/bin/security" : null),
  };
}

test("M19: macOS `security` backend passes secrets on stdin (never argv) and round-trips", async (t) => {
  const fake = fakeSecurityKeychain();
  const backend = new MacKeychainBackend({ service: "aa-test-service", runner: fake.runner, locate: fake.locate });
  assert.equal(backend.isAvailable(), true);
  const store = new SecretStore({ backend, cacheTtlMs: 0, warn: () => {} });
  t.after(() => store.invalidate());

  assert.equal(await store.setVerified("ref-access", ACCESS_TOKEN), true);
  assert.equal(await store.get("ref-access"), ACCESS_TOKEN);

  // Rotation must update the existing item rather than fail with errSecDuplicateItem.
  assert.equal(await store.setVerified("ref-access", JWT_ACCESS_TOKEN), true);
  assert.equal(await store.get("ref-access"), JWT_ACCESS_TOKEN);
  assert.equal(fake.items.size, 1);

  // A missing item is "absent", not an error.
  assert.equal(await store.get("ref-missing"), null);

  assert.equal(await store.delete("ref-access"), undefined);
  assert.equal(await store.get("ref-access"), null);
  await store.delete("ref-missing");

  for (const call of fake.calls) {
    for (const arg of call.args) {
      assert.equal(
        arg.includes(ACCESS_TOKEN) || arg.includes(JWT_ACCESS_TOKEN),
        false,
        `secret leaked into argv: ${JSON.stringify(call.args)}`,
      );
    }
  }
  const writes = fake.calls.filter((call) => call.args[0] === "add-generic-password");
  assert.ok(writes.length > 0, "the backend actually wrote");
  assert.equal(
    writes[0]?.input,
    `${ACCESS_TOKEN}\n${ACCESS_TOKEN}\n`,
    "value + confirmation go through stdin, matching `security`'s prompt",
  );
  assert.ok(writes[0]?.args.includes("-U"), "writes use -U so a rotation updates the item in place");
});

test("M19: Linux `secret-tool` backend stores via stdin, labels with service/account, and tolerates misses", async () => {
  const items = new Map<string, string>();
  const calls: FakeCommandLog[] = [];
  const runner: SecretCommandRunner = (_command, args, input): SecretCommandResult => {
    calls.push(input === undefined ? { args } : { args, input });
    const serviceIndex = args.indexOf("service");
    const accountIndex = args.indexOf("account");
    const key = `${serviceIndex >= 0 ? args[serviceIndex + 1] : ""}\u0000${accountIndex >= 0 ? args[accountIndex + 1] : ""}`;
    switch (args[0]) {
      case "store":
        items.set(key, String(input ?? ""));
        return { status: 0, stdout: "", stderr: "" };
      case "lookup": {
        const value = items.get(key);
        return value === undefined ? { status: 1, stdout: "", stderr: "" } : { status: 0, stdout: `${value}\n`, stderr: "" };
      }
      case "clear":
        items.delete(key);
        return { status: 0, stdout: "", stderr: "" };
      default:
        return { status: 2, stdout: "", stderr: "unexpected command" };
    }
  };
  const backend = new SecretToolBackend({
    service: "aa-test-service",
    runner,
    locate: (name) => (name === "secret-tool" ? "/usr/bin/secret-tool" : null),
  });
  const store = new SecretStore({ backend, cacheTtlMs: 0, warn: () => {} });
  assert.equal(await store.setVerified("ref-device", DEVICE_SECRET), true);
  assert.equal(await store.get("ref-device"), DEVICE_SECRET);
  assert.equal(await store.get("ref-missing"), null);
  await store.delete("ref-device");
  assert.equal(await store.get("ref-device"), null);
  await store.delete("ref-missing");

  for (const call of calls) {
    for (const arg of call.args) {
      assert.equal(arg.includes(DEVICE_SECRET), false, "secret must not be passed as an argument");
    }
  }
  assert.ok(calls.some((call) => call.args.includes("aa-test-service")), "the service label scopes the item");
});

test("M19: platform resolution degrades instead of throwing where no credential store exists", () => {
  const plaintextOverride = { AA_CONNECTOR_SECRET_BACKEND: "plaintext" } as NodeJS.ProcessEnv;
  assert.equal(resolveDefaultBackend({ platform: "win32", env: {} }), null, "Windows degrades (no DPAPI CLI)");
  assert.equal(
    resolveDefaultBackend({ platform: "linux", env: { PATH: "" } }),
    null,
    "Linux without secret-tool degrades",
  );
  assert.equal(resolveDefaultBackend({ platform: "darwin", env: plaintextOverride }), null, "explicit override wins");
  assert.equal(resolveDefaultBackend({ platform: "linux", env: plaintextOverride }), null);
  assert.equal(
    resolveDefaultBackend({ platform: "win32", env: { AA_CONNECTOR_SECRET_BACKEND: "memory" } })?.kind,
    "memory",
    "an explicit in-memory backend is honoured",
  );
  assert.equal(
    resolveDefaultBackend({ platform: "linux", env: { AA_CONNECTOR_SECRET_BACKEND: "not-a-backend", PATH: "" } }),
    null,
    "an unknown backend name falls back to platform resolution rather than failing startup",
  );
});

test("M19: SecretStore never throws and reports unavailability honestly", async () => {
  const warnings: string[] = [];
  const store = new SecretStore({ backend: null, warn: (message) => warnings.push(message) });
  assert.equal(store.kind, "plaintext");
  assert.equal(store.isAvailable(), false);
  assert.equal(store.isAvailable(), false);
  assert.equal(warnings.length, 1, "the unavailability warning is emitted once per store");
  assert.equal(await store.get("anything"), null);
  assert.equal(await store.set("anything", "value"), false);
  assert.equal(store.setVerifiedSync("anything", "value"), false);
  assert.equal(await store.setVerified("anything", "value"), false);
  await store.delete("anything");
  store.deleteSync("anything");
  resetDefaultSecretStore();
});
