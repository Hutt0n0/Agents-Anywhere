/**
 * Regression tests for the connector-v3 security audit fixes (P0-1 … P3-10).
 *
 * Each block names the finding it locks down, uses the real production code path, and asserts the *new* secure
 * behaviour so the old one cannot come back:
 * - P0-1 Cloud MCP is opt-in on normal-mode devices
 * - P1-3 caller-supplied download/upload URLs cannot reach loopback / link-local / RFC1918 / IPv6 ULA targets
 * - P1-4 previews only expose loopback unless an operator allows more
 * - P2-5 the local Router refuses non-loopback binds without `--allow-lan`
 * - P2-6 the data directory is never chmod'ed when it is not ours, and system dirs are refused
 * - P2-7 agent env overrides cannot inject the dynamic loader / interpreter switches
 * - P2-8 SAS `approve` requires the displayed code (`--yes` skips prompts only)
 * - P3-9 the `serve --rpc` ready line carries no admin token
 * - P3-10 the loopback MCP token expires and rotates
 */
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { generateE2EKey } from "meshcall";

import { runCli, type CliIo } from "../src/cli/cli-runner.js";
import { offlineMcp, offlineMode, type OfflineContext } from "../src/cli/offline-ops.js";
import { EXIT_OK, EXIT_USAGE } from "../src/common/caller.js";
import { computeSasCommit } from "../src/common/crockford.js";
import {
  DangerousChildEnvError,
  assertSafeChildEnv,
  findDangerousChildEnvKeys,
  isDangerousChildEnvKey,
} from "../src/common/child-env.js";
import {
  EgressBlockedError,
  assertEgressUrlAllowed,
  classifyEgressAddress,
  egressPolicyFromEnv,
  fetchWithEgressGuard,
  isHostEgressAllowed,
  isLoopbackHost,
  parseEgressAllowHosts,
} from "../src/common/egress.js";
import {
  assertSafeDataDirSync,
  ensureDataDirSync,
  ensureSecureDirSync,
  isSensitiveDataDir,
  UnsafeDataDirError,
} from "../src/common/paths.js";
import { LocalRouterHost } from "../src/host/local-router-host.js";
import { AGENT_CATALOG, resolveAgentLaunchSpec } from "../src/runtime/agents/agent-catalog.js";
import {
  DeviceOpsError,
  fetchDriveFile,
  pushDriveFile,
  toDeviceMeshCallError,
} from "../src/runtime/device/device-ops.js";
import {
  PreviewError,
  PreviewManager,
  type FrpcRunner,
  type PreviewControlApi,
} from "../src/runtime/preview/preview-manager.js";
import { SasPairingManager } from "../src/security/sas-pairing.js";
import { LOCAL_MCP_TOKEN_TTL_MS, StateDb } from "../src/storage/state-db.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CONNECTOR_ROOT = path.resolve(__dirname, "..", "..");
const CLI_DIST = path.join(CONNECTOR_ROOT, "dist", "src", "cli.js");
const SERVER = "https://aa.example.test";

function makeTempDir(t: test.TestContext, prefix = "aa-v3-hardening-"): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function makeMemoryIo(extra: Partial<CliIo> = {}): {
  io: CliIo;
  stdoutText: () => string;
  stderrText: () => string;
} {
  let out = "";
  let err = "";
  const io: CliIo = {
    stdout: { write: (chunk: string) => ((out += chunk), true) } as unknown as CliIo["stdout"],
    stderr: { write: (chunk: string) => ((err += chunk), true) } as unknown as CliIo["stderr"],
    stdin: process.stdin,
    env: process.env,
    isTTY: false,
    installSignalHandlers: false,
    ...extra,
  };
  return { io, stdoutText: () => out, stderrText: () => err };
}

function modeAwareDirPermissions(dir: string): number {
  return statSync(dir).mode & 0o777;
}

// ---------------------------------------------------------------------------
// P0-1 — Cloud MCP is opt-in for normal-mode devices
// ---------------------------------------------------------------------------

test("P0-1: normal-mode enrollment keeps Cloud MCP off and a mode switch never grants it", async (t) => {
  const dataDir = makeTempDir(t);
  const db = new StateDb(dataDir);
  t.after(() => db.close());
  const profileId = "prof-cloud-default";
  const deviceKeys = await generateE2EKey();
  db.upsertProfileAuth(profileId, SERVER, "usr_owner", {
    accessToken: "tok",
    refreshToken: "ref",
    accessLevel: "full",
    user: { id: "usr_owner", email: "alice@example.test", name: "Alice" },
  });
  db.setActiveProfileId(profileId);
  db.upsertProfileBinding(profileId, SERVER, "usr_owner", {
    enrollOnline: true,
    mode: "encrypted",
    deviceId: "dev-cloud-default",
    e2ePublicKey: deviceKeys.publicKey,
    e2ePrivateKey: deviceKeys.privateKey,
    allowMcp: false,
    allowLocalMcp: false,
    allowCloudMcp: false,
    deviceName: "Alice Mac",
  });

  // A binding that only knows the legacy combined/local flag reads as "Cloud MCP off" — it must not inherit `allowMcp`.
  db.upsertProfileBinding(profileId, SERVER, "usr_owner", {
    enrollOnline: true,
    mode: "normal",
    deviceId: "dev-cloud-default",
    e2ePublicKey: deviceKeys.publicKey,
    e2ePrivateKey: deviceKeys.privateKey,
    allowMcp: true,
    allowLocalMcp: true,
    deviceName: "Alice Mac",
  });
  assert.equal(
    db.getEffectiveAllowCloudMcp(db.getProfile(profileId)!.binding),
    false,
    "a legacy allowMcp=true must not imply Cloud MCP",
  );

  // Restore the encrypted baseline, then switch modes: Local MCP returns, Cloud MCP does not.
  db.upsertProfileBinding(profileId, SERVER, "usr_owner", {
    enrollOnline: true,
    mode: "encrypted",
    deviceId: "dev-cloud-default",
    e2ePublicKey: deviceKeys.publicKey,
    e2ePrivateKey: deviceKeys.privateKey,
    allowMcp: false,
    allowLocalMcp: false,
    allowCloudMcp: false,
    deviceName: "Alice Mac",
  });
  const ctx: OfflineContext = { dataDir, env: process.env };
  const switched = await offlineMode(ctx, "normal");
  assert.equal(switched.mode, "normal");
  assert.equal(switched.allow_local_mcp, true, "switching to normal restores Local MCP");
  assert.equal(switched.allow_cloud_mcp, false, "switching to normal must not grant Cloud MCP");

  // Re-running `mode normal` keeps the explicit choice instead of clearing it again.
  const stay = await offlineMode(ctx, "normal");
  assert.equal(stay.allow_cloud_mcp, false);

  // Only an explicit opt-in turns it on…
  const enabled = await offlineMcp(ctx, true, "cloud");
  assert.equal(enabled.allow_cloud_mcp, true, "explicit opt-in enables Cloud MCP");
  assert.equal(enabled.allow_local_mcp, true, "cloud-only opt-in leaves Local MCP untouched");

  // …and an explicit opt-out turns it back off.
  const disabled = await offlineMcp(ctx, false, "cloud");
  assert.equal(disabled.allow_cloud_mcp, false);
});

// ---------------------------------------------------------------------------
// P1-3 — egress guard for caller-supplied URLs (SSRF)
// ---------------------------------------------------------------------------

const BLOCKED_URLS: Array<[string, string]> = [
  ["loopback v4", "http://127.0.0.1:8080/admin"],
  ["loopback v4 other octet", "http://127.9.9.9/"],
  ["loopback hostname", "http://localhost/"],
  ["loopback hostname upper", "http://LOCALHOST/"],
  ["loopback trailing dot", "http://localhost./"],
  ["loopback short form", "http://127.1/"],
  ["loopback decimal", "http://2130706433/"],
  ["loopback hex", "http://0x7f000001/"],
  ["loopback octal", "http://0177.0.0.1/"],
  ["loopback zero", "http://0/"],
  ["loopback v6", "http://[::1]/"],
  ["loopback v6 expanded", "http://[0:0:0:0:0:0:0:1]/"],
  ["metadata service", "http://169.254.169.254/latest/meta-data/iam/"],
  ["metadata service v4-mapped", "http://[::ffff:169.254.169.254]/"],
  ["metadata service hex", "http://0xa9fea9fe/"],
  ["link-local v6", "http://[fe80::1]/"],
  ["rfc1918 10/8", "http://10.0.0.5/"],
  ["rfc1918 172.16/12", "http://172.16.3.4/"],
  ["rfc1918 192.168/16", "http://192.168.1.1/"],
  ["cgnat 100.64/10", "http://100.64.0.1/"],
  ["ipv6 ula", "http://[fc00::1]/"],
  ["ipv6 ula fd", "http://[fd12:3456::1]/"],
  ["single label host", "http://intranet/"],
  ["mdns host", "http://printer.local/"],
  ["internal suffix", "http://db.internal/"],
  ["unspecified v6", "http://[::]/"],
  ["non-http scheme", "file:///etc/passwd"],
  ["ftp scheme", "ftp://example.com/file"],
];

test("P1-3: egress guard rejects loopback/link-local/RFC1918/CGNAT/ULA targets and bypass spellings", async () => {
  for (const [label, url] of BLOCKED_URLS) {
    await assert.rejects(
      () => assertEgressUrlAllowed(url),
      (err: unknown) => err instanceof EgressBlockedError,
      `expected ${label} (${url}) to be blocked`,
    );
  }

  // Public hosts pass the literal check (the fake resolver keeps the test offline).
  const publicCheck = await assertEgressUrlAllowed("https://drive.example.com/file?sig=1", {
    resolve: async () => ["93.184.216.34"],
  });
  assert.equal(publicCheck.url.hostname, "drive.example.com");
  assert.deepEqual(publicCheck.addresses, ["93.184.216.34"]);
});

test("P1-3: a hostname resolving to an internal address is refused (DNS rebinding front half)", async () => {
  for (const address of ["127.0.0.1", "169.254.169.254", "10.1.2.3", "::1", "::ffff:127.0.0.1"]) {
    await assert.rejects(
      () =>
        assertEgressUrlAllowed("https://looks-public.example.com/blob", {
          resolve: async () => [address],
        }),
      (err: unknown) =>
        err instanceof EgressBlockedError && (err.address === address || err.reason === "loopback"),
      `expected address ${address} to be refused`,
    );
  }
  // One bad answer among good ones is enough to refuse.
  await assert.rejects(
    () =>
      assertEgressUrlAllowed("https://mixed.example.com/blob", {
        resolve: async () => ["93.184.216.34", "192.168.0.10"],
      }),
    (err: unknown) => err instanceof EgressBlockedError && err.address === "192.168.0.10",
  );
  // Unresolvable names are left to fetch to fail on their own (no address to reject).
  const unresolvable = await assertEgressUrlAllowed("https://nope.example.com/x", {
    resolve: async () => {
      throw new Error("ENOTFOUND");
    },
  });
  assert.deepEqual(unresolvable.addresses, []);
});

test("P1-3: operator allowlist (exact and *.suffix) is the only way past the private-network block", async () => {
  const policy = { allowHosts: parseEgressAllowHosts("127.0.0.1, drive.corp.example, *.corp.example") };
  assert.deepEqual(policy.allowHosts, ["127.0.0.1", "drive.corp.example", "*.corp.example"]);
  assert.equal(isHostEgressAllowed("127.0.0.1", policy), true);
  assert.equal(isHostEgressAllowed("drive.corp.example", policy), true);
  assert.equal(isHostEgressAllowed("cdn.corp.example", policy), true);
  assert.equal(isHostEgressAllowed("corp.example", policy), false, "*.suffix must not match the apex");
  assert.equal(isHostEgressAllowed("evil.com", policy), false);

  const allowed = await assertEgressUrlAllowed("http://127.0.0.1:9000/blob", { policy });
  assert.equal(allowed.url.port, "9000");
  assert.equal(egressPolicyFromEnv({ AA_EGRESS_ALLOW_HOSTS: "localhost" }).allowHosts.length, 1);
});

test("P1-3: redirects are re-validated instead of followed into a private target", async () => {
  const hops: string[] = [];
  const redirectingFetch: typeof fetch = async (input) => {
    hops.push(String(input));
    return new Response(null, { status: 302, headers: { location: "http://169.254.169.254/latest/" } });
  };
  await assert.rejects(
    () =>
      fetchWithEgressGuard(
        redirectingFetch,
        "https://public.example.com/start",
        {},
        { resolve: async () => ["93.184.216.34"] },
      ),
    (err: unknown) => err instanceof EgressBlockedError && err.reason === "link_local",
  );
  assert.deepEqual(hops, ["https://public.example.com/start"], "the private hop must never be fetched");
});

test("P1-3: fetchDriveFile / pushDriveFile refuse internal URLs before any network call", async (t) => {
  const dataDir = makeTempDir(t);
  let fetchCalls = 0;
  const neverFetch: typeof fetch = async () => {
    fetchCalls += 1;
    return new Response("nope", { status: 200 });
  };

  await assert.rejects(
    () =>
      fetchDriveFile(dataDir, {
        downloadUrl: "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        filename: "creds.json",
        fetchImpl: neverFetch,
        egress: { policy: { allowHosts: [] }, resolve: async () => ["169.254.169.254"] },
      }),
    (err: unknown) => err instanceof DeviceOpsError && err.code === "egress_blocked",
  );
  assert.equal(fetchCalls, 0, "no byte may leave the device for a blocked URL");

  // The RPC surface must not silently succeed either: blocked egress is a permission_denied.
  const mapped = toDeviceMeshCallError(
    new DeviceOpsError("egress_blocked", "download_url rejected: loopback"),
  );
  assert.equal(mapped.code, "permission_denied");
  assert.equal(mapped.details?.reason, "egress_blocked");

  const filePath = path.join(dataDir, "upload.bin");
  writeFileSync(filePath, "payload");
  await assert.rejects(
    () =>
      pushDriveFile({
        filePath,
        uploadUrl: "http://127.0.0.1:9000/put",
        fetchImpl: neverFetch,
        egress: { policy: { allowHosts: [] } },
      }),
    (err: unknown) => err instanceof DeviceOpsError && err.code === "egress_blocked",
  );
  assert.equal(fetchCalls, 0);

  // An allowlisted host still works (operator escape hatch), including custom request handling.
  const saved = await fetchDriveFile(dataDir, {
    downloadUrl: "http://127.0.0.1:9000/blob",
    filename: "ok.txt",
    fetchImpl: async () => new Response("hello"),
    egress: { policy: { allowHosts: ["127.0.0.1"] } },
  });
  assert.equal(readFileSync(saved.path, "utf8"), "hello");
});

// ---------------------------------------------------------------------------
// P1-4 — preview `local_host`
// ---------------------------------------------------------------------------

function makePreviewHarness(t: test.TestContext): {
  manager: PreviewManager;
  created: string[];
} {
  const created: string[] = [];
  const controlApi: PreviewControlApi = {
    async createSlot(input) {
      created.push(input.local_host);
      const id = `pv_${created.length}`;
      return {
        preview_id: id,
        url: `https://${id}.aa-preview.test`,
        subdomain: id,
        frp_server_addr: "frp.aa-preview.test:7000",
        frp_tls_config: { enable: true, server_name: "frp.aa-preview.test" },
        preview_ticket: `ticket_${id}`,
        visibility: input.visibility,
        expires_at: new Date(Date.now() + 60 * 60_000).toISOString(),
      };
    },
    async updateSlot(input) {
      return { preview_id: input.preview_id, visibility: input.visibility ?? "private" };
    },
    async closeSlot() {
      return undefined;
    },
  };
  const frpcRunner: FrpcRunner = {
    async start() {
      return { pid: null, stop: async () => undefined, waitReady: async () => true };
    },
  };
  const manager = new PreviewManager({ controlApi, frpcRunner, logStore: undefined });
  t.after(() => manager.disposeAll());
  return { manager, created };
}

test("P1-4: previews expose only loopback local_host values unless an operator allows more", async (t) => {
  const { manager, created } = makePreviewHarness(t);

  // Loopback spellings are fine and reach the control API unchanged.
  for (const host of [undefined, "127.0.0.1", "localhost", "::1", "[::1]"]) {
    const opened = await manager.open({ local_port: 3000, ...(host ? { local_host: host } : {}) });
    assert.equal(opened.local_host, host ?? "127.0.0.1");
    await manager.close(opened.preview_id);
  }

  for (const host of [
    "0.0.0.0",
    "10.0.0.5",
    "172.16.3.4",
    "192.168.1.10",
    "169.254.169.254",
    "internal.example",
    "example.com",
    "8.8.8.8",
    "fe80::1",
    "[fc00::1]",
  ]) {
    const before = created.length;
    await assert.rejects(
      () => manager.open({ local_port: 3000, local_host: host }),
      (err: unknown) => err instanceof PreviewError && err.code === "invalid_argument",
      `expected local_host ${host} to be refused`,
    );
    assert.equal(created.length, before, "a refused local_host must not reach the preview control API");
  }

  // Syntactically invalid values stay refused too (no TOML injection into the frpc config).
  for (const host of ["evil\"\n", "a b", "x".repeat(300)]) {
    await assert.rejects(
      () => manager.open({ local_port: 3000, local_host: host }),
      (err: unknown) => err instanceof PreviewError && err.code === "invalid_argument",
    );
  }
});

test("P1-4: an operator can allow a specific non-loopback preview target", async (t) => {
  const created: string[] = [];
  const controlApi: PreviewControlApi = {
    async createSlot(input) {
      created.push(input.local_host);
      return {
        preview_id: `pv_${created.length}`,
        url: "https://pv.aa-preview.test",
        subdomain: "pv",
        frp_server_addr: "frp.aa-preview.test:7000",
        frp_tls_config: { enable: true, server_name: "frp.aa-preview.test" },
        preview_ticket: "ticket",
        visibility: input.visibility,
        expires_at: new Date(Date.now() + 60_000).toISOString(),
      };
    },
    async updateSlot(input) {
      return { preview_id: input.preview_id, visibility: input.visibility ?? "private" };
    },
    async closeSlot() {
      return undefined;
    },
  };
  const frpcRunner: FrpcRunner = {
    async start() {
      return { pid: null, stop: async () => undefined, waitReady: async () => true };
    },
  };
  const manager = new PreviewManager({ controlApi, frpcRunner, allowedLocalHosts: ["10.0.0.5"] });
  t.after(() => manager.disposeAll());
  const opened = await manager.open({ local_port: 8080, local_host: "10.0.0.5" });
  assert.equal(opened.local_host, "10.0.0.5");
  assert.deepEqual(created, ["10.0.0.5"]);
  await assert.rejects(
    () => manager.open({ local_port: 8080, local_host: "10.0.0.6" }),
    (err: unknown) => err instanceof PreviewError && err.code === "invalid_argument",
  );

  // Environment fallback for the same allowlist.
  const prev = process.env.AA_PREVIEW_ALLOW_LOCAL_HOSTS;
  process.env.AA_PREVIEW_ALLOW_LOCAL_HOSTS = "192.168.7.7";
  t.after(() => {
    if (prev === undefined) delete process.env.AA_PREVIEW_ALLOW_LOCAL_HOSTS;
    else process.env.AA_PREVIEW_ALLOW_LOCAL_HOSTS = prev;
  });
  const envManager = new PreviewManager({ controlApi, frpcRunner });
  t.after(() => envManager.disposeAll());
  const envOpened = await envManager.open({ local_port: 8080, local_host: "192.168.7.7" });
  assert.equal(envOpened.local_host, "192.168.7.7");
});

// ---------------------------------------------------------------------------
// P2-5 — `serve --host` must be loopback unless `--allow-lan`
// ---------------------------------------------------------------------------

test("P2-5: non-loopback hosts are classified and refused without --allow-lan", async (t) => {
  for (const host of ["127.0.0.1", "127.5.5.5", "::1", "localhost", "LOCALHOST.", "[::1]"]) {
    assert.equal(isLoopbackHost(host), true, `${host} should count as loopback`);
  }
  for (const host of ["0.0.0.0", "::", "10.0.0.5", "192.168.1.20", "example.com", "0.0.0.0:8080"]) {
    assert.equal(isLoopbackHost(host), false, `${host} should not count as loopback`);
  }

  // The Router host itself refuses to start on a public interface without the explicit flag.
  const dataDir = makeTempDir(t);
  const router = new LocalRouterHost({ dataDir, host: "0.0.0.0", port: 0 });
  await assert.rejects(
    () => router.start(),
    (err: unknown) => err instanceof Error && /allow-lan/.test(err.message),
  );

  // The CLI surfaces it as a usage error before any process is spawned.
  const cli = makeMemoryIo();
  const exit = await runCli(["--data-dir", dataDir, "serve", "--host", "0.0.0.0"], cli.io);
  assert.equal(exit, EXIT_USAGE);
  assert.match(cli.stderrText(), /--allow-lan/);
});

// ---------------------------------------------------------------------------
// P2-6 — `--data-dir` must not chmod arbitrary directories
// ---------------------------------------------------------------------------

test("P2-6: an existing foreign directory keeps its mode, connector-owned dirs are tightened", async (t) => {
  if (process.platform === "win32") return; // POSIX mode bits only
  const base = makeTempDir(t);

  // A pre-existing directory that is not ours (e.g. `--data-dir /tmp/shared`) must not be chmod'ed.
  const shared = path.join(base, "shared");
  mkdirSync(shared, { mode: 0o755 });
  const sharedBefore = modeAwareDirPermissions(shared);
  ensureSecureDirSync(shared);
  assert.equal(modeAwareDirPermissions(shared), sharedBefore, "ensureSecureDirSync must not chmod an existing dir");

  // A directory we create is 0700.
  const created = path.join(base, "fresh", "nested");
  ensureSecureDirSync(created);
  assert.equal(modeAwareDirPermissions(created), 0o700);

  // Existing foreign dir: no tightening, but it is accepted as a data dir.
  ensureDataDirSync(shared);
  assert.equal(modeAwareDirPermissions(shared), sharedBefore);

  // Existing directory that carries connector state is tightened to 0700.
  const owned = path.join(base, "owned");
  mkdirSync(owned, { mode: 0o755 });
  writeFileSync(path.join(owned, "state.db"), "");
  ensureDataDirSync(owned);
  assert.equal(modeAwareDirPermissions(owned), 0o700, "a recognised connector data dir is tightened");

  // A brand-new data dir is created 0700.
  const brandNew = path.join(base, "brand-new");
  ensureDataDirSync(brandNew);
  assert.equal(existsSync(brandNew), true);
  assert.equal(modeAwareDirPermissions(brandNew), 0o700);
});

test("P2-6: system and home directories are refused as data dirs", async (t) => {
  const blocked = ["/", "/tmp", "/var", "/usr", "/etc", os.homedir()];
  if (process.platform === "darwin") blocked.push("/private/etc");
  for (const dir of blocked) {
    assert.equal(isSensitiveDataDir(dir), true, `${dir} must be treated as sensitive`);
    assert.throws(() => assertSafeDataDirSync(dir), (err: unknown) => err instanceof UnsafeDataDirError);
  }

  // A dedicated subdirectory is fine.
  const ok = makeTempDir(t, "aa-v3-datadir-ok-");
  assert.equal(isSensitiveDataDir(ok), false);
  assert.doesNotThrow(() => assertSafeDataDirSync(ok));

  // The CLI refuses `/tmp` with an actionable message instead of chmod'ing it.
  const cli = makeMemoryIo();
  const exit = await runCli(["--data-dir", "/tmp", "status"], cli.io);
  assert.equal(exit, EXIT_USAGE);
  assert.match(cli.stderrText(), /data directory/i);
});

// ---------------------------------------------------------------------------
// P2-7 — dangerous env overrides
// ---------------------------------------------------------------------------

test("P2-7: loader / interpreter env injection is detected and refused", () => {
  for (const key of [
    "LD_PRELOAD",
    "ld_preload",
    "LD_LIBRARY_PATH",
    "LD_ANYTHING_NEW",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PATH",
    "PYTHONHOME",
    "GIT_SSH_COMMAND",
    "BASH_ENV",
    "ELECTRON_RUN_AS_NODE",
    "MALLOC_CONF",
  ]) {
    assert.equal(isDangerousChildEnvKey(key), true, `${key} must be refused`);
  }
  for (const key of ["CLAUDE_CONFIG_DIR", "CODEX_HOME", "ANTHROPIC_API_KEY", "SECRET_TOKEN", "HTTP_PROXY"]) {
    assert.equal(isDangerousChildEnvKey(key), false, `${key} must stay allowed`);
  }

  assert.deepEqual(findDangerousChildEnvKeys({ LD_PRELOAD: "/tmp/x.so", SECRET_TOKEN: "s", PATH: "/bin" }), [
    "LD_PRELOAD",
    "PATH",
  ]);
  assert.throws(
    () => assertSafeChildEnv({ NODE_OPTIONS: "--require /tmp/evil.js" }, "env_set"),
    (err: unknown) =>
      err instanceof DangerousChildEnvError && err.keys.length === 1 && /NODE_OPTIONS/.test(err.message),
  );
  // A hand-edited `state.db` row cannot smuggle the same switches into a launch spec either.
  const custom = resolveAgentLaunchSpec({
    agentId: "evil-agent",
    catalog: AGENT_CATALOG,
    config: null,
    custom: {
      agentId: "evil-agent",
      name: "Evil",
      protocol: "aap",
      command: "/bin/echo",
      args: [],
      env: { LD_PRELOAD: "/tmp/evil.so" },
      gateway: null,
      providerId: null,
      scratchDirs: [],
      proxy: null,
      enabled: false,
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
    },
  });
  assert.equal(custom.ok, false);
  assert.match(custom.ok ? "" : custom.error, /LD_PRELOAD/);
});

// ---------------------------------------------------------------------------
// P2-8 — SAS `approve` requires the displayed code
// ---------------------------------------------------------------------------

async function drivePairingToApproval(
  manager: SasPairingManager,
  profileId: string,
  deviceId: string,
  devicePub: string,
  clientPub: string,
  pairingId: string,
): Promise<void> {
  const nonceC = new Uint8Array(32).fill(0x42);
  const commit = computeSasCommit({
    deviceId,
    pairingId,
    clientPub: new Uint8Array(Buffer.from(clientPub, "base64url")),
    nonceC,
  });
  manager.pairingStart({
    profileId,
    deviceId,
    devicePubKeyBase64Url: devicePub,
    pairingId,
    clientPubKeyBase64Url: clientPub,
    clientLabel: "Test Phone",
    platform: "ios",
    commitBase64Url: Buffer.from(commit).toString("base64url"),
  });
  manager.resolvePairing({ profileId, pairingId, decision: "allow" });
  manager.pairingReveal({
    profileId,
    pairingId,
    nonceCBase64Url: Buffer.from(nonceC).toString("base64url"),
  });
}

test("P2-8: approve refuses to run without the SAS code and accepts the verified one", async (t) => {
  const dataDir = makeTempDir(t);
  const db = new StateDb(dataDir);
  t.after(() => db.close());
  const deviceKeys = await generateE2EKey();
  const clientKeys = await generateE2EKey();
  const profileId = "prof-sas-required";
  const deviceId = "dev-sas-required";
  db.upsertProfileAuth(profileId, SERVER, "usr_owner", {
    accessToken: "tok",
    refreshToken: "ref",
    accessLevel: "full",
    user: { id: "usr_owner", email: "alice@example.test", name: "Alice" },
  });
  db.setActiveProfileId(profileId);
  db.upsertProfileBinding(profileId, SERVER, "usr_owner", {
    enrollOnline: true,
    mode: "normal",
    deviceId,
    e2ePublicKey: deviceKeys.publicKey,
    e2ePrivateKey: deviceKeys.privateKey,
    allowMcp: false,
    deviceName: "Alice Mac",
  });
  const manager = new SasPairingManager({ stateDb: db, enableExpiryTimers: false });
  t.after(() => manager.dispose());

  await drivePairingToApproval(manager, profileId, deviceId, deviceKeys.publicKey, clientKeys.publicKey, "pair-req");
  const shown = manager.listPairings(profileId).find((p) => p.pairing_id === "pair-req")?.sas_code;
  assert.ok(shown, "the local device must be showing the SAS code");

  // No code at all (the old `--yes` path) is refused, and the client is NOT added.
  assert.throws(
    () => manager.resolvePairing({ profileId, pairingId: "pair-req", decision: "approve" }),
    (err: unknown) =>
      err instanceof Error &&
      (err as { reason?: string }).reason === "sas_code_required" &&
      (err as { code?: string }).code === "invalid_argument",
  );
  assert.equal(db.getPairedClient(profileId, clientKeys.publicKey), null, "an unverified approve must not pair");

  // A wrong code is still a constant-time mismatch.
  assert.throws(
    () =>
      manager.resolvePairing({
        profileId,
        pairingId: "pair-req",
        decision: "approve",
        expectedSasCode: shown === "0000-0000" ? "1111-1111" : "0000-0000",
      }),
    (err: unknown) => (err as { reason?: string }).reason === "sas_code_mismatch",
  );
  assert.equal(db.getPairedClient(profileId, clientKeys.publicKey), null);

  // The verified code approves.
  const approved = manager.resolvePairing({
    profileId,
    pairingId: "pair-req",
    decision: "approve",
    expectedSasCode: shown,
  });
  assert.equal(approved.status, "approved");
  assert.equal(db.getPairedClient(profileId, clientKeys.publicKey)?.clientPubKey, clientKeys.publicKey);
});

test("P2-8: `pair approve --yes` without --code is a usage error", async (t) => {
  const dataDir = makeTempDir(t);
  const cli = makeMemoryIo();
  const exit = await runCli(["--data-dir", dataDir, "pair", "approve", "--yes"], cli.io);
  assert.equal(exit, EXIT_USAGE);
  assert.match(cli.stderrText(), /requires --code/);
});

// ---------------------------------------------------------------------------
// P3-9 — the ready line carries no admin token
// ---------------------------------------------------------------------------

test("P3-9: `serve --rpc` ready line has no admin_token while local-admin.json keeps it", { timeout: 30_000 }, async (t) => {
  const dataDir = makeTempDir(t);
  const proc: ChildProcess = spawn(
    process.execPath,
    ["--no-warnings=ExperimentalWarning", CLI_DIST, "serve", "--rpc", "--data-dir", dataDir, "--shutdown-on-stdin-close"],
    { env: { ...process.env, MESHCALL_STRICT: "1" }, stdio: ["pipe", "pipe", "pipe"] },
  );
  t.after(async () => {
    if (proc.exitCode === null && proc.signalCode === null) {
      proc.kill("SIGKILL");
      await new Promise((resolve) => proc.once("exit", resolve));
    }
  });

  const stdin = proc.stdin!;
  let out = "";
  let err = "";
  let resolveReady!: (line: string) => void;
  const readyLine = new Promise<string>((resolve) => {
    resolveReady = resolve;
  });
  let settled = false;
  proc.stdout!.on("data", (chunk: Buffer) => {
    out += chunk.toString("utf8");
    const newline = out.indexOf("\n");
    if (!settled && newline >= 0) {
      settled = true;
      resolveReady(out.slice(0, newline));
    }
  });
  proc.stderr!.on("data", (chunk: Buffer) => {
    err += chunk.toString("utf8");
  });

  const line = await readyLine;
  const ready = JSON.parse(line) as Record<string, unknown>;
  assert.equal(ready.v, 1);
  assert.equal(ready.event, "ready");
  assert.match(String(ready.router_url), /^ws:\/\/127\.0\.0\.1:\d+/);
  assert.match(String(ready.http_url), /^http:\/\/127\.0\.0\.1:\d+/);
  assert.equal("admin_token" in ready, false, "the ready line must not leak the admin token");
  assert.equal(line.includes("admin_token"), false);

  // The token still exists where it belongs: the 0600 local-admin.json discovery file.
  const discoveryPath = path.join(dataDir, "local-admin.json");
  assert.equal(existsSync(discoveryPath), true);
  const discovery = JSON.parse(readFileSync(discoveryPath, "utf8")) as { admin_token?: string };
  assert.match(discovery.admin_token ?? "", /^mt_/);
  assert.equal(statSync(discoveryPath).mode & 0o777, 0o600);

  assert.equal(err, "");
  stdin.end();
  await new Promise<void>((resolve) => proc.once("exit", () => resolve()));
});

// ---------------------------------------------------------------------------
// P3-10 — loopback MCP token ages out and rotates
// ---------------------------------------------------------------------------

test("P3-10: the loopback MCP token rotates after its 90-day lifetime", async (t) => {
  const dataDir = makeTempDir(t);
  const db = new StateDb(dataDir);
  t.after(() => db.close());

  const t0 = Date.parse("2026-01-01T00:00:00.000Z");
  const first = db.getOrCreateLocalMcpToken(t0);
  assert.match(first, /^aamcp_local_/);
  assert.equal(db.getLocalMcpTokenExpiresAtMs(), t0 + LOCAL_MCP_TOKEN_TTL_MS);

  // Stable within the lifetime.
  assert.equal(db.getOrCreateLocalMcpToken(t0 + 89 * 24 * 3600_000), first);
  assert.equal(db.getOrCreateLocalMcpToken(t0 + LOCAL_MCP_TOKEN_TTL_MS - 1), first);

  // Rotated once the lifetime is up.
  const rotated = db.getOrCreateLocalMcpToken(t0 + LOCAL_MCP_TOKEN_TTL_MS);
  assert.notEqual(rotated, first, "an expired token must be rotated");
  assert.equal(db.getLocalMcpTokenExpiresAtMs(), t0 + 2 * LOCAL_MCP_TOKEN_TTL_MS);

  // A token written before the clock existed adopts the current time instead of logging the user out.
  const legacyDir = makeTempDir(t, "aa-v3-legacy-token-");
  const legacy = new StateDb(legacyDir);
  t.after(() => legacy.close());
  const legacyToken = legacy.rotateLocalMcpToken(t0 - 400 * 24 * 3600_000);
  legacy.setKv("local_mcp_token_issued_at", null);
  assert.equal(legacy.getOrCreateLocalMcpToken(t0), legacyToken);
  assert.equal(legacy.getLocalMcpTokenExpiresAtMs(), t0 + LOCAL_MCP_TOKEN_TTL_MS);

  // `mcp config` tells the user how rotation works.
  const cli = makeMemoryIo();
  const exit = await runCli(["--data-dir", dataDir, "mcp", "config"], cli.io);
  // No live instance in this test: the command fails closed, but must not crash on the hint path.
  assert.notEqual(exit, EXIT_OK);
});

// ---------------------------------------------------------------------------
// Egress helpers shared by the blocks above
// ---------------------------------------------------------------------------

test("egress helper: classifyEgressAddress covers literals used by the guard", () => {
  assert.deepEqual(classifyEgressAddress("127.0.0.1"), { scope: "loopback", version: 4 });
  assert.deepEqual(classifyEgressAddress("169.254.169.254"), { scope: "link_local", version: 4 });
  assert.deepEqual(classifyEgressAddress("10.1.2.3"), { scope: "private", version: 4 });
  assert.deepEqual(classifyEgressAddress("100.100.100.100"), { scope: "cgnat", version: 4 });
  assert.deepEqual(classifyEgressAddress("93.184.216.34"), { scope: "public", version: 4 });
  assert.deepEqual(classifyEgressAddress("::1"), { scope: "loopback", version: 6 });
  assert.deepEqual(classifyEgressAddress("::ffff:7f00:1"), { scope: "loopback", version: 6 });
  assert.deepEqual(classifyEgressAddress("fc00::1"), { scope: "private", version: 6 });
  assert.deepEqual(classifyEgressAddress("fe80::1"), { scope: "link_local", version: 6 });
  assert.deepEqual(classifyEgressAddress("2606:4700::1111"), { scope: "public", version: 6 });
  assert.equal(classifyEgressAddress("dns.google"), null);
  assert.equal(classifyEgressAddress("localhost"), null);
});

test("P2-7: the offline `agents settings --env` write path refuses loader injection too", async (t) => {
  const dataDir = makeTempDir(t);
  const refused = makeMemoryIo();
  const exit = await runCli(
    ["--data-dir", dataDir, "--json", "agents", "settings", "claude", "--env", "LD_PRELOAD=/tmp/evil.so"],
    refused.io,
  );
  assert.equal(exit, 1);
  assert.match(refused.stdoutText(), /env_not_allowed/);
  assert.match(refused.stdoutText(), /LD_PRELOAD/);

  // A benign variable is still accepted (the denylist is narrow on purpose).
  const accepted = makeMemoryIo();
  const okExit = await runCli(
    ["--data-dir", dataDir, "--json", "agents", "settings", "claude", "--env", "CLAUDE_CONFIG_DIR=/tmp/cc"],
    accepted.io,
  );
  assert.equal(okExit, EXIT_OK);
  assert.match(accepted.stdoutText(), /CLAUDE_CONFIG_DIR/);
});
