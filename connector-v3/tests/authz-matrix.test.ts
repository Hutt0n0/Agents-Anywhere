/**
 * Authorization coverage across **every** connector-v3 entry point and MeshCall method.
 *
 * What this file pins (each assertion restates product policy *independently* of the tables in
 * `src/security/device-gate.ts`, so a policy change has to be made twice on purpose):
 *
 * - LocalMesh (`serve` / `serve --rpc`): `aa.v3.LocalAdmin` requires a local admin caller; the 7 business
 *   services are open to local clients; `aa.v3.DeviceAdmin` is remote-only; unknown services are refused.
 * - RemoteMesh `normal` mode: an owner tunnel reaches every business method; a direct (tunnel-less) caller is
 *   reduced to the control-plane summary methods; an MCP principal is refused unless Cloud MCP is explicitly on
 *   and the method is on the MCP allowlist.
 * - RemoteMesh `encrypted` mode: every business call needs a sealed Noise_IK tunnel whose peer key is paired
 *   right now; a tunnel-less caller only reaches `aa.v3.DeviceAdmin`.
 * - Collaborators are refused for EVERY service/method while `AA_CONNECTOR_ALLOW_COLLABORATORS` is unset, in
 *   BOTH modes, before any per-method decision; a locally pinned `role = 'collaborator'` key stays a collaborator
 *   even when the router principal claims owner (shrink-only).
 * - Cloud MCP (`allowCloudMcp`) is off for a fresh binding and refuses every method; `aa.v3.Logs`,
 *   `aa.v3.Previews` and `aa.v3.Agents` are never reachable for MCP even when it is on.
 * - The service handlers act on the caller the interceptor resolved (`runWithCaller` → `getCurrentCaller()`), so an
 *   MCP token is refused by the handler itself (`aa.v3.Logs`, `aa.v3.Device/*`), and `aa.v3.DeviceAdmin` /
 *   `aa.v3.LocalAdmin` additionally classify MCP on their own. A business service called with no gate context would
 *   fall back to `local_client`, which is asserted here so the reliance on the interceptor stays explicit.
 *
 * Set `AUTHZ_MATRIX_DUMP=<path>` to also write the full caller × method matrix as Markdown (audit evidence).
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import type { AapHandler } from "@anywhere-labs/aap";
import { createAapMeshServices } from "@anywhere-labs/aap/meshcall";
import {
  MeshCallError,
  contractEntry,
  generateE2EKey,
  type E2EPeer,
  type RpcContext,
  type RpcLogger,
  type Tunnel,
} from "meshcall";

import { DeviceGate, type DeviceGateOptions } from "../src/security/device-gate.js";
import type { DeviceMode } from "../src/contracts/timeline-types.js";
import { LOCAL_MCP_TOOLS } from "../src/runtime/mcp/local-mcp-server.js";
import { DeviceAdminService } from "../src/services/device-admin-service.js";
import { DeviceService } from "../src/services/device-service.js";
import { LogsService } from "../src/services/logs-service.js";
import { LogStore } from "../src/storage/log-store.js";
import { StateDb, type ProfileBindingData } from "../src/storage/state-db.js";

const SERVER = "https://api.v3.example.test";
const OWNER_USER_ID = "usr_owner";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CONNECTOR_ROOT = path.resolve(__dirname, "..", "..");

// ---------------------------------------------------------------------------
// Entry-point enumeration (every MeshCall service × method the Connector mounts)
// ---------------------------------------------------------------------------

/** The 7 business services mounted on both meshes, plus the two admin services. */
const BUSINESS_SERVICES = [
  "aap.v1.Agents",
  "aap.v1.Sessions",
  "aa.v3.Agents",
  "aa.v3.Terminals",
  "aa.v3.Device",
  "aa.v3.Logs",
  "aa.v3.Previews",
] as const;
const LOCAL_ADMIN = "aa.v3.LocalAdmin";
const DEVICE_ADMIN = "aa.v3.DeviceAdmin";

/** Every (service, method) pair the Connector actually serves, taken from the generated contract + live AAP. */
function enumerateMethods(): Map<string, string[]> {
  const out = new Map<string, string[]>();
  const contract = JSON.parse(
    readFileSync(path.join(CONNECTOR_ROOT, "generated/aa-v3-connector.meshcall.json"), "utf8"),
  ) as { services: Array<{ name: string; methods: Array<{ name: string }> }> };
  for (const svc of contract.services) {
    out.set(svc.name, svc.methods.map((m) => m.name));
  }
  for (const svc of createAapMeshServices({} as unknown as AapHandler)) {
    const entry = contractEntry(svc) as { name: string; methods: Array<{ name: string }> };
    out.set(entry.name, entry.methods.map((m) => m.name));
  }
  return out;
}

/** Frozen copy of the served surface: the matrix below is exhaustive over it. */
const METHODS = enumerateMethods();
const ALL_PAIRS: Array<[string, string]> = [...METHODS].flatMap(([svc, methods]) =>
  methods.map((m): [string, string] => [svc, m]),
);

// --- policy mirrored by hand (deliberately NOT imported from the product) -------------------------------

/** `aa.v3.Device` methods a *cloud MCP* token may call when Cloud MCP is explicitly enabled. */
const MCP_DEVICE_METHODS = [
  "info",
  "status", // retained for older clients; absent from the served surface
  "get_settings",
  "list_projects",
  "list_clients",
  "list_paired_clients",
  "fs_list",
  "fs_stat",
  "fs_read",
  "fs_search",
  "git_status",
  "git_diff",
  "fs_write",
  "push_drive_file",
];
/** `aa.v3.Terminals` methods a cloud MCP token may call when Cloud MCP is explicitly enabled. */
const MCP_TERMINAL_METHODS = ["list", "create", "close", "exec_command", "read_output", "write_input"];
/** Services that always refuse MCP / control-plane direct calls, whatever the flags say. */
const NEVER_FOR_MCP = ["aa.v3.Agents", "aa.v3.Logs", "aa.v3.Previews"];
/** The only methods a tunnel-less (control-plane) caller may invoke in normal mode. */
const CONTROL_PLANE_SUMMARY: Array<[string, string]> = [
  ["aap.v1.Sessions", "get_sessions"],
  ["aap.v1.Agents", "get_agents"],
  ["aa.v3.Device", "info"],
  ["aa.v3.Device", "list_projects"],
];

function mcpMayCall(service: string, method: string): boolean {
  if (NEVER_FOR_MCP.includes(service)) return false;
  if (service === "aap.v1.Agents" || service === "aap.v1.Sessions") return true;
  if (service === "aa.v3.Device") return MCP_DEVICE_METHODS.includes(method);
  if (service === "aa.v3.Terminals") return MCP_TERMINAL_METHODS.includes(method);
  return false;
}

function isSummaryMethod(service: string, method: string): boolean {
  return CONTROL_PLANE_SUMMARY.some(([s, m]) => s === service && m === method);
}

// --- caller scenarios ----------------------------------------------------------------------------------

type Mode = "normal" | "encrypted";

interface Scenario {
  name: string;
  mode: Mode;
  surface: "local" | "remote";
  tunnel?: { principal: string; sealed: boolean };
  /** `"owner"` / `"collaborator"` pin locally by pairing this generated key with that role. */
  peerKeyRole?: "owner" | "collaborator" | "unpaired";
  /** Kept out of the local DB to simulate "pairing record deleted". */
  tokenPrincipal?: string | null;
  allowCloudMcp?: boolean;
  allowCollaborators?: boolean;
  /** Simulate a device that is signed in but not enrolled online (no binding). */
  withoutBinding?: boolean;
  /** Called after the gate is built, to simulate revocation. */
  afterGate?: (gate: DeviceGate, ctx: ScenarioDb) => void;
  /** `metadata["aa-caller"]` value the call carries (the legacy MCP marker). */
  metadataCaller?: "mcp";
  /** Independent restatement of the expected decision: `null` = allowed, otherwise the refusal reason. */
  expect: (service: string, method: string) => string | null;
  /** Whether this scenario is expected to allow at least one method (guards against a vacuous matrix). */
  expectsAllows?: boolean;
}

interface ScenarioDb {
  stateDb: StateDb;
  dir: string;
  profileId: string;
  deviceId: string;
  ownerKey: string;
  collaboratorKey: string;
  unpairedKey: string;
}

const OWNER_TUNNEL = { principal: "user:usr_owner/client:desktop_1", sealed: false };
const COLLAB_TUNNEL = { principal: "share:dsh_1/user:usr_bob/client:web_bob", sealed: false };

const DENY_COLLABORATOR = "collaborator_disabled";
const DENY_LOCAL_ONLY = "local_only_service";
const DENY_REMOTE_ONLY = "remote_only_service";
const DENY_LOCAL_ADMIN_REQUIRED = "local_admin_required";
const DENY_MCP_FORBIDDEN = "mcp_forbidden";
const DENY_MCP_DISABLED = "mcp_disabled";
const DENY_E2E_REQUIRED = "e2e_peer_required";
const DENY_NOT_PAIRED = "client_not_paired";
const DENY_NOT_BOUND = "device_not_bound";
const DENY_TUNNEL_FORBIDDEN = "tunnel_forbidden";
const DENY_SERVICE_NOT_ALLOWED = "service_not_allowed";

/** Every method of every business service: used by the "allow everything" owner expectations. */
function allBusiness(): Array<[string, string]> {
  return ALL_PAIRS.filter(([svc]) => BUSINESS_SERVICES.includes(svc as (typeof BUSINESS_SERVICES)[number]));
}

const SCENARIOS: Scenario[] = [
  // ── LocalMesh ────────────────────────────────────────────────────────────────────────────────────────────
  {
    name: "local_client",
    expectsAllows: true,
    mode: "normal",
    surface: "local",
    tokenPrincipal: "local_client:cli",
    expect: (service) => {
      if (service === LOCAL_ADMIN) return DENY_LOCAL_ADMIN_REQUIRED;
      if (service === DEVICE_ADMIN) return DENY_REMOTE_ONLY;
      if (BUSINESS_SERVICES.includes(service as (typeof BUSINESS_SERVICES)[number])) return null;
      return DENY_SERVICE_NOT_ALLOWED;
    },
  },
  {
    name: "local_admin",
    expectsAllows: true,
    mode: "normal",
    surface: "local",
    tokenPrincipal: "local_admin",
    expect: (service) => {
      if (service === LOCAL_ADMIN) return null;
      if (service === DEVICE_ADMIN) return DENY_REMOTE_ONLY;
      if (BUSINESS_SERVICES.includes(service as (typeof BUSINESS_SERVICES)[number])) return null;
      return DENY_SERVICE_NOT_ALLOWED;
    },
  },
  {
    // A call on the router's `local` basic-auth user carries no token principal; the Connector treats that as
    // admin. This is the documented local threat model: holding that credential == owning the device.
    name: "local_router_basic_user",
    expectsAllows: true,
    mode: "normal",
    surface: "local",
    tokenPrincipal: null,
    expect: (service) => {
      if (service === LOCAL_ADMIN) return null;
      if (service === DEVICE_ADMIN) return DENY_REMOTE_ONLY;
      if (BUSINESS_SERVICES.includes(service as (typeof BUSINESS_SERVICES)[number])) return null;
      return DENY_SERVICE_NOT_ALLOWED;
    },
  },

  // ── RemoteMesh, normal mode ─────────────────────────────────────────────────────────────────────────────
  {
    name: "owner_tunnel_normal",
    expectsAllows: true,
    mode: "normal",
    surface: "remote",
    tunnel: OWNER_TUNNEL,
    expect: (service) => {
      if (service === LOCAL_ADMIN) return DENY_LOCAL_ONLY;
      if (service === DEVICE_ADMIN) return DENY_TUNNEL_FORBIDDEN;
      if (BUSINESS_SERVICES.includes(service as (typeof BUSINESS_SERVICES)[number])) return null;
      return DENY_SERVICE_NOT_ALLOWED;
    },
  },
  {
    name: "collaborator_tunnel_normal",
    mode: "normal",
    surface: "remote",
    tunnel: COLLAB_TUNNEL,
    expect: () => DENY_COLLABORATOR,
  },
  {
    name: "mcp_cloud_default_off",
    mode: "normal",
    surface: "remote",
    tokenPrincipal: "mcp:cloud_agent",
    allowCloudMcp: false,
    expect: (service, method) => {
      if (service === LOCAL_ADMIN) return DENY_LOCAL_ONLY;
      if (service === DEVICE_ADMIN) return DENY_MCP_FORBIDDEN;
      if (BUSINESS_SERVICES.includes(service as (typeof BUSINESS_SERVICES)[number])) {
        return mcpMayCall(service, method) ? DENY_MCP_DISABLED : DENY_MCP_FORBIDDEN;
      }
      return DENY_SERVICE_NOT_ALLOWED;
    },
  },
  {
    name: "mcp_cloud_enabled",
    expectsAllows: true,
    mode: "normal",
    surface: "remote",
    tokenPrincipal: "mcp:cloud_agent",
    allowCloudMcp: true,
    expect: (service, method) => {
      if (service === LOCAL_ADMIN) return DENY_LOCAL_ONLY;
      if (service === DEVICE_ADMIN) return DENY_MCP_FORBIDDEN;
      if (BUSINESS_SERVICES.includes(service as (typeof BUSINESS_SERVICES)[number])) {
        return mcpMayCall(service, method) ? null : DENY_MCP_FORBIDDEN;
      }
      return DENY_SERVICE_NOT_ALLOWED;
    },
  },
  {
    // Documented behaviour of `resolveCaller`: `metadata["aa-caller"]="mcp"` is honoured even without a token
    // principal, so a control-plane-issued MCP token that lost its `mcp:` prefix still lands on the MCP rules.
    name: "mcp_metadata_only",
    mode: "normal",
    surface: "remote",
    tokenPrincipal: null,
    allowCloudMcp: false,
    metadataCaller: "mcp",
    expect: (service, method) => {
      if (service === LOCAL_ADMIN) return DENY_LOCAL_ONLY;
      if (service === DEVICE_ADMIN) return DENY_MCP_FORBIDDEN;
      if (BUSINESS_SERVICES.includes(service as (typeof BUSINESS_SERVICES)[number])) {
        return mcpMayCall(service, method) ? DENY_MCP_DISABLED : DENY_MCP_FORBIDDEN;
      }
      return DENY_SERVICE_NOT_ALLOWED;
    },
  },
  {
    name: "control_plane_normal",
    expectsAllows: true,
    mode: "normal",
    surface: "remote",
    tokenPrincipal: null,
    expect: (service, method) => {
      if (service === LOCAL_ADMIN) return DENY_LOCAL_ONLY;
      if (service === DEVICE_ADMIN) return null;
      if (BUSINESS_SERVICES.includes(service as (typeof BUSINESS_SERVICES)[number])) {
        return isSummaryMethod(service, method) ? null : DENY_MCP_FORBIDDEN;
      }
      return DENY_SERVICE_NOT_ALLOWED;
    },
  },
  {
    name: "owner_tunnel_device_not_bound",
    mode: "normal",
    surface: "remote",
    tunnel: OWNER_TUNNEL,
    withoutBinding: true,
    expect: (service) => {
      if (service === LOCAL_ADMIN) return DENY_LOCAL_ONLY;
      // DeviceAdmin is checked before the binding gate: the control-plane channel stays reachable on a device
      // that lost its binding. Tunnels are refused before that check.
      if (service === DEVICE_ADMIN) return DENY_TUNNEL_FORBIDDEN;
      if (BUSINESS_SERVICES.includes(service as (typeof BUSINESS_SERVICES)[number])) return DENY_NOT_BOUND;
      return DENY_SERVICE_NOT_ALLOWED;
    },
  },

  // ── RemoteMesh, encrypted mode ──────────────────────────────────────────────────────────────────────────
  {
    name: "owner_e2e_encrypted",
    expectsAllows: true,
    mode: "encrypted",
    surface: "remote",
    tunnel: { principal: "user:usr_owner/client:ios_1", sealed: true },
    peerKeyRole: "owner",
    expect: (service) => {
      if (service === LOCAL_ADMIN) return DENY_LOCAL_ONLY;
      if (service === DEVICE_ADMIN) return DENY_TUNNEL_FORBIDDEN;
      if (BUSINESS_SERVICES.includes(service as (typeof BUSINESS_SERVICES)[number])) return null;
      return DENY_SERVICE_NOT_ALLOWED;
    },
  },
  {
    name: "collaborator_e2e_encrypted",
    mode: "encrypted",
    surface: "remote",
    tunnel: { principal: "share:dsh_1/user:usr_bob/client:web_bob", sealed: true },
    peerKeyRole: "collaborator",
    expect: () => DENY_COLLABORATOR,
  },
  {
    // Compromised control plane hands an OWNER principal to a key that is locally pinned as collaborator.
    name: "collaborator_key_owner_principal",
    mode: "encrypted",
    surface: "remote",
    tunnel: { principal: "user:usr_owner/client:spoofed", sealed: true },
    peerKeyRole: "collaborator",
    expect: () => DENY_COLLABORATOR,
  },
  {
    // ...and the reverse: an owner-pinned key that arrives on a `share:` principal is still a collaborator.
    name: "owner_key_share_principal",
    mode: "encrypted",
    surface: "remote",
    tunnel: { principal: COLLAB_TUNNEL.principal, sealed: true },
    peerKeyRole: "owner",
    expect: () => DENY_COLLABORATOR,
  },
  {
    // Fresh key, no pairing row: the E2E handshake may complete but every business call is refused.
    name: "unpaired_e2e_encrypted",
    mode: "encrypted",
    surface: "remote",
    tunnel: { principal: "user:usr_owner/client:unknown", sealed: true },
    peerKeyRole: "unpaired",
    expect: (service) => {
      if (service === LOCAL_ADMIN) return DENY_LOCAL_ONLY;
      if (service === DEVICE_ADMIN) return DENY_TUNNEL_FORBIDDEN;
      if (BUSINESS_SERVICES.includes(service as (typeof BUSINESS_SERVICES)[number])) return DENY_NOT_PAIRED;
      return DENY_SERVICE_NOT_ALLOWED;
    },
  },
  {
    // A tunnel-less caller in encrypted mode never reaches business content, not even the summary methods.
    name: "control_plane_encrypted",
    expectsAllows: true,
    mode: "encrypted",
    surface: "remote",
    tokenPrincipal: null,
    expect: (service, method) => {
      if (service === LOCAL_ADMIN) return DENY_LOCAL_ONLY;
      if (service === DEVICE_ADMIN) return null;
      if (BUSINESS_SERVICES.includes(service as (typeof BUSINESS_SERVICES)[number])) {
        return DENY_E2E_REQUIRED;
      }
      void method;
      return DENY_SERVICE_NOT_ALLOWED;
    },
  },
  {
    // Pairing row deleted after the key was revoked: the gate reports revocation, not "not paired".
    name: "revoked_e2e_peer_encrypted",
    mode: "encrypted",
    surface: "remote",
    tunnel: { principal: "user:usr_owner/client:ios_1", sealed: true },
    peerKeyRole: "owner",
    afterGate: (gate, ctx) => {
      gate.revokeClient(ctx.profileId, ctx.ownerKey);
    },
    expect: (service) => {
      if (service === LOCAL_ADMIN) return DENY_LOCAL_ONLY;
      if (service === DEVICE_ADMIN) return DENY_TUNNEL_FORBIDDEN;
      if (BUSINESS_SERVICES.includes(service as (typeof BUSINESS_SERVICES)[number])) return "client_revoked";
      return DENY_SERVICE_NOT_ALLOWED;
    },
  },
];

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

const silentLogger: RpcLogger = {
  debug: () => undefined,
  info: () => undefined,
  warning: () => undefined,
  error: () => undefined,
  log: () => undefined,
  bind: () => silentLogger,
};

function makeTempDir(t: test.TestContext): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), "aa-v3-authz-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}


const DEVICE_KEY = await generateE2EKey();

/** Build a complete binding row; `overrides` may omit nothing because defaults fill every required field. */
function bind(
  stateDb: StateDb,
  profileId: string,
  overrides: Partial<ProfileBindingData> & { mode: DeviceMode; deviceId: string },
): void {
  stateDb.upsertProfileBinding(profileId, SERVER, OWNER_USER_ID, {
    enrollOnline: true,
    e2ePublicKey: DEVICE_KEY.publicKey,
    e2ePrivateKey: DEVICE_KEY.privateKey,
    allowMcp: false,
    deviceName: "Alice Mac",
    ...overrides,
  });
}

function makeCtx(opts: {
  service: string;
  method: string;
  tunnel?: { principal: string; sealed: boolean } | null;
  peerKey?: string | null;
  tokenPrincipal?: string | null;
  metadata?: Record<string, string>;
}): RpcContext {
  const tunnel: Tunnel | null = opts.tunnel
    ? { id: `tun_${opts.service}_${opts.method}`, principal: opts.tunnel.principal, scopes: [], sealed: opts.tunnel.sealed }
    : null;
  const e2e: E2EPeer | null =
    opts.peerKey && tunnel
      ? {
          protocol: "Noise_IK_25519_AESGCM_SHA256",
          peerKey: opts.peerKey,
          pairingId: null,
          session: "sess-authz",
          tunnel,
        }
      : null;
  const trailers: Record<string, string> = {};
  return {
    service: opts.service,
    method: opts.method,
    callId: `call_${opts.service}_${opts.method}`,
    metadata: Object.freeze({ ...(opts.metadata ?? {}) }),
    signal: new AbortController().signal,
    deadlineMs: null,
    remainingMs: () => null,
    idempotencyKey: null,
    instanceId: "dev-authz",
    tokenPrincipal: opts.tokenPrincipal ?? null,
    tunnel,
    e2e,
    logger: silentLogger,
    setTrailer: (k: string, v: string) => {
      trailers[k] = v;
    },
    get trailers() {
      return Object.freeze({ ...trailers });
    },
  } as RpcContext;
}

async function buildScenario(
  t: test.TestContext,
  scenario: Scenario,
): Promise<{ gate: DeviceGate; db: ScenarioDb; call: (service: string, method: string) => Promise<string | null> }> {
  const dir = makeTempDir(t);
  const stateDb = new StateDb(dir);
  t.after(() => stateDb.close());

  const profileId = "prof-authz";
  const deviceId = "dev-authz";
  const deviceKey = await generateE2EKey();
  const ownerKeyObj = await generateE2EKey();
  const collaboratorKeyObj = await generateE2EKey();
  const unpairedKeyObj = await generateE2EKey();

  stateDb.upsertProfileAuth(profileId, SERVER, OWNER_USER_ID, {
    accessToken: "tok",
    refreshToken: "ref",
    accessLevel: "full",
    user: { id: OWNER_USER_ID, email: "alice@example.test", name: "Alice Owner" },
  });
  if (!scenario.withoutBinding) {
    bind(stateDb, profileId, {
    enrollOnline: true,
    mode: scenario.mode,
    deviceId,
    e2ePublicKey: deviceKey.publicKey,
    e2ePrivateKey: deviceKey.privateKey,
    allowMcp: false,
    // A fresh binding never grants Cloud MCP; only an explicit opt-in does.
      allowCloudMcp: scenario.allowCloudMcp === true,
    deviceName: "Alice Mac",
  });
  }
  stateDb.setActiveProfileId(profileId);

  if (scenario.mode === "encrypted") {
    stateDb.upsertPairedClient({
      profileId,
      clientPubKey: ownerKeyObj.publicKey,
      clientLabel: "Alice iPhone",
      platform: "ios",
      role: "owner",
    });
    stateDb.upsertPairedClient({
      profileId,
      clientPubKey: collaboratorKeyObj.publicKey,
      clientLabel: "Bob Chrome",
      platform: "web",
      role: "collaborator",
      shareId: "dsh_1",
      userId: "usr_bob",
      userDisplayName: "Bob",
    });
  }

  const gateOptions: DeviceGateOptions = {
    stateDb,
    ...(scenario.allowCollaborators !== undefined ? { allowCollaborators: scenario.allowCollaborators } : {}),
  };
  const gate = new DeviceGate(gateOptions);
  t.after(() => gate.dispose());

  const db: ScenarioDb = {
    stateDb,
    dir,
    profileId,
    deviceId,
    ownerKey: ownerKeyObj.publicKey,
    collaboratorKey: collaboratorKeyObj.publicKey,
    unpairedKey: unpairedKeyObj.publicKey,
  };

  scenario.afterGate?.(gate, db);

  const interceptor =
    scenario.surface === "local" ? gate.createLocalInterceptor() : gate.createRemoteInterceptor();

  const peerKey =
    scenario.peerKeyRole === "owner"
      ? ownerKeyObj.publicKey
      : scenario.peerKeyRole === "collaborator"
        ? collaboratorKeyObj.publicKey
        : scenario.peerKeyRole === "unpaired"
          ? unpairedKeyObj.publicKey
          : null;

  const call = async (service: string, method: string): Promise<string | null> => {
    const ctx = makeCtx({
      service,
      method,
      tunnel: scenario.tunnel ?? null,
      peerKey,
      tokenPrincipal: scenario.tokenPrincipal ?? null,
      ...(scenario.metadataCaller ? { metadata: { "aa-caller": scenario.metadataCaller } } : {}),
    });
    try {
      await interceptor(ctx, {}, async () => ({ ok: true }));
      return null;
    } catch (err) {
      if (!(err instanceof MeshCallError)) throw err;
      const reason = err.details?.reason;
      return typeof reason === "string" ? reason : `code:${err.code}`;
    }
  };

  return { gate, db, call };
}

// ---------------------------------------------------------------------------
// The matrix
// ---------------------------------------------------------------------------

const DUMP_PATH = process.env.AUTHZ_MATRIX_DUMP;
const dump: string[] = [];

if (DUMP_PATH) {
  dump.push("# caller × method 授权矩阵（DeviceGate 实证）", "");
  dump.push(`服务 ${METHODS.size} 个，方法 ${ALL_PAIRS.length} 个，调用方场景 ${SCENARIOS.length} 个。`, "");
}

for (const scenario of SCENARIOS) {
  test(`authz matrix — ${scenario.name} (${scenario.mode}/${scenario.surface})`, async (t) => {
    const { call } = await buildScenario(t, scenario);
    const rows: Array<{ service: string; method: string; actual: string | null; expected: string | null }> = [];

    for (const [service, method] of ALL_PAIRS) {
      const expected = scenario.expect(service, method);
      const actual = await call(service, method);
      rows.push({ service, method, actual, expected });
    }

    const mismatches = rows.filter((r) => r.actual !== r.expected);
    assert.deepEqual(
      mismatches.map((m) => `${m.service}/${m.method}: expected ${String(m.expected)} got ${String(m.actual)}`),
      [],
      `authorization decision drifted for scenario ${scenario.name}`,
    );

    // The matrix must never be vacuous.
    assert.equal(rows.length, ALL_PAIRS.length, "matrix must cover every served method");
    if (scenario.expectsAllows) {
      assert.ok(
        rows.some((r) => r.actual === null),
        `${scenario.name} should allow at least one method`,
      );
    } else {
      assert.ok(
        rows.every((r) => r.actual !== null),
        `${scenario.name} should refuse every method`,
      );
    }

    if (DUMP_PATH) {
      const allowed = rows.filter((r) => r.actual === null);
      const denied = rows.filter((r) => r.actual !== null);
      dump.push(`## ${scenario.name}`, "", `- mode: \`${scenario.mode}\`，surface: \`${scenario.surface}\``);
      dump.push(`- 放行 ${allowed.length} / ${rows.length}，拒绝 ${denied.length}`, "");
      if (allowed.length > 0) {
        dump.push("放行明细：", "");
        const byService = new Map<string, string[]>();
        for (const r of allowed) {
          const arr = byService.get(r.service) ?? [];
          arr.push(r.method);
          byService.set(r.service, arr);
        }
        for (const [svc, ms] of byService) {
          dump.push(`- \`${svc}\`：${ms.join(", ")}`);
        }
        dump.push("");
      }
      if (denied.length > 0) {
        dump.push("拒绝明细（按 reason）：", "");
        const byReason = new Map<string, string[]>();
        for (const r of denied) {
          const list = byReason.get(String(r.actual)) ?? [];
          list.push(`${r.service}/${r.method}`);
          byReason.set(String(r.actual), list);
        }
        for (const [reason, list] of byReason) {
          dump.push(`- \`${reason}\`（${list.length}）：${list.join(", ")}`);
        }
        dump.push("");
      }
    }
  });
}

test("authz matrix dump is written when AUTHZ_MATRIX_DUMP is set", () => {
  if (!DUMP_PATH) return;
  writeFileSync(DUMP_PATH, `${dump.join("\n")}\n`);
  assert.ok(dump.length > SCENARIOS.length);
});

// ---------------------------------------------------------------------------
// Named invariants (the four regressions this work was asked to confirm)
// ---------------------------------------------------------------------------

test("invariant: collaborator refused for EVERY service/method by default, in both modes", async (t) => {
  for (const mode of ["normal", "encrypted"] as Mode[]) {
    for (const sealed of [false, true]) {
      const dir = makeTempDir(t);
      const stateDb = new StateDb(dir);
      t.after(() => stateDb.close());
      const deviceKey = await generateE2EKey();
      const collabKey = await generateE2EKey();
      stateDb.upsertProfileAuth("p", SERVER, OWNER_USER_ID, {
        accessToken: "t",
        refreshToken: "r",
        accessLevel: "full",
        user: { id: OWNER_USER_ID, email: "a@b.test", name: "Alice" },
      });
      bind(stateDb, "p", {
    enrollOnline: true,
    mode,
    deviceId: "dev",
    e2ePublicKey: deviceKey.publicKey,
    e2ePrivateKey: deviceKey.privateKey,
    allowMcp: true,
    allowCloudMcp: true,
  });
      stateDb.setActiveProfileId("p");
      stateDb.upsertPairedClient({
        profileId: "p",
        clientPubKey: collabKey.publicKey,
        clientLabel: "Bob",
        role: "collaborator",
        shareId: "dsh_x",
        userId: "usr_bob",
      });
      const gate = new DeviceGate({ stateDb });
      t.after(() => gate.dispose());
      assert.equal(
        gate.authorizeE2EPeer({
          protocol: "Noise_IK_25519_AESGCM_SHA256",
          peerKey: collabKey.publicKey,
          pairingId: null,
          session: "s",
          tunnel: { id: "tun", principal: "share:dsh_x/user:usr_bob/client:web", scopes: [], sealed: true },
        }),
        false,
        "a locally pinned collaborator key must not even complete the E2E handshake",
      );
      const interceptor = gate.createRemoteInterceptor();
      for (const [service, method] of ALL_PAIRS) {
        const ctx = makeCtx({
          service,
          method,
          tunnel: { principal: "share:dsh_x/user:usr_bob/client:web", sealed },
          peerKey: mode === "encrypted" ? collabKey.publicKey : null,
        });
        await assert.rejects(
          () => interceptor(ctx, {}, async () => ({ ok: true })),
          (err: unknown) =>
            err instanceof MeshCallError && err.details?.reason === "collaborator_disabled",
          `${mode}/${service}/${method} must be refused for a collaborator`,
        );
      }
    }
  }
});

test("invariant: Cloud MCP is off by default and refuses every method", async (t) => {
  const dir = makeTempDir(t);
  const stateDb = new StateDb(dir);
  t.after(() => stateDb.close());
  stateDb.upsertProfileAuth("p", SERVER, OWNER_USER_ID, {
    accessToken: "t",
    refreshToken: "r",
    accessLevel: "full",
    user: { id: OWNER_USER_ID, email: "a@b.test", name: "Alice" },
  });
  // Enrollment that never recorded a Cloud MCP decision: must read as OFF.
  bind(stateDb, "p", {
    enrollOnline: true,
    mode: "normal",
    deviceId: "dev",
    allowMcp: true,
    deviceName: "Alice Mac",
  });
  stateDb.setActiveProfileId("p");
  assert.equal(
    stateDb.getEffectiveAllowCloudMcp(stateDb.getProfile("p")?.binding ?? null),
    false,
    "a binding without an explicit allow_cloud_mcp decision must be OFF",
  );
  assert.equal(stateDb.getProfile("p")?.binding?.allowCloudMcp, undefined);

  const gate = new DeviceGate({ stateDb });
  t.after(() => gate.dispose());
  const interceptor = gate.createRemoteInterceptor();
  for (const [service, method] of ALL_PAIRS) {
    const ctx = makeCtx({ service, method, tokenPrincipal: "mcp:cloud_agent" });
    await assert.rejects(
      () => interceptor(ctx, {}, async () => ({ ok: true })),
      (err: unknown) => {
        assert.ok(err instanceof MeshCallError, `${service}/${method} must raise a MeshCallError`);
        // aa.v3.LocalAdmin is refused earlier (remote-only service); everything else must cite MCP.
        assert.ok(
          ["mcp_disabled", "mcp_forbidden", "local_only_service"].includes(String(err.details?.reason)),
          `${service}/${method} refused with an unexpected reason ${String(err.details?.reason)}`,
        );
        return true;
      },
      `${service}/${method} must be refused while Cloud MCP is off`,
    );
  }
});

test("invariant: an MCP token can never reach aa.v3.Logs / aa.v3.Previews / aa.v3.Agents, even with Cloud MCP on", async (t) => {
  const dir = makeTempDir(t);
  const stateDb = new StateDb(dir);
  t.after(() => stateDb.close());
  stateDb.upsertProfileAuth("p", SERVER, OWNER_USER_ID, {
    accessToken: "t",
    refreshToken: "r",
    accessLevel: "full",
    user: { id: OWNER_USER_ID, email: "a@b.test", name: "Alice" },
  });
  bind(stateDb, "p", {
    enrollOnline: true,
    mode: "normal",
    deviceId: "dev",
    allowMcp: true,
    allowCloudMcp: true,
    deviceName: "Alice Mac",
  });
  stateDb.setActiveProfileId("p");
  const gate = new DeviceGate({ stateDb });
  t.after(() => gate.dispose());
  const interceptor = gate.createRemoteInterceptor();

  for (const service of ["aa.v3.Logs", "aa.v3.Previews", "aa.v3.Agents"] as const) {
    for (const method of METHODS.get(service) ?? []) {
      await assert.rejects(
        () =>
          interceptor(
            makeCtx({ service, method, tokenPrincipal: "mcp:cloud_agent" }),
            {},
            async () => ({ ok: true }),
          ),
        (err: unknown) => err instanceof MeshCallError && err.details?.reason === "mcp_forbidden",
        `MCP must not reach ${service}/${method}`,
      );
    }
  }
  // ...while the allowlisted read paths still work, so the deny above is not an accident of "everything fails".
  await interceptor(
    makeCtx({ service: "aa.v3.Device", method: "info", tokenPrincipal: "mcp:cloud_agent" }),
    {},
    async () => ({ ok: true }),
  );
  await interceptor(
    makeCtx({ service: "aap.v1.Sessions", method: "get_sessions", tokenPrincipal: "mcp:cloud_agent" }),
    {},
    async () => ({ ok: true }),
  );
});

test("invariant: local client and LocalAdmin are unaffected by the collaborator switch", async (t) => {
  for (const allowCollaborators of [false, true]) {
    const dir = makeTempDir(t);
    const stateDb = new StateDb(dir);
    t.after(() => stateDb.close());
    stateDb.upsertProfileAuth("p", SERVER, OWNER_USER_ID, {
      accessToken: "t",
      refreshToken: "r",
      accessLevel: "full",
      user: { id: OWNER_USER_ID, email: "a@b.test", name: "Alice" },
    });
    bind(stateDb, "p", {
    enrollOnline: true,
    mode: "normal",
    deviceId: "dev",
    allowMcp: false,
  });
    stateDb.setActiveProfileId("p");
    const gate = new DeviceGate({ stateDb, allowCollaborators });
    t.after(() => gate.dispose());
    const local = gate.createLocalInterceptor();

    // Local admin keeps every LocalAdmin method.
    for (const method of METHODS.get(LOCAL_ADMIN) ?? []) {
      await local(
        makeCtx({ service: LOCAL_ADMIN, method, tokenPrincipal: "local_admin" }),
        {},
        async () => ({ ok: true }),
      );
    }
    // Local clients keep every business method and never get LocalAdmin.
    for (const [service, method] of allBusiness()) {
      await local(
        makeCtx({ service, method, tokenPrincipal: "local_client:desktop" }),
        {},
        async () => ({ ok: true }),
      );
    }
    await assert.rejects(
      () =>
        local(
          makeCtx({ service: LOCAL_ADMIN, method: "shutdown", tokenPrincipal: "local_client:desktop" }),
          {},
          async () => ({ ok: true }),
        ),
      (err: unknown) => err instanceof MeshCallError && err.details?.reason === "local_admin_required",
    );
  }
});

test("defense in depth: the gate's caller identity is what the service handlers act on", async (t) => {
  const dir = makeTempDir(t);
  const stateDb = new StateDb(dir);
  t.after(() => stateDb.close());
  stateDb.upsertProfileAuth("p", SERVER, OWNER_USER_ID, {
    accessToken: "t",
    refreshToken: "r",
    accessLevel: "full",
    user: { id: OWNER_USER_ID, email: "a@b.test", name: "Alice" },
  });
  bind(stateDb, "p", { mode: "normal", deviceId: "dev", allowMcp: true, allowCloudMcp: true });
  stateDb.setActiveProfileId("p");

  const logStore = new LogStore(dir);
  const logs = new LogsService({ logStore });
  const device = new DeviceService({ stateDb, dataDir: dir });
  const gate = new DeviceGate({ stateDb });
  t.after(() => gate.dispose());
  const interceptor = gate.createRemoteInterceptor();

  // Real composition: the interceptor resolves the caller, then the *actual* service handler runs and applies its
  // own `defaultResolveCaller` → `getCurrentCaller()` guard. An MCP token is refused by the handler itself.
  const logsCtx = makeCtx({ service: "aa.v3.Logs", method: "list", tokenPrincipal: "mcp:cloud_agent" });
  await assert.rejects(
    () => interceptor(logsCtx, {}, () => logs.list(undefined, undefined, undefined, undefined, logsCtx)),
    (err: unknown) => err instanceof MeshCallError && err.details?.reason === "mcp_forbidden",
  );

  const deviceCtx = makeCtx({ service: "aa.v3.Device", method: "update_settings", tokenPrincipal: "mcp:cloud_agent" });
  await assert.rejects(
    () =>
      interceptor(deviceCtx, {}, () =>
        device.update_settings(undefined, undefined, undefined, "evil", undefined, undefined, deviceCtx),
      ),
    (err: unknown) => err instanceof MeshCallError && err.details?.reason === "mcp_forbidden",
  );

  // The same handlers do serve a legitimate tunnel owner, so the denials above are not "service always throws".
  const ownerCtx = makeCtx({
    service: "aa.v3.Device",
    method: "info",
    tunnel: { principal: "user:usr_owner/client:desktop", sealed: false },
  });
  const info = (await interceptor(ownerCtx, {}, () => device.info(ownerCtx))) as { device_name?: string };
  assert.equal(info.device_name, "Alice Mac");

  // Documented limitation: called with NO gate-derived caller in AsyncLocalStorage, a business service's fallback
  // resolver does not recognise an MCP-shaped token principal and would classify it as a local client. Both mounts
  // install the interceptor, so this path is unreachable in production; it is asserted here so the reliance is
  // explicit rather than accidental.
  const bareCtx = makeCtx({ service: "aa.v3.Logs", method: "list", tokenPrincipal: "mcp:cloud_agent" });
  const bare = await logs.list(undefined, undefined, undefined, undefined, bareCtx);
  assert.deepEqual(bare, { entries: [], has_more: false });
});

test("defense in depth: aa.v3.DeviceAdmin refuses every non-control-plane caller", async (t) => {
  const dir = makeTempDir(t);
  const stateDb = new StateDb(dir);
  t.after(() => stateDb.close());
  stateDb.upsertProfileAuth("p", SERVER, OWNER_USER_ID, {
    accessToken: "t",
    refreshToken: "r",
    accessLevel: "full",
    user: { id: OWNER_USER_ID, email: "a@b.test", name: "Alice" },
  });
  bind(stateDb, "p", { mode: "normal", deviceId: "dev" });
  stateDb.setActiveProfileId("p");

  const service = new DeviceAdminService({
    pairing: { list: () => [], resolvePairing: () => undefined } as never,
    controller: {
      getActiveProfile: () => null,
      renameDevice: () => undefined,
      closeTunnelSessions: () => 0,
      revokeCollaboratorClients: () => ({ revokedClients: 0, closedSessions: 0 }),
      checkUpdate: () => ({
        current_version: "3.0.0",
        latest_version: null,
        update_available: false,
        checked_at: new Date().toISOString(),
        release_url: null,
      }),
    } as never,
  });

  // MCP is named explicitly; every other non-control-plane identity is refused as control_plane_only.
  await assert.rejects(
    () => service.ping(makeCtx({ service: DEVICE_ADMIN, method: "ping", tokenPrincipal: "mcp:cloud_agent" })),
    (err: unknown) => err instanceof MeshCallError && err.details?.reason === "mcp_forbidden",
  );
  for (const principal of ["local_client:cli", "local_admin"] as const) {
    await assert.rejects(
      () => service.ping(makeCtx({ service: DEVICE_ADMIN, method: "ping", tokenPrincipal: principal })),
      (err: unknown) =>
        err instanceof MeshCallError &&
        err.details?.reason === "control_plane_only" &&
        err.details?.caller_kind === "local_client",
      `DeviceAdmin/ping must refuse ${principal}`,
    );
  }
  // Control plane (no tunnel, no mcp/local principal) is the only accepted caller.
  const res = await service.ping(makeCtx({ service: DEVICE_ADMIN, method: "ping" }));
  assert.equal(res.ok, true);
});

test("invariant: e2e pinning is shrink-only (local pairing decides the role, not the principal)", async (t) => {
  const dir = makeTempDir(t);
  const stateDb = new StateDb(dir);
  t.after(() => stateDb.close());
  const deviceKey = await generateE2EKey();
  const ownerKey = await generateE2EKey();
  const collabKey = await generateE2EKey();
  stateDb.upsertProfileAuth("p", SERVER, OWNER_USER_ID, {
    accessToken: "t",
    refreshToken: "r",
    accessLevel: "full",
    user: { id: OWNER_USER_ID, email: "a@b.test", name: "Alice" },
  });
  bind(stateDb, "p", {
    enrollOnline: true,
    mode: "encrypted",
    deviceId: "dev",
    e2ePublicKey: deviceKey.publicKey,
    e2ePrivateKey: deviceKey.privateKey,
    allowMcp: false,
  });
  stateDb.setActiveProfileId("p");
  stateDb.upsertPairedClient({ profileId: "p", clientPubKey: ownerKey.publicKey, clientLabel: "Owner", role: "owner" });
  stateDb.upsertPairedClient({
    profileId: "p",
    clientPubKey: collabKey.publicKey,
    clientLabel: "Collab",
    role: "collaborator",
    shareId: "dsh_1",
    userId: "usr_bob",
  });

  const gate = new DeviceGate({ stateDb });
  t.after(() => gate.dispose());

  // Owner principal + collaborator-pinned key => collaborator.
  const spoofCtx = makeCtx({
    service: "aap.v1.Sessions",
    method: "get_sessions",
    tunnel: { principal: "user:usr_owner/client:spoofed", sealed: true },
    peerKey: collabKey.publicKey,
  });
  assert.equal(gate.resolveCaller("remote", spoofCtx).role, "collaborator");

  // Share principal + owner-pinned key => collaborator (the principal alone is enough to downgrade).
  const shareCtx = makeCtx({
    service: "aap.v1.Sessions",
    method: "get_sessions",
    tunnel: { principal: "share:dsh_1/user:usr_bob/client:web", sealed: true },
    peerKey: ownerKey.publicKey,
  });
  assert.equal(gate.resolveCaller("remote", shareCtx).role, "collaborator");

  // Plain owner tunnel (normal mode) => owner.
  const ownerCtx = makeCtx({
    service: "aap.v1.Sessions",
    method: "get_sessions",
    tunnel: { principal: "user:usr_owner/client:desktop", sealed: false },
  });
  assert.equal(gate.resolveCaller("remote", ownerCtx).role, "owner");

  // The reverse check that matters for forgery: a *plain* (unsealed) tunnel whose principal is not a share
  // principal is trusted as owner in normal mode. Documented in the report: normal mode has no local identity
  // proof, so the role comes from the router-issued principal alone.
  const forgedOwnerCtx = makeCtx({
    service: "aap.v1.Sessions",
    method: "get_sessions",
    tunnel: { principal: "user:anybody/client:anything", sealed: false },
  });
  assert.equal(gate.resolveCaller("remote", forgedOwnerCtx).role, "owner");
});

test("invariant: no active binding => remote business calls are refused", async (t) => {
  const dir = makeTempDir(t);
  const stateDb = new StateDb(dir);
  t.after(() => stateDb.close());
  stateDb.upsertProfileAuth("p", SERVER, OWNER_USER_ID, {
    accessToken: "t",
    refreshToken: "r",
    accessLevel: "full",
    user: { id: OWNER_USER_ID, email: "a@b.test", name: "Alice" },
  });
  stateDb.setActiveProfileId("p");
  const gate = new DeviceGate({ stateDb });
  t.after(() => gate.dispose());
  const interceptor = gate.createRemoteInterceptor();
  for (const service of BUSINESS_SERVICES) {
    await assert.rejects(
      () =>
        interceptor(
          makeCtx({ service, method: (METHODS.get(service) ?? ["x"])[0]!, tunnel: OWNER_TUNNEL }),
          {},
          async () => ({ ok: true }),
        ),
      (err: unknown) => err instanceof MeshCallError && err.details?.reason === "device_not_bound",
    );
  }
});

test("invariant: encrypted mode refuses unsealed tunnels and unpaired peer keys before any handler runs", async (t) => {
  const dir = makeTempDir(t);
  const stateDb = new StateDb(dir);
  t.after(() => stateDb.close());
  const deviceKey = await generateE2EKey();
  const paired = await generateE2EKey();
  stateDb.upsertProfileAuth("p", SERVER, OWNER_USER_ID, {
    accessToken: "t",
    refreshToken: "r",
    accessLevel: "full",
    user: { id: OWNER_USER_ID, email: "a@b.test", name: "Alice" },
  });
  bind(stateDb, "p", {
    enrollOnline: true,
    mode: "encrypted",
    deviceId: "dev",
    e2ePublicKey: deviceKey.publicKey,
    e2ePrivateKey: deviceKey.privateKey,
    allowMcp: true,
    allowCloudMcp: true,
  });
  stateDb.setActiveProfileId("p");
  stateDb.upsertPairedClient({ profileId: "p", clientPubKey: paired.publicKey, clientLabel: "Owner", role: "owner" });
  const gate = new DeviceGate({ stateDb });
  t.after(() => gate.dispose());
  const interceptor = gate.createRemoteInterceptor();
  let handlerRan = false;
  const next = async () => {
    handlerRan = true;
    return { ok: true };
  };

  // Unsealed tunnel: no e2e peer at all.
  await assert.rejects(
    () =>
      interceptor(
        makeCtx({ service: "aap.v1.Sessions", method: "get_sessions", tunnel: OWNER_TUNNEL }),
        {},
        next,
      ),
    (err: unknown) => err instanceof MeshCallError && err.details?.reason === "e2e_peer_required",
  );
  // Sealed tunnel, peer key that is not paired (and no pairing row was ever written for it).
  const stranger = await generateE2EKey();
  await assert.rejects(
    () =>
      interceptor(
        makeCtx({
          service: "aap.v1.Sessions",
          method: "get_sessions",
          tunnel: { principal: "user:usr_owner/client:x", sealed: true },
          peerKey: stranger.publicKey,
        }),
        {},
        next,
      ),
    (err: unknown) => err instanceof MeshCallError && err.details?.reason === "client_not_paired",
  );
  assert.equal(handlerRan, false, "no handler may run before the identity checks pass");

  // Paired owner key over a sealed tunnel does reach the handler.
  await interceptor(
    makeCtx({
      service: "aap.v1.Sessions",
      method: "get_sessions",
      tunnel: { principal: "user:usr_owner/client:ios", sealed: true },
      peerKey: paired.publicKey,
    }),
    {},
    next,
  );
  assert.equal(handlerRan, true);
});

test("entry-point inventory covers every served method and every MCP tool", () => {
  // Guards the enumeration itself: 9 services / 144 methods as of this change.
  assert.equal(METHODS.size, 9);
  assert.equal(ALL_PAIRS.length, 144);
  assert.ok(METHODS.has(LOCAL_ADMIN) && METHODS.has(DEVICE_ADMIN));
  for (const svc of BUSINESS_SERVICES) assert.ok(METHODS.has(svc), `missing business service ${svc}`);

  // The loopback MCP surface is a fixed tool list, NOT a generic MeshCall proxy: holding the loopback MCP token
  // must not let a caller address an arbitrary service/method (notably aa.v3.Logs or aa.v3.DeviceAdmin).
  assert.ok(LOCAL_MCP_TOOLS.length > 0);
  for (const tool of LOCAL_MCP_TOOLS) {
    assert.ok(
      !tool.name.includes(".") && !/^(call|invoke|service|method|rpc)$/i.test(tool.name),
      `MCP tool ${tool.name} looks like a generic service proxy`,
    );
  }
  for (const forbidden of ["aa.v3.Logs", "aa.v3.DeviceAdmin", "aa.v3.LocalAdmin"]) {
    assert.ok(
      !LOCAL_MCP_TOOLS.some((tool) => tool.name.includes(forbidden)),
      `MCP must not expose ${forbidden}`,
    );
  }
});

test("collaborator opt-in still cannot reach terminals, logs or device writes", async (t) => {
  const dir = makeTempDir(t);
  const stateDb = new StateDb(dir);
  t.after(() => stateDb.close());
  const deviceKey = await generateE2EKey();
  stateDb.upsertProfileAuth("p", SERVER, OWNER_USER_ID, {
    accessToken: "t",
    refreshToken: "r",
    accessLevel: "full",
    user: { id: OWNER_USER_ID, email: "a@b.test", name: "Alice" },
  });
  bind(stateDb, "p", {
    enrollOnline: true,
    mode: "normal",
    deviceId: "dev",
    e2ePublicKey: deviceKey.publicKey,
    e2ePrivateKey: deviceKey.privateKey,
    allowMcp: false,
  });
  stateDb.setActiveProfileId("p");
  const gate = new DeviceGate({ stateDb, allowCollaborators: true });
  t.after(() => gate.dispose());
  const interceptor = gate.createRemoteInterceptor();
  const collabTunnel = { principal: "share:dsh_1/user:usr_bob/client:web", sealed: false };

  const denied: Array<[string, string]> = [
    ["aa.v3.Terminals", "list"],
    ["aa.v3.Terminals", "create"],
    ["aa.v3.Terminals", "exec_command"],
    ["aa.v3.Terminals", "attach"],
    ["aa.v3.Logs", "list"],
    ["aa.v3.Logs", "watch"],
    ["aa.v3.Device", "fs_write"],
    ["aa.v3.Device", "save_attachment"],
    ["aa.v3.Device", "fetch_drive_file"],
    ["aa.v3.Device", "push_drive_file"],
    ["aa.v3.Device", "ensure_project"],
    ["aa.v3.Device", "update_project"],
    ["aa.v3.Device", "update_settings"],
    ["aa.v3.Device", "list_paired_clients"],
    ["aa.v3.Device", "revoke_paired_client"],
  ];
  for (const [service, method] of denied) {
    await assert.rejects(
      () => interceptor(makeCtx({ service, method, tunnel: collabTunnel }), {}, async () => ({ ok: true })),
      (err: unknown) =>
        err instanceof MeshCallError &&
        (err.details?.reason === "collaborator_forbidden" ||
          err.details?.reason === "collaborator_path_forbidden"),
      `${service}/${method} must stay forbidden for a collaborator even after opt-in`,
    );
  }
  // And the shared-conversation read path is still there when the switch is on.
  await interceptor(
    makeCtx({ service: "aap.v1.Sessions", method: "get_sessions", tunnel: collabTunnel }),
    {},
    async () => ({ ok: true }),
  );
});
