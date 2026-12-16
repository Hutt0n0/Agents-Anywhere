import { realpathSync } from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  MeshCallError,
  PermissionDeniedError,
  UnauthenticatedError,
  type E2EPeer,
  type RpcContext,
  type ServerCallNext,
  type ServerInterceptor,
} from "meshcall";

import {
  CLIENT_PLATFORM_METADATA_KEY,
  CLIENT_USER_NAME_METADATA_KEY,
  collaboratorDisabledError,
  collaboratorForbiddenError,
  mcpForbiddenError,
  parseClientAuthorPlatform,
  parseClientUserName,
  parseSharePrincipal,
  runWithCaller,
  type CallerIdentity,
  type ClientAuthorPlatform,
  type MeshSurface,
} from "../common/caller.js";
import {
  AAP_MESHCALL_AGENTS_SERVICE,
  AAP_MESHCALL_SESSIONS_SERVICE,
} from "../contracts/timeline-types.js";
import { resolveUserPath } from "../runtime/device/device-ops.js";
import type { ProfileRecord, StateDb } from "../storage/state-db.js";

export const LOCAL_ADMIN_SERVICE = "aa.v3.LocalAdmin";
export const DEVICE_ADMIN_SERVICE = "aa.v3.DeviceAdmin";

/**
 * Opt-in escape hatch for the collaborator capability this Connector refuses by default.
 *
 * Product decision (single-user deployments): the device is managed only by its owner, so a collaborator identity is
 * refused for every service/method. Set this to `1` / `true` / `yes` only when the collaborator feature is turned
 * back on for the whole product; the Connector then falls back to the (still restricted) ACL in
 * {@link COLLABORATOR_ALLOWED_METHODS} + {@link COLLABORATOR_LOCAL_DENY_METHODS} and the project-root path guard.
 */
export const ALLOW_COLLABORATORS_ENV = "AA_CONNECTOR_ALLOW_COLLABORATORS";

/** Reads {@link ALLOW_COLLABORATORS_ENV}; anything other than an explicit truthy value means "refuse collaborators". */
export function resolveAllowCollaboratorsFromEnv(
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  const raw = env[ALLOW_COLLABORATORS_ENV]?.trim().toLowerCase();
  return raw === "1" || raw === "true" || raw === "yes" || raw === "on";
}

export const BUSINESS_SERVICES: ReadonlySet<string> = new Set([
  AAP_MESHCALL_AGENTS_SERVICE,
  AAP_MESHCALL_SESSIONS_SERVICE,
  "aa.v3.Agents",
  "aa.v3.Terminals",
  "aa.v3.Device",
  "aa.v3.Logs",
  "aa.v3.Previews",
]);

/** Business services that always reject MCP and control-plane direct calls even in normal mode. */
export const DIRECT_CALL_FORBIDDEN_SERVICES: ReadonlySet<string> = new Set([
  "aa.v3.Agents",
  "aa.v3.Logs",
  "aa.v3.Previews",
]);

/** Read-only `aa.v3.Device` methods permitted for MCP in normal mode. */
export const DEVICE_READ_ONLY_METHODS: ReadonlySet<string> = new Set([
  "info",
  "status",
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
]);

/** Explicit mutating `aa.v3.Device` methods permitted for MCP when `allowMcp` is enabled (never for `control_plane`). */
export const MCP_DEVICE_WRITE_METHODS: ReadonlySet<string> = new Set([
  "fs_write",
  "push_drive_file",
]);

/** Explicit `aa.v3.Terminals` methods permitted for MCP when `allowMcp` is enabled (never for `control_plane`). */
export const MCP_TERMINAL_METHODS: ReadonlySet<string> = new Set([
  "list",
  "create",
  "close",
  "exec_command",
  "read_output",
  "write_input",
]);

/** Read-only summary methods permitted for control-plane fanout in normal mode (even if `allowMcp` is false). */
export const CONTROL_PLANE_SUMMARY_METHODS: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  [AAP_MESHCALL_SESSIONS_SERVICE, new Set(["get_sessions"])],
  [AAP_MESHCALL_AGENTS_SERVICE, new Set(["get_agents"])],
  ["aa.v3.Device", new Set(["info", "list_projects"])],
]);

/**
 * Exact collaborator method-level allowlist enforced by Connector `DeviceGate` in BOTH `normal`
 * and `encrypted` modes (mirrors `server-v3` `COLLABORATOR_TUNNEL_SERVICE_METHODS` 1:1).
 * `aa.v3.Logs` is intentionally omitted (owner-only).
 *
 * This table is the shared SSOT mirror (`contracts/aa-v3/collaborator-acl.json`); the device-level tightening that a
 * shared conversation must not hand over the whole machine lives in {@link COLLABORATOR_LOCAL_DENY_METHODS} and
 * {@link collaboratorPathDenialReason}, so the mirror stays 1:1 while the Connector refuses more than the minimum.
 *
 * IMPORTANT: as of the single-user product decision the whole collaborator capability is OFF by default (see
 * {@link ALLOW_COLLABORATORS_ENV} and {@link DeviceGate.createRemoteInterceptor}), so this table is currently
 * unreachable in production. It is kept — together with the 1:1 contract mirror and its tests — so the restricted
 * capability can be restored by flipping the switch instead of re-deriving the ACL.
 */
export const COLLABORATOR_ALLOWED_METHODS: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  [
    AAP_MESHCALL_AGENTS_SERVICE,
    new Set(["get_agents", "watch_agents", "inspect_context"]),
  ],
  [
    AAP_MESHCALL_SESSIONS_SERVICE,
    new Set([
      "get_sessions",
      "watch_sessions",
      "get_session",
      "create",
      "rename",
      "fork",
      "rewind",
      "run_action",
      "get_snapshot",
      "get_timeline",
      "watch",
      "send",
      "cancel_queued",
      "promote_queued",
      "interrupt",
      "set_selections",
      "run_command",
      "interact",
      "get_commands",
      "get_slots",
      "watch_slots",
      "get_slot",
      "watch_slot",
    ]),
  ],
  [
    "aa.v3.Device",
    new Set([
      "info",
      "list_projects",
      "fs_list",
      "fs_search",
      "fs_stat",
      "fs_read",
      "fs_write",
      "git_status",
      "git_diff",
      "save_attachment",
      "fetch_drive_file",
      "push_drive_file",
      "ensure_project",
      "update_project",
      "set_session_pinned",
      "mark_session_read",
      "set_session_layout",
      "open_session_tab",
      "update_session_tab",
      "close_session_tabs",
      "reorder_session_tabs",
      "rename_session",
      "set_session_archived",
      "watch",
    ]),
  ],
  ["aa.v3.Agents", new Set(["list", "watch", "refresh_sessions"])],
  ["aa.v3.Terminals", new Set(["*"])],
  ["aa.v3.Previews", new Set(["list", "list_ports", "open", "update", "close", "watch"])],
]);

/**
 * Methods the shared ACL still permits but a Connector refuses on its own device, because they reach past the shared
 * conversation into the machine:
 * - `aa.v3.Terminals/*` — a collaborator would get an interactive shell as the owner's user;
 * - `aa.v3.Device/fs_write`, `save_attachment`, `push_drive_file` — write/upload into the owner's filesystem and
 *   drive;
 * - `aa.v3.Device/fetch_drive_file` — caller-supplied download (also an SSRF surface, see `common/egress.ts`);
 * - `aa.v3.Device/ensure_project`, `update_project` — could mint a project root at `~/.ssh` and legalise reads of it.
 *
 * `server-v3` and `contracts/aa-v3/collaborator-acl.json` should shrink to match (tracked separately); this local
 * layer is what protects devices that run an older Server.
 */
export const COLLABORATOR_LOCAL_DENY_METHODS: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  ["aa.v3.Terminals", new Set(["*"])],
  [
    "aa.v3.Device",
    new Set([
      "fs_write",
      "save_attachment",
      "fetch_drive_file",
      "push_drive_file",
      "ensure_project",
      "update_project",
    ]),
  ],
]);

export function isCollaboratorMethodAllowed(serviceName: string, methodName: string): boolean {
  const allowed = COLLABORATOR_ALLOWED_METHODS.get(serviceName);
  if (!allowed) return false;
  if (!allowed.has("*") && !allowed.has(methodName)) return false;
  const denied = COLLABORATOR_LOCAL_DENY_METHODS.get(serviceName);
  if (denied && (denied.has("*") || denied.has(methodName))) return false;
  return true;
}

/**
 * Collaborator read methods whose first argument is a filesystem path. The path must resolve inside one of the
 * device's project roots (see {@link collaboratorPathDenialReason}), which keeps a shared conversation from turning
 * into a home-directory browser.
 */
export const COLLABORATOR_PATH_ARGUMENTS: ReadonlyMap<string, ReadonlyMap<string, readonly string[]>> = new Map([
  [
    "aa.v3.Device",
    new Map<string, readonly string[]>([
      ["fs_list", ["dir_path"]],
      ["fs_search", ["cwd"]],
      ["fs_stat", ["file_path"]],
      ["fs_read", ["file_path"]],
      ["git_status", ["cwd"]],
      ["git_diff", ["cwd"]],
    ]),
  ],
]);

/** Directories a collaborator may never read, even when a project root somehow contains them. */
function collaboratorSensitiveRoots(): string[] {
  const home = os.homedir();
  return [
    path.join(home, ".ssh"),
    path.join(home, ".aws"),
    path.join(home, ".azure"),
    path.join(home, ".config"),
    path.join(home, ".gnupg"),
    path.join(home, ".kube"),
    path.join(home, ".docker"),
    path.join(home, ".password-store"),
    path.join(home, ".local", "share", "keyrings"),
    path.join(home, ".mozilla"),
    path.join(home, ".netrc"),
    path.join(home, ".git-credentials"),
    path.join(home, "Library", "Keychains"),
    path.join(home, "Library", "Safari"),
    path.join(home, "Library", "Cookies"),
    path.join(home, "Library", "Application Support", "Google", "Chrome"),
    path.join(home, "Library", "Application Support", "Firefox"),
    path.join(home, "Library", "Application Support", "Microsoft Edge"),
  ];
}

/**
 * System directories that hold credentials, user accounts or machine-wide configuration. Deliberately NOT a blanket
 * `/var`: a collaborator is allowed to read a project that happens to live under `$TMPDIR` (`/var/folders/...` on
 * macOS, `/tmp` on Linux), and the project-root containment check already refuses everything else.
 */
const ABSOLUTE_SENSITIVE_ROOTS = [
  "/etc",
  "/private/etc",
  "/var/db",
  "/private/var/db",
  "/var/root",
  "/private/var/root",
  "/usr",
  "/bin",
  "/sbin",
  "/System",
  "/Library",
];

function canonicalizeForGuard(target: string): string {
  const resolved = path.resolve(target);
  let existing = resolved;
  const tail: string[] = [];
  // Resolve symlinks on the deepest existing ancestor so a symlink inside a project cannot escape it.
  for (;;) {
    try {
      const real = realpathSync(existing);
      return tail.length === 0 ? real : path.join(real, ...tail.reverse());
    } catch {
      const parent = path.dirname(existing);
      if (parent === existing) return resolved;
      tail.push(path.basename(existing));
      existing = parent;
    }
  }
}

function isPathInside(root: string, target: string): boolean {
  const rel = path.relative(root, target);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

export type CollaboratorPathDenial =
  | "no_project_context"
  | "outside_project"
  | "sensitive_path"
  | "path_required";

/**
 * Returns why a collaborator may not read `rawPath`, or `null` when the path is inside one of `projectRoots`.
 * `projectRoots` empty means the device has no project context at all — a shared conversation must not fall back to
 * browsing the whole disk.
 */
export function collaboratorPathDenialReason(
  rawPath: unknown,
  projectRoots: readonly string[],
  extraSensitiveRoots: readonly string[] = [],
): CollaboratorPathDenial | null {
  if (typeof rawPath !== "string" || rawPath.trim() === "") return "path_required";
  let resolved: string;
  try {
    resolved = resolveUserPath(rawPath);
  } catch {
    return "path_required";
  }
  if (resolved.includes("\0")) return "path_required";
  const target = canonicalizeForGuard(resolved);

  const sensitive = [
    ...collaboratorSensitiveRoots().map((p) => canonicalizeForGuard(p)),
    ...ABSOLUTE_SENSITIVE_ROOTS.map((p) => canonicalizeForGuard(p)),
    // The Connector's own data directory (state.db with device keys, tokens, local-admin.json, logs) is never a
    // place a shared conversation may read, wherever the operator put it.
    ...extraSensitiveRoots.map((p) => canonicalizeForGuard(p)),
  ];
  for (const root of sensitive) {
    if (isPathInside(root, target)) return "sensitive_path";
  }

  if (projectRoots.length === 0) return "no_project_context";
  for (const root of projectRoots) {
    if (isPathInside(canonicalizeForGuard(root), target)) return null;
  }
  return "outside_project";
}

function collaboratorPathForbiddenError(
  serviceName: string,
  methodName: string,
  denial: CollaboratorPathDenial,
): MeshCallError {
  return new MeshCallError(
    "permission_denied",
    `Collaborator access does not permit reading that path with ${serviceName}/${methodName}`,
    {
      retryable: false,
      details: { reason: "collaborator_path_forbidden", service: serviceName, method: methodName, detail: denial },
    },
  );
}

const NOISE_IK_PROTOCOL = "Noise_IK_25519_AESGCM_SHA256";
const DEFAULT_PROFILE_SCOPE = "__default__";

export interface RevokedPeerEvent {
  profileId: string;
  clientPubKey: string;
  removed: boolean;
}

export type PeerRevokedListener = (event: RevokedPeerEvent) => void;

export interface DeviceGateOptions {
  stateDb: StateDb;
  /** Override active profile lookup (defaults to `stateDb.getActiveProfileId()`). */
  getActiveProfileId?: () => string | null;
  /** Optional custom predicate for distinguishing `local_admin` vs `local_client` on `LocalMesh`. */
  isLocalAdmin?: (ctx: RpcContext) => boolean;
  /** Optional callback invoked on `revokeClient` (e.g. best-effort control-plane tunnel cleanup). */
  onRevokePeer?: (event: RevokedPeerEvent) => void | Promise<void>;
  /**
   * Whether a `collaborator` identity may use this device at all. Defaults to `false` (and to
   * {@link resolveAllowCollaboratorsFromEnv} when `AA_CONNECTOR_ALLOW_COLLABORATORS` is set), which is the
   * single-user product policy: the owner's device is never operated by somebody else.
   */
  allowCollaborators?: boolean;
}

function peerScopeKey(profileId: string, clientPubKey: string): string {
  return `${profileId}\0${clientPubKey}`;
}

function createClientRevokedError(): UnauthenticatedError {
  return new UnauthenticatedError("Client access was revoked", {
    retryable: false,
    details: { reason: "client_revoked" },
  });
}

function createE2EPeerRequiredError(
  message = "Authenticated E2E peer is required",
): PermissionDeniedError {
  return new PermissionDeniedError(message, {
    retryable: false,
    details: { reason: "e2e_peer_required" },
  });
}

function isLocalClientPrincipal(principal: string | null): boolean {
  if (!principal) return false;
  return (
    principal === "local_client" ||
    principal.startsWith("local_client:") ||
    principal.startsWith("client:")
  );
}

function isLocalAdminPrincipal(principal: string | null): boolean {
  if (!principal) return false;
  return (
    principal === "local_admin" ||
    principal.startsWith("local_admin:") ||
    principal === "admin" ||
    principal.startsWith("admin:")
  );
}

/**
 * Enforces `LocalMesh` vs `RemoteMesh` physical separation and device security policy
 * per AA v3 architecture spec §1.1, §1.2, and §1.9.
 *
 * - `LocalMesh`: `aa.v3.LocalAdmin` requires local admin credentials (never a tunnel);
 *   the 7 business services (`aap.v1.Agents`, `aap.v1.Sessions`, `aa.v3.{Agents,Terminals,Device,Logs,Previews}`)
 *   are available locally without pairing; `aa.v3.DeviceAdmin` is refused.
 * - `RemoteMesh`:
 *   - `aa.v3.LocalAdmin` is always refused.
 *   - `aa.v3.DeviceAdmin` is allowed only for non-tunnel control-plane callers in both modes.
 *   - Business 7 services:
 *     - `encrypted` mode: requires sealed `Noise_IK` E2E tunnel (`ctx.tunnel?.sealed && ctx.e2e?.peerKey`)
 *       whose `peerKey` is currently present in `StateDb.getPairedClient`. Every in-flight call/stream
 *       is raced against a per-peer revocation signal so `revokeClient` immediately aborts active work.
 *     - `normal` mode: accepts client tunnels; rejects direct non-tunnel calls to `aa.v3.Agents`,
 *       `Logs`, `Previews`, stream-only `Terminals`, and admin `Device` methods with `mcpForbiddenError`;
 *       gates MCP calls (including files, Drive push, one-shot shell, and non-stream terminal ops) on
 *       `binding.allowMcp === true`; permits control-plane read-only summary methods
 *       (`aap.v1.Sessions/get_sessions`, `aap.v1.Agents/get_agents`, `aa.v3.Device/info`, `aa.v3.Device/list_projects`).
 *   - Collaborators (`role === "collaborator"`, from a share tunnel principal and/or a locally paired
 *     `role = 'collaborator'` key) are refused for EVERY service/method in both modes, before any per-service
 *     decision — see {@link ALLOW_COLLABORATORS_ENV}. The collaborator ACL below is kept but unreachable unless an
 *     operator explicitly opts back in.
 */
export class DeviceGate {
  private readonly stateDb: StateDb;
  private readonly getActiveProfileIdFn: () => string | null;
  private readonly isLocalAdminFn?: (ctx: RpcContext) => boolean;
  private readonly onRevokePeerFn?: (event: RevokedPeerEvent) => void | Promise<void>;
  private readonly allowCollaborators: boolean;

  private readonly callers = new WeakMap<RpcContext, CallerIdentity>();
  private readonly peerControllers = new Map<string, AbortController>();
  private readonly activeCallCounts = new Map<string, number>();
  private readonly tunnelControllers = new Map<string, AbortController>();
  private readonly activeTunnelCallCounts = new Map<string, number>();
  private readonly revokedPeers = new Set<string>();
  private readonly peerRevokedListeners = new Set<PeerRevokedListener>();

  constructor(options: DeviceGateOptions) {
    this.stateDb = options.stateDb;
    this.getActiveProfileIdFn =
      options.getActiveProfileId ?? (() => this.stateDb.getActiveProfileId());
    this.isLocalAdminFn = options.isLocalAdmin;
    this.onRevokePeerFn = options.onRevokePeer;
    this.allowCollaborators =
      options.allowCollaborators ?? resolveAllowCollaboratorsFromEnv();
  }

  private getActiveProfile(): ProfileRecord | null {
    const profileId = this.getActiveProfileIdFn();
    if (!profileId) return null;
    return this.stateDb.getProfile(profileId);
  }

  private resolveScopeProfileId(profileId?: string): string {
    return profileId ?? this.getActiveProfileIdFn() ?? DEFAULT_PROFILE_SCOPE;
  }

  private getOrCreatePeerController(profileId: string, peerKey: string): AbortController {
    const key = peerScopeKey(profileId, peerKey);
    let controller = this.peerControllers.get(key);
    if (!controller || controller.signal.aborted) {
      controller = new AbortController();
      this.peerControllers.set(key, controller);
    }
    return controller;
  }

  private getOrCreateTunnelController(tunnelId: string): AbortController {
    let controller = this.tunnelControllers.get(tunnelId);
    if (!controller || controller.signal.aborted) {
      controller = new AbortController();
      this.tunnelControllers.set(tunnelId, controller);
    }
    return controller;
  }

  /**
   * MeshCall `authorizeE2EPeer` hook for `RemoteMesh`.
   * Strictly rejects `Noise_IKpsk2` (any `peer.pairingId`) and `Noise_NK` (`peerKey === null`).
   * Only allows paired `Noise_IK` peers currently present in the active profile's `paired_clients`.
   * Also refuses keys paired as `role = 'collaborator'` while collaborator access is disabled (the default), so a
   * leftover share pairing cannot even establish an E2E session — not just have its calls rejected.
   */
  authorizeE2EPeer(peer: E2EPeer): boolean {
    if (peer.pairingId !== null && peer.pairingId !== undefined && peer.pairingId !== "") {
      return false;
    }
    if (peer.protocol !== NOISE_IK_PROTOCOL) {
      return false;
    }
    if (peer.peerKey === null || peer.peerKey.length === 0) {
      return false;
    }
    if (peer.tunnel && !peer.tunnel.sealed) {
      return false;
    }

    const profile = this.getActiveProfile();
    if (!profile || !profile.binding) {
      return false;
    }

    const paired = this.stateDb.getPairedClient(profile.profileId, peer.peerKey);
    if (!paired) {
      return false;
    }
    if (paired.role === "collaborator" && !this.allowCollaborators) {
      return false;
    }

    this.revokedPeers.delete(peerScopeKey(profile.profileId, peer.peerKey));
    this.stateDb.touchPairedClient(profile.profileId, peer.peerKey);
    return true;
  }

  /**
   * Classifies the caller identity strictly by physical mesh surface (`local` vs `remote`)
   * and router-verified context (`tunnel`, `e2e`, `tokenPrincipal`).
   */
  resolveCaller(surface: MeshSurface, ctx: RpcContext): CallerIdentity {
    const declaredPlatform = parseClientAuthorPlatform(ctx.metadata[CLIENT_PLATFORM_METADATA_KEY]);
    const declaredUserName = parseClientUserName(ctx.metadata[CLIENT_USER_NAME_METADATA_KEY]);
    const activeProfile = this.getActiveProfile();
    const ownerUserId = activeProfile?.userId;
    const ownerDisplayName = activeProfile?.auth?.user.name || activeProfile?.auth?.user.email || undefined;
    if (surface === "local") {
      const machineId = this.stateDb.getMachineId();
      const clientId = `local:${machineId}`;
      const isAdmin = this.isLocalAdminFn
        ? this.isLocalAdminFn(ctx)
        : ctx.tunnel === null &&
          !isLocalClientPrincipal(ctx.tokenPrincipal) &&
          (isLocalAdminPrincipal(ctx.tokenPrincipal) ||
            ctx.service === LOCAL_ADMIN_SERVICE ||
            ctx.tokenPrincipal === null);
      const localPrincipal = ctx.tunnel?.principal || ctx.tokenPrincipal || "";
      const inferredLocalPlatform: ClientAuthorPlatform | undefined = isAdmin || localPrincipal === "local_client:desktop"
        ? "desktop"
        : localPrincipal === "local_client:web"
          ? "web"
          : localPrincipal === "local_client:cli" || localPrincipal === "local_client"
            ? "cli"
            : undefined;
      const clientPlatform = declaredPlatform ?? inferredLocalPlatform;

      return {
        surface: "local",
        kind: isAdmin ? "local_admin" : "local_client",
        clientId,
        label: isAdmin
          ? "Local Admin"
          : (ctx.tunnel?.principal || ctx.tokenPrincipal || "Local Client"),
        role: "owner",
        ...(ownerUserId ? { userId: ownerUserId } : {}),
        ...(ownerDisplayName ? { userDisplayName: ownerDisplayName } : {}),
        ...(clientPlatform ? { clientPlatform } : {}),
        ...(ctx.tunnel ? { tunnelId: ctx.tunnel.id, tunnelSealed: ctx.tunnel.sealed } : {}),
        ...(ctx.tokenPrincipal ? { tokenPrincipal: ctx.tokenPrincipal } : {}),
      };
    }

    // surface === "remote"
    const parsedShare = parseSharePrincipal(ctx.tunnel?.principal);
    if (ctx.tunnel?.sealed === true && ctx.e2e?.peerKey != null && ctx.e2e.peerKey.length > 0) {
      const paired = activeProfile
        ? this.stateDb.getPairedClient(activeProfile.profileId, ctx.e2e.peerKey)
        : null;
      const clientPlatform = declaredPlatform ?? parseClientAuthorPlatform(paired?.platform);
      // Hard E2EE invariant: local `paired.role === "collaborator"` ALWAYS pins the peer to collaborator
      // even if a compromised control plane tries to pass an owner tunnel principal (shrink-only).
      const effectiveRole =
        paired?.role === "collaborator" || parsedShare !== null ? "collaborator" : "owner";
      const shareId = paired?.shareId ?? parsedShare?.shareId ?? undefined;
      const userId =
        effectiveRole === "collaborator"
          ? (paired?.userId ?? parsedShare?.userId ?? undefined)
          : ownerUserId;
      const userDisplayName =
        effectiveRole === "collaborator"
          ? (paired?.userDisplayName ?? declaredUserName ?? paired?.clientLabel ?? undefined)
          : ownerDisplayName;
      return {
        surface: "remote",
        kind: "remote_e2e_client",
        clientId: `e2e:${ctx.e2e.peerKey}`,
        ...(paired ? { label: paired.clientLabel } : {}),
        ...(clientPlatform ? { clientPlatform } : {}),
        role: effectiveRole,
        ...(shareId ? { shareId } : {}),
        ...(userId ? { userId } : {}),
        ...(userDisplayName ? { userDisplayName } : {}),
        e2ePeerKey: ctx.e2e.peerKey,
        tunnelId: ctx.tunnel.id,
        tunnelSealed: true,
        ...(ctx.tokenPrincipal ? { tokenPrincipal: ctx.tokenPrincipal } : {}),
      };
    }

    if (ctx.tunnel !== null) {
      const principal = ctx.tunnel.principal;
      const clientId = principal.startsWith("principal:") ? principal : `principal:${principal}`;
      const effectiveRole = parsedShare !== null ? "collaborator" : "owner";
      const userId = effectiveRole === "collaborator" ? parsedShare?.userId : ownerUserId;
      const userDisplayName =
        effectiveRole === "collaborator" ? declaredUserName : ownerDisplayName;
      return {
        surface: "remote",
        kind: "remote_plain_client",
        clientId,
        label: principal,
        ...(declaredPlatform ? { clientPlatform: declaredPlatform } : {}),
        role: effectiveRole,
        ...(parsedShare ? { shareId: parsedShare.shareId } : {}),
        ...(userId ? { userId } : {}),
        ...(userDisplayName ? { userDisplayName } : {}),
        tunnelId: ctx.tunnel.id,
        tunnelSealed: ctx.tunnel.sealed,
        ...(ctx.tokenPrincipal ? { tokenPrincipal: ctx.tokenPrincipal } : {}),
      };
    }

    if (ctx.tokenPrincipal?.startsWith("mcp:") || ctx.metadata["aa-caller"] === "mcp") {
      const principal = ctx.tokenPrincipal ?? "mcp";
      const clientPlatform = declaredPlatform ?? "mcp";
      return {
        surface: "remote",
        kind: "mcp",
        clientId: `principal:${principal}`,
        label: principal,
        clientPlatform,
        ...(ctx.tokenPrincipal ? { tokenPrincipal: ctx.tokenPrincipal } : {}),
      };
    }

    const principal = ctx.tokenPrincipal ?? "control_plane";
    return {
      surface: "remote",
      kind: "control_plane",
      clientId: `principal:${principal}`,
      label: principal,
      ...(declaredPlatform ? { clientPlatform: declaredPlatform } : {}),
      ...(ctx.tokenPrincipal ? { tokenPrincipal: ctx.tokenPrincipal } : {}),
    };
  }

  /** Returns the `CallerIdentity` cached by the local or remote interceptor for `ctx`. */
  getCaller(ctx: RpcContext): CallerIdentity | undefined {
    return this.callers.get(ctx);
  }

  /**
   * Returns a live `AbortSignal` for the given E2E `peerKey` (scoped to `profileId` or
   * the currently active profile). Aborts immediately when `revokeClient` is called.
   */
  getPeerAbortSignal(peerKey: string, profileId?: string): AbortSignal {
    const pid = this.resolveScopeProfileId(profileId);
    return this.getOrCreatePeerController(pid, peerKey).signal;
  }

  /** Subscribes to peer revocation events. Returns an unsubscribe function. */
  onPeerRevoked(listener: PeerRevokedListener): () => void {
    this.peerRevokedListeners.add(listener);
    return () => {
      this.peerRevokedListeners.delete(listener);
    };
  }

  /** Returns the current number of tracked in-flight calls/streams for a peer. */
  getActivePeerCallCount(peerKey: string, profileId?: string): number {
    const pid = this.resolveScopeProfileId(profileId);
    return this.activeCallCounts.get(peerScopeKey(pid, peerKey)) ?? 0;
  }

  /**
   * Revokes a paired client:
   * 1. Removes `(profileId, clientPubKey)` from `StateDb`.
   * 2. Immediately aborts all in-flight calls/streams for `clientPubKey` (rejecting with
   *    `UnauthenticatedError("Client access was revoked", { details: { reason: "client_revoked" } })`).
   * 3. Notifies `onPeerRevoked` subscribers and optional `onRevokePeer` callback.
   */
  revokeClient(profileId: string, clientPubKey: string): boolean {
    const removed = this.stateDb.revokePairedClient(profileId, clientPubKey);
    const revokeError = createClientRevokedError();

    const scopeKey = peerScopeKey(profileId, clientPubKey);
    this.revokedPeers.add(scopeKey);
    if (this.revokedPeers.size > 512) {
      const oldest = this.revokedPeers.values().next().value;
      if (oldest !== undefined) this.revokedPeers.delete(oldest);
    }

    const controller = this.peerControllers.get(scopeKey);
    if (controller) {
      this.peerControllers.delete(scopeKey);
      controller.abort(revokeError);
    }

    // Also abort any controller registered while no active profile was set.
    const defaultScopeKey = peerScopeKey(DEFAULT_PROFILE_SCOPE, clientPubKey);
    if (defaultScopeKey !== scopeKey) {
      const defaultController = this.peerControllers.get(defaultScopeKey);
      if (defaultController) {
        this.peerControllers.delete(defaultScopeKey);
        defaultController.abort(revokeError);
      }
    }

    const event: RevokedPeerEvent = { profileId, clientPubKey, removed };
    for (const listener of [...this.peerRevokedListeners]) {
      try {
        listener(event);
      } catch {
        // Isolate subscriber failures.
      }
    }

    if (this.onRevokePeerFn) {
      try {
        const res = this.onRevokePeerFn(event);
        if (res && typeof (res as Promise<void>).catch === "function") {
          (res as Promise<void>).catch(() => undefined);
        }
      } catch {
        // Isolate callback failures.
      }
    }

    return removed;
  }

  /**
   * Aborts the in-flight calls/streams of one paired client (or of every client of `profileId` when
   * `clientPubKey` is omitted) WITHOUT touching the allowlist: the client may simply reconnect.
   * Returns how many in-flight calls were tracked at that moment.
   */
  closePeerSessions(profileId: string, clientPubKey?: string): number {
    const error = new UnauthenticatedError("Client sessions were closed by the device", {
      retryable: true,
      details: { reason: "sessions_closed" },
    });
    let count = 0;
    for (const [key, controller] of [...this.peerControllers.entries()]) {
      const [pid, peer] = key.split("\0");
      if (pid !== profileId) continue;
      if (clientPubKey !== undefined && peer !== clientPubKey) continue;
      count += this.activeCallCounts.get(key) ?? 0;
      this.peerControllers.delete(key);
      controller.abort(error);
    }
    return count;
  }

  /**
   * Immediately aborts all in-flight calls and streams arriving over `tunnelId`
   * (triggered on `onTunnelClosed` from MeshCall Router or explicit `DeviceAdmin/close_tunnel_sessions`).
   */
  closeTunnel(tunnelId: string, reason = "tunnel_closed"): number {
    const cleaned = tunnelId.trim();
    if (!cleaned) return 0;
    const controller = this.tunnelControllers.get(cleaned);
    const active = this.activeTunnelCallCounts.get(cleaned) ?? 0;
    if (controller) {
      this.tunnelControllers.delete(cleaned);
      controller.abort(
        new UnauthenticatedError("Tunnel session was closed", {
          retryable: false,
          details: { reason },
        }),
      );
    }
    return active;
  }

  /** Immediately aborts all active tunnel-scoped calls and streams across every remote tunnel. */
  closeAllTunnels(reason = "sessions_closed"): number {
    const err = new UnauthenticatedError("Tunnel sessions were closed by the device", {
      retryable: true,
      details: { reason },
    });
    let count = 0;
    for (const [tid, controller] of [...this.tunnelControllers.entries()]) {
      count += this.activeTunnelCallCounts.get(tid) ?? 0;
      this.tunnelControllers.delete(tid);
      controller.abort(err);
    }
    return count;
  }

  /**
   * Shrink-only revocation for collaborator E2EE clients & live tunnels.
   * Strictly deletes ONLY `role = 'collaborator'` rows in `StateDb` (NEVER touches owner keys),
   * aborts in-flight calls/streams for every revoked collaborator key and tunnel id, and notifies listeners.
   */
  revokeCollaboratorClients(
    profileId: string,
    input: { shareId?: string; userId?: string; tunnelIds?: string[] },
  ): { revokedClients: number; closedSessions: number } {
    const revokedKeys = this.stateDb.revokeCollaboratorClients(profileId, {
      ...(input.shareId ? { shareId: input.shareId } : {}),
      ...(input.userId ? { userId: input.userId } : {}),
    });
    const revokeError = createClientRevokedError();
    let closedSessions = 0;

    for (const clientPubKey of revokedKeys) {
      const scopeKey = peerScopeKey(profileId, clientPubKey);
      this.revokedPeers.add(scopeKey);
      if (this.revokedPeers.size > 512) {
        const oldest = this.revokedPeers.values().next().value;
        if (oldest !== undefined) this.revokedPeers.delete(oldest);
      }
      closedSessions += this.activeCallCounts.get(scopeKey) ?? 0;
      const controller = this.peerControllers.get(scopeKey);
      if (controller) {
        this.peerControllers.delete(scopeKey);
        controller.abort(revokeError);
      }
      const event: RevokedPeerEvent = { profileId, clientPubKey, removed: true };
      for (const listener of [...this.peerRevokedListeners]) {
        try {
          listener(event);
        } catch {
          // Isolate subscriber failures.
        }
      }
    }

    for (const tid of input.tunnelIds ?? []) {
      closedSessions += this.closeTunnel(tid, "share_revoked");
    }

    return {
      revokedClients: revokedKeys.length,
      closedSessions,
    };
  }

  /** Server interceptor for `LocalMesh`. */
  createLocalInterceptor(): ServerInterceptor {
    return async (ctx: RpcContext, _request: unknown, next: ServerCallNext): Promise<unknown> => {
      const caller = this.resolveCaller("local", ctx);
      this.callers.set(ctx, caller);

      return runWithCaller(caller, async () => {
        if (ctx.service === DEVICE_ADMIN_SERVICE) {
          throw new PermissionDeniedError("aa.v3.DeviceAdmin is only available on RemoteMesh", {
            retryable: false,
            details: { reason: "remote_only_service", service: ctx.service },
          });
        }

        if (ctx.service === LOCAL_ADMIN_SERVICE) {
          if (caller.kind !== "local_admin" || ctx.tunnel !== null) {
            throw new PermissionDeniedError("aa.v3.LocalAdmin requires local admin credentials", {
              retryable: false,
              details: { reason: "local_admin_required", service: ctx.service },
            });
          }
          return next();
        }

        if (BUSINESS_SERVICES.has(ctx.service)) {
          return next();
        }

        throw new PermissionDeniedError(`Service ${ctx.service} is not allowed on LocalMesh`, {
          retryable: false,
          details: { reason: "service_not_allowed", service: ctx.service },
        });
      });
    };
  }

  /** Server interceptor for `RemoteMesh`. */
  createRemoteInterceptor(): ServerInterceptor {
    return async (ctx: RpcContext, request: unknown, next: ServerCallNext): Promise<unknown> => {
      const caller = this.resolveCaller("remote", ctx);
      this.callers.set(ctx, caller);

      return runWithCaller(caller, async () => {
        // Single-user product decision: this device is managed only by its owner, so a collaborator identity is
        // refused here — once, before any per-service/per-method decision (and in BOTH `normal` and `encrypted`
        // mode) — instead of in each service handler. Denying at the entrance keeps the guarantee complete when new
        // services/methods are added, and it also covers the case where a compromised control plane or a stale
        // `share:` row in the local DB still presents a collaborator. The collaborator ACL tables and the
        // project-root path guard stay in place for the explicit opt-in path (`AA_CONNECTOR_ALLOW_COLLABORATORS`).
        if (caller.role === "collaborator" && !this.allowCollaborators) {
          throw collaboratorDisabledError(ctx.service, ctx.method);
        }

        if (ctx.service === LOCAL_ADMIN_SERVICE) {
          throw new PermissionDeniedError("aa.v3.LocalAdmin is only available on LocalMesh", {
            retryable: false,
            details: { reason: "local_only_service", service: ctx.service },
          });
        }

        if (ctx.service === DEVICE_ADMIN_SERVICE) {
          if (ctx.tunnel !== null) {
            throw new PermissionDeniedError("aa.v3.DeviceAdmin does not accept client tunnels", {
              retryable: false,
              details: { reason: "tunnel_forbidden", service: ctx.service },
            });
          }
          if (caller.kind === "mcp") {
            throw mcpForbiddenError(ctx.service);
          }
          return next();
        }

        if (!BUSINESS_SERVICES.has(ctx.service)) {
          throw new PermissionDeniedError(`Service ${ctx.service} is not allowed on RemoteMesh`, {
            retryable: false,
            details: { reason: "service_not_allowed", service: ctx.service },
          });
        }

        const profile = this.getActiveProfile();
        if (!profile || !profile.binding) {
          throw new PermissionDeniedError("Device has no active online binding", {
            retryable: false,
            details: { reason: "device_not_bound" },
          });
        }

        const { mode } = profile.binding;
        const allowCloudMcp = this.stateDb.getEffectiveAllowCloudMcp(profile.binding);

        if (mode === "encrypted") {
          if (
            ctx.tunnel?.sealed !== true ||
            ctx.e2e === null ||
            ctx.e2e.peerKey === null ||
            ctx.e2e.peerKey.length === 0 ||
            (ctx.e2e.pairingId !== null && ctx.e2e.pairingId !== "")
          ) {
            throw createE2EPeerRequiredError();
          }

          const peerKey = ctx.e2e.peerKey;
          const scopeKey = peerScopeKey(profile.profileId, peerKey);
          const paired = this.stateDb.getPairedClient(profile.profileId, peerKey);
          if (!paired) {
            if (this.revokedPeers.has(scopeKey)) {
              throw createClientRevokedError();
            }
            throw new UnauthenticatedError("Client peer key is not paired", {
              retryable: false,
              details: { reason: "client_not_paired" },
            });
          }

          if (
            (paired.role === "collaborator" || caller.role === "collaborator") &&
            !isCollaboratorMethodAllowed(ctx.service, ctx.method)
          ) {
            throw collaboratorForbiddenError(ctx.service, ctx.method);
          }
          if (paired.role === "collaborator" || caller.role === "collaborator") {
            this.enforceCollaboratorPath(ctx, request);
          }

          return this.runWithPeerRevocation(profile.profileId, peerKey, ctx.tunnel.id, next);
        }

        if (mode === "normal") {
          if (ctx.tunnel !== null) {
            if (
              caller.role === "collaborator" &&
              !isCollaboratorMethodAllowed(ctx.service, ctx.method)
            ) {
              throw collaboratorForbiddenError(ctx.service, ctx.method);
            }
            if (caller.role === "collaborator") {
              this.enforceCollaboratorPath(ctx, request);
            }
            return this.runWithTunnelAbort(ctx.tunnel.id, next);
          }

          if (DIRECT_CALL_FORBIDDEN_SERVICES.has(ctx.service)) {
            throw mcpForbiddenError(ctx.service);
          }

          if (caller.kind === "mcp") {
            const mcpMethodAllowed =
              ctx.service === AAP_MESHCALL_AGENTS_SERVICE ||
              ctx.service === AAP_MESHCALL_SESSIONS_SERVICE ||
              (ctx.service === "aa.v3.Device" &&
                (DEVICE_READ_ONLY_METHODS.has(ctx.method) ||
                  MCP_DEVICE_WRITE_METHODS.has(ctx.method))) ||
              (ctx.service === "aa.v3.Terminals" && MCP_TERMINAL_METHODS.has(ctx.method));

            if (!mcpMethodAllowed) {
              throw mcpForbiddenError(ctx.service);
            }

            if (!allowCloudMcp) {
              throw new PermissionDeniedError("Cloud MCP access is disabled for this device", {
                retryable: false,
                details: { reason: "mcp_disabled" },
              });
            }
            return next();
          }

          // control_plane direct read-only summary methods
          if (CONTROL_PLANE_SUMMARY_METHODS.get(ctx.service)?.has(ctx.method)) {
            return next();
          }

          throw mcpForbiddenError(ctx.service);
        }

        throw new PermissionDeniedError("Unsupported device security mode", {
          retryable: false,
          details: { reason: "invalid_device_mode" },
        });
      });
    };
  }

  /**
   * Applies the collaborator filesystem restriction: reads must stay inside a project root on this device, and the
   * well-known credential / browser-profile directories are never readable even from inside one.
   */
  private enforceCollaboratorPath(ctx: RpcContext, request: unknown): void {
    const args = COLLABORATOR_PATH_ARGUMENTS.get(ctx.service)?.get(ctx.method);
    if (!args || args.length === 0) return;
    const record = request !== null && typeof request === "object" ? (request as Record<string, unknown>) : {};
    const projectRoots = this.stateDb
      .listProjects({ includeArchived: true })
      .map((project) => project.cwd);
    // `state.db` lives in the Connector data directory; reading anything from there would expose device keys.
    const dataDirRoots = [path.dirname(this.stateDb.dbPath)];
    for (const argName of args) {
      const value = record[argName];
      if (value === undefined || value === null) continue;
      const denial = collaboratorPathDenialReason(value, projectRoots, dataDirRoots);
      if (denial !== null) {
        throw collaboratorPathForbiddenError(ctx.service, ctx.method, denial);
      }
    }
  }

  private async runWithPeerRevocation(
    profileId: string,
    peerKey: string,
    tunnelId: string | undefined,
    next: ServerCallNext,
  ): Promise<unknown> {
    const scopeKey = peerScopeKey(profileId, peerKey);
    const controller = this.getOrCreatePeerController(profileId, peerKey);
    const peerSignal = controller.signal;
    const tunnelController = tunnelId ? this.getOrCreateTunnelController(tunnelId) : null;
    const tunnelSignal = tunnelController?.signal ?? null;

    if (peerSignal.aborted) {
      throw createClientRevokedError();
    }
    if (tunnelSignal?.aborted) {
      const reason = tunnelSignal.reason;
      throw reason instanceof UnauthenticatedError ? reason : createClientRevokedError();
    }

    this.activeCallCounts.set(scopeKey, (this.activeCallCounts.get(scopeKey) ?? 0) + 1);
    if (tunnelId) {
      this.activeTunnelCallCounts.set(tunnelId, (this.activeTunnelCallCounts.get(tunnelId) ?? 0) + 1);
    }

    let onPeerAbort: (() => void) | undefined;
    let onTunnelAbort: (() => void) | undefined;
    const revokedPromise = new Promise<never>((_resolve, reject) => {
      onPeerAbort = () => {
        const reason = peerSignal.reason;
        reject(reason instanceof UnauthenticatedError ? reason : createClientRevokedError());
      };
      peerSignal.addEventListener("abort", onPeerAbort, { once: true });
      if (tunnelSignal) {
        onTunnelAbort = () => {
          const reason = tunnelSignal.reason;
          reject(reason instanceof UnauthenticatedError ? reason : createClientRevokedError());
        };
        tunnelSignal.addEventListener("abort", onTunnelAbort, { once: true });
      }
    });
    revokedPromise.catch(() => undefined);

    const callPromise = Promise.resolve().then(() => next());
    callPromise.catch(() => undefined);

    try {
      return await Promise.race([callPromise, revokedPromise]);
    } finally {
      if (onPeerAbort) {
        peerSignal.removeEventListener("abort", onPeerAbort);
      }
      if (tunnelSignal && onTunnelAbort) {
        tunnelSignal.removeEventListener("abort", onTunnelAbort);
      }
      const nextCount = (this.activeCallCounts.get(scopeKey) ?? 1) - 1;
      if (nextCount <= 0) {
        this.activeCallCounts.delete(scopeKey);
        if (this.peerControllers.size > 512) {
          for (const [k, ctrl] of this.peerControllers) {
            if (this.peerControllers.size <= 256) break;
            if ((this.activeCallCounts.get(k) ?? 0) === 0 && !ctrl.signal.aborted) {
              this.peerControllers.delete(k);
            }
          }
        }
      } else {
        this.activeCallCounts.set(scopeKey, nextCount);
      }
      if (tunnelId) {
        this.releaseTunnelCallCount(tunnelId);
      }
    }
  }

  private async runWithTunnelAbort(
    tunnelId: string,
    next: ServerCallNext,
  ): Promise<unknown> {
    const controller = this.getOrCreateTunnelController(tunnelId);
    const signal = controller.signal;
    if (signal.aborted) {
      const reason = signal.reason;
      throw reason instanceof UnauthenticatedError ? reason : createClientRevokedError();
    }
    this.activeTunnelCallCounts.set(tunnelId, (this.activeTunnelCallCounts.get(tunnelId) ?? 0) + 1);
    let onAbort: (() => void) | undefined;
    const abortedPromise = new Promise<never>((_resolve, reject) => {
      onAbort = () => {
        const reason = signal.reason;
        reject(reason instanceof UnauthenticatedError ? reason : createClientRevokedError());
      };
      signal.addEventListener("abort", onAbort, { once: true });
    });
    abortedPromise.catch(() => undefined);

    const callPromise = Promise.resolve().then(() => next());
    callPromise.catch(() => undefined);

    try {
      return await Promise.race([callPromise, abortedPromise]);
    } finally {
      if (onAbort) {
        signal.removeEventListener("abort", onAbort);
      }
      this.releaseTunnelCallCount(tunnelId);
    }
  }

  private releaseTunnelCallCount(tunnelId: string): void {
    const nextCount = (this.activeTunnelCallCounts.get(tunnelId) ?? 1) - 1;
    if (nextCount <= 0) {
      this.activeTunnelCallCounts.delete(tunnelId);
      if (this.tunnelControllers.size > 512) {
        for (const [k, ctrl] of this.tunnelControllers) {
          if (this.tunnelControllers.size <= 256) break;
          if ((this.activeTunnelCallCounts.get(k) ?? 0) === 0 && !ctrl.signal.aborted) {
            this.tunnelControllers.delete(k);
          }
        }
      }
    } else {
      this.activeTunnelCallCounts.set(tunnelId, nextCount);
    }
  }

  /** Cleans up active revocation controllers and listeners. */
  dispose(): void {
    this.peerRevokedListeners.clear();
    const err = createClientRevokedError();
    for (const controller of this.peerControllers.values()) {
      if (!controller.signal.aborted) {
        controller.abort(err);
      }
    }
    this.peerControllers.clear();
    this.activeCallCounts.clear();
    for (const controller of this.tunnelControllers.values()) {
      if (!controller.signal.aborted) {
        controller.abort(err);
      }
    }
    this.tunnelControllers.clear();
    this.activeTunnelCallCounts.clear();
  }
}
