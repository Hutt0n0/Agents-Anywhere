import { randomBytes, randomUUID } from "node:crypto";
import path from "node:path";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";

import { midpoint } from "../common/fractional-index.js";
import { DEFAULT_PROXY_CONFIG, normalizeProxyConfig, type ProxyConfig } from "../common/network-proxy.js";
import {
  ensureDataDirSync,
  normalizeProjectCwd,
  setSecureFileModeSync,
} from "../common/paths.js";
import { installSqliteWarningFilter } from "../common/warnings.js";
import type {
  DeviceMode,
  ProjectRecord,
  SessionLayout,
  SortMode,
  WorkbenchSessionMeta,
} from "../contracts/timeline-types.js";
import {
  buildProfileSecretRef,
  parseProfileSecretRefs,
  profileRowHasPlaintextSecrets,
  profileSecretPrefix,
  PROFILE_SECRET_FIELDS,
  stringifyProfileSecretRefs,
  stripProfileAuthSecrets,
  stripProfileBindingSecrets,
  type ProfileSecretField,
  type ProfileSecretRefs,
} from "./profile-secrets.js";
import { defaultSecretStoreInstance, type SecretStore } from "./secret-store.js";

installSqliteWarningFilter();

const STATE_SCHEMA_VERSION = 1;
const WINDOWS_PROJECT_PATHS_MIGRATION = "migration:windows_project_paths";
const WINDOWS_DRIVE_PATH = /^[A-Za-z]:(?:[\\/]|$)/;

/** Log/`onWarn` identifier for a profile: prefix only, so warnings never carry a whole identifier. */
function shortProfileId(profileId: string): string {
  return profileId.length <= 8 ? profileId : `${profileId.slice(0, 8)}…`;
}

const FORBIDDEN_SIDECAR_KEYS = new Set([
  "text",
  "content",
  "output",
  "diff",
  "body",
  "messages",
  "tool_output",
  "tool_input",
]);

export interface GlobalSettings {
  idleSleepSeconds: number | null;
  sortMode: SortMode;
  defaultCwd: string | null;
  deviceName: string | null;
  /** Semantic device indicator color id (e.g. "emerald", "blue"), or `null` for default hash color. */
  deviceColor: string | null;
  /** Legacy alias kept in sync with `allowLocalMcp` for older readers. */
  allowMcp: boolean;
  /** Local loopback (`127.0.0.1`) MCP preference (default `true`). */
  allowLocalMcp: boolean;
  /** Outbound proxy for connecting to Agents Anywhere services (login, tunnel, drive, previews — never Agents). */
  serviceProxy: ProxyConfig;
  /** Outbound proxy policy for newly opened terminals and one-shot terminal commands (`system` | `custom` | `direct` = do not inject). */
  terminalProxy: ProxyConfig;
}

export interface PendingCloudAppearanceSync {
  name: boolean;
  color: boolean;
}

const PENDING_CLOUD_APPEARANCE_SYNC_KV_KEY = "pending_cloud_appearance_sync";

const LOCAL_MCP_TOKEN_KV_KEY = "local_mcp_token";
const LOCAL_MCP_TOKEN_ISSUED_AT_KV_KEY = "local_mcp_token_issued_at";
/** Loopback MCP tokens are bearer credentials for the device's own tools, so they age out after 90 days. */
export const LOCAL_MCP_TOKEN_TTL_MS = 90 * 24 * 60 * 60 * 1000;

const DEVICE_COLOR_RE = /^[a-z0-9_-]{1,32}$/;

export function normalizeDeviceColor(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim().toLowerCase();
  return DEVICE_COLOR_RE.test(trimmed) ? trimmed : null;
}

export type AgyAppDataDir = "antigravity-cli" | "antigravity";

function parseAgyAppDataDir(raw: unknown): AgyAppDataDir | null {
  return raw === "antigravity-cli" || raw === "antigravity" ? raw : null;
}

export interface AgentConfigRecord {
  agentId: string;
  enabled: boolean;
  command: string | null;
  args: string[] | null;
  env: Record<string, string> | null;
  gateway: string | null;
  providerId: string | null;
  /** `null`: inherit built-in catalog defaults; `string[]`: explicit user override. */
  scratchDirs: string[] | null;
  /** Antigravity only: where newly created conversations are stored (`null` defaults to `"antigravity-cli"`). */
  agyAppDataDir: AgyAppDataDir | null;
  /** Per-agent outbound proxy configuration (`null` defaults to `{ mode: "system", url: null, noProxy: null }`). */
  proxy?: ProxyConfig | null;
  /** Inherit the agent's default when unset. */
  autoTitle?: boolean | null;
  updatedAt: string;
}

export type CustomAgentProtocol = "acp" | "aap";

export interface CustomAgentRecord {
  agentId: string;
  name: string;
  protocol: CustomAgentProtocol;
  command: string;
  args: string[];
  env: Record<string, string>;
  gateway: string | null;
  providerId: string | null;
  scratchDirs: string[];
  proxy?: ProxyConfig | null;
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface SessionSidecarItem {
  sessionId: string;
  itemKey: string;
  kind: string;
  turnIndex: number | null;
  summaryHash: string | null;
  authorDeviceId: string | null;
  authorLabel: string | null;
  clientMsgId: string | null;
  createdAt: string;
  extra: Record<string, unknown>;
}

export interface ProfileAuthData {
  accessToken: string;
  refreshToken?: string;
  accessLevel: "device" | "full";
  expiresAt?: string;
  user: {
    id: string;
    email?: string;
    name?: string;
  };
}

export interface ProfileBindingData {
  enrollOnline: boolean;
  mode: DeviceMode;
  deviceId: string;
  deviceSecret?: string;
  e2ePublicKey: string;
  e2ePrivateKey: string;
  /** Legacy combined MCP flag kept populated for backwards compatibility (`allowLocalMcp || allowCloudMcp`). */
  allowMcp: boolean;
  /** Independent loopback (`127.0.0.1`) Local MCP policy; falls back to legacy `allowMcp` when absent. */
  allowLocalMcp?: boolean;
  /** Independent Cloud (`/mcp`) policy in `normal` mode; always `false` in `encrypted` mode. */
  allowCloudMcp?: boolean;
  deviceName: string;
}

export interface PendingLoginData {
  deviceCode: string;
  userCode: string;
  verificationUri: string;
  verificationUriComplete?: string;
  accessLevel: "device" | "full";
  expiresAt: string;
  intervalSeconds: number;
}

export interface ProfileRecord {
  profileId: string;
  serverUrl: string;
  userId: string;
  auth: ProfileAuthData | null;
  binding: ProfileBindingData | null;
  pendingLogin: PendingLoginData | null;
  createdAt: string;
  updatedAt: string;
}

export type PairedClientRole = "owner" | "collaborator";

export interface PairedClientRecord {
  profileId: string;
  clientPubKey: string;
  clientLabel: string;
  platform: string | null;
  pairedAt: string;
  lastSeenAt: string | null;
  role: PairedClientRole;
  shareId: string | null;
  userId: string | null;
  userDisplayName: string | null;
}

export interface AppliedBindingSummary {
  name: string;
  base_url: string;
  key_fingerprint: string;
  format: string;
  models: string[];
  model_names?: Record<string, string>;
  model_reasoning?: Record<string, string>;
}

export interface ProviderBindingRecord {
  agentId: string;
  localProviderId: string;
  sourceProviderId: string;
  sourceFormat: string;
  appliedHash: string;
  appliedSummary: AppliedBindingSummary;
  appliedAt: string;
}

type SqlRow = Record<string, unknown>;

function nowIso(): string {
  return new Date().toISOString();
}

function parseJson<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== "string" || raw.length === 0) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function parseNullableJson<T>(raw: unknown): T | null {
  if (typeof raw !== "string" || raw.length === 0) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

function assertNoForbiddenSidecarKeys(obj: Record<string, unknown>, pathPrefix = ""): void {
  for (const [key, value] of Object.entries(obj)) {
    const lower = key.toLowerCase();
    if (FORBIDDEN_SIDECAR_KEYS.has(lower)) {
      throw new RangeError(
        `Refusing to persist message body field "${pathPrefix}${key}" in session_sidecar_items`,
      );
    }
    if (value !== null && typeof value === "object" && !Array.isArray(value)) {
      assertNoForbiddenSidecarKeys(value as Record<string, unknown>, `${pathPrefix}${key}.`);
    }
  }
}

export interface StateDbOptions {
  /**
   * Where device secrets, E2E private keys, and OAuth tokens live. Defaults to the process-wide platform store
   * from `secret-store.ts`, which degrades to the legacy plaintext layout when no OS credential store is usable.
   */
  secretStore?: SecretStore;
  /** Receives one-line credential-store warnings. Defaults to stderr. */
  onWarn?: (message: string) => void;
}

export class StateDb {
  readonly dbPath: string;
  /** Credential store backing `deviceSecret`, `e2ePrivateKey`, and OAuth tokens for every profile. */
  readonly secretStore: SecretStore;
  private readonly db: DatabaseSync;
  private readonly onWarn: (message: string) => void;
  private readonly secretPrefix: string;
  private readonly warnedSecretRefs = new Set<string>();
  private closed = false;

  constructor(dataDir: string, options: StateDbOptions = {}) {
    ensureDataDirSync(dataDir);
    this.dbPath = path.join(dataDir, "state.db");
    this.onWarn = options.onWarn ?? ((message: string) => process.stderr.write(`[secrets] ${message}\n`));
    this.secretStore = options.secretStore ?? defaultSecretStoreInstance({ warn: this.onWarn });
    this.secretPrefix = profileSecretPrefix(dataDir);
    this.db = new DatabaseSync(this.dbPath);
    setSecureFileModeSync(this.dbPath, 0o600);
    this.db.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA foreign_keys = ON;
    `);
    this.migrate();
    this.ensureMachineId();
  }

  private migrate(): void {
    const versionRow = this.db.prepare("PRAGMA user_version").get() as SqlRow | undefined;
    const currentVersion = Number(versionRow?.user_version ?? 0);
    if (currentVersion === 0) {
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS kv (
          key TEXT PRIMARY KEY,
          value_json TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS last_session_config (
          agent_id TEXT PRIMARY KEY,
          config_json TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS agent_configs (
          agent_id TEXT PRIMARY KEY,
          enabled INTEGER NOT NULL DEFAULT 0,
          command TEXT,
          args_json TEXT,
          env_json TEXT,
          gateway TEXT,
          provider_id TEXT,
          updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS custom_agents (
          agent_id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          protocol TEXT NOT NULL DEFAULT 'acp',
          command TEXT NOT NULL,
          args_json TEXT NOT NULL,
          env_json TEXT NOT NULL,
          gateway TEXT,
          provider_id TEXT,
          enabled INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS projects (
          id TEXT PRIMARY KEY,
          cwd TEXT NOT NULL UNIQUE,
          name TEXT NOT NULL,
          pinned INTEGER NOT NULL DEFAULT 0,
          sort_key TEXT NOT NULL,
          archived INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_projects_recent
          ON projects (archived, pinned DESC, updated_at DESC);
        CREATE INDEX IF NOT EXISTS idx_projects_manual
          ON projects (archived, pinned DESC, sort_key ASC);

        CREATE TABLE IF NOT EXISTS sessions_meta (
          id TEXT PRIMARY KEY,
          native_session_id TEXT NOT NULL,
          agent_id TEXT NOT NULL,
          cwd TEXT NOT NULL,
          title TEXT NOT NULL,
          pinned INTEGER NOT NULL DEFAULT 0,
          sort_key TEXT NOT NULL,
          unread INTEGER NOT NULL DEFAULT 0,
          archived INTEGER NOT NULL DEFAULT 0,
          hidden INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          selections_json TEXT NOT NULL DEFAULT '{}',
          layout_json TEXT,
          forked_from TEXT,
          UNIQUE (agent_id, native_session_id)
        );
        CREATE INDEX IF NOT EXISTS idx_sessions_recent
          ON sessions_meta (pinned DESC, updated_at DESC);
        CREATE INDEX IF NOT EXISTS idx_sessions_manual
          ON sessions_meta (pinned DESC, sort_key ASC);
        CREATE INDEX IF NOT EXISTS idx_sessions_cwd
          ON sessions_meta (cwd, pinned DESC, updated_at DESC);

        CREATE TABLE IF NOT EXISTS session_sidecar_items (
          session_id TEXT NOT NULL,
          item_key TEXT NOT NULL,
          kind TEXT NOT NULL,
          turn_index INTEGER,
          summary_hash TEXT,
          author_device_id TEXT,
          author_label TEXT,
          client_msg_id TEXT,
          created_at TEXT NOT NULL,
          extra_json TEXT NOT NULL DEFAULT '{}',
          PRIMARY KEY (session_id, item_key),
          FOREIGN KEY (session_id) REFERENCES sessions_meta(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_sidecar_client_msg
          ON session_sidecar_items (session_id, client_msg_id);

        CREATE TABLE IF NOT EXISTS profiles (
          profile_id TEXT PRIMARY KEY,
          server_url TEXT NOT NULL,
          user_id TEXT NOT NULL,
          auth_json TEXT,
          binding_json TEXT,
          pending_login_json TEXT,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS paired_clients (
          profile_id TEXT NOT NULL,
          client_pub_key TEXT NOT NULL,
          client_label TEXT NOT NULL,
          platform TEXT,
          paired_at TEXT NOT NULL,
          last_seen_at TEXT,
          role TEXT NOT NULL DEFAULT 'owner',
          share_id TEXT,
          user_id TEXT,
          user_display_name TEXT,
          PRIMARY KEY (profile_id, client_pub_key),
          FOREIGN KEY (profile_id) REFERENCES profiles(profile_id) ON DELETE CASCADE
        );

        PRAGMA user_version = ${STATE_SCHEMA_VERSION};
      `);
    } else if (currentVersion > STATE_SCHEMA_VERSION) {
      throw new Error(
        `state.db schema version ${currentVersion} is newer than supported version ${STATE_SCHEMA_VERSION}`,
      );
    }
    const cols = this.db.prepare("PRAGMA table_info(sessions_meta)").all() as SqlRow[];
    if (!cols.some((c) => String(c.name) === "custom_title")) {
      this.db.exec("ALTER TABLE sessions_meta ADD COLUMN custom_title TEXT;");
    }
    if (!cols.some((c) => String(c.name) === "layout_json")) {
      this.db.exec("ALTER TABLE sessions_meta ADD COLUMN layout_json TEXT;");
    }
    if (!cols.some((c) => String(c.name) === "archived")) {
      this.db.exec("ALTER TABLE sessions_meta ADD COLUMN archived INTEGER NOT NULL DEFAULT 0;");
    }
    if (!cols.some((c) => String(c.name) === "hidden")) {
      this.db.exec("ALTER TABLE sessions_meta ADD COLUMN hidden INTEGER NOT NULL DEFAULT 0;");
    }
    const agentConfigCols = this.db.prepare("PRAGMA table_info(agent_configs)").all() as SqlRow[];
    if (!agentConfigCols.some((c) => String(c.name) === "scratch_dirs_json")) {
      this.db.exec("ALTER TABLE agent_configs ADD COLUMN scratch_dirs_json TEXT;");
    }
    if (!agentConfigCols.some((c) => String(c.name) === "agy_app_data_dir")) {
      this.db.exec("ALTER TABLE agent_configs ADD COLUMN agy_app_data_dir TEXT;");
    }
    if (!agentConfigCols.some((c) => String(c.name) === "proxy_json")) {
      this.db.exec("ALTER TABLE agent_configs ADD COLUMN proxy_json TEXT;");
    }
    if (!agentConfigCols.some((c) => String(c.name) === "auto_title")) {
      this.db.exec("ALTER TABLE agent_configs ADD COLUMN auto_title INTEGER;");
    }
    const customAgentCols = this.db.prepare("PRAGMA table_info(custom_agents)").all() as SqlRow[];
    if (!customAgentCols.some((c) => String(c.name) === "scratch_dirs_json")) {
      this.db.exec("ALTER TABLE custom_agents ADD COLUMN scratch_dirs_json TEXT;");
    }
    if (!customAgentCols.some((c) => String(c.name) === "proxy_json")) {
      this.db.exec("ALTER TABLE custom_agents ADD COLUMN proxy_json TEXT;");
    }
    const projectCols = this.db.prepare("PRAGMA table_info(projects)").all() as SqlRow[];
    if (!projectCols.some((c) => String(c.name) === "manual")) {
      this.db.exec("ALTER TABLE projects ADD COLUMN manual INTEGER NOT NULL DEFAULT 0;");
    }
    const pairedCols = this.db.prepare("PRAGMA table_info(paired_clients)").all() as SqlRow[];
    if (!pairedCols.some((c) => String(c.name) === "role")) {
      this.db.exec("ALTER TABLE paired_clients ADD COLUMN role TEXT NOT NULL DEFAULT 'owner';");
    }
    if (!pairedCols.some((c) => String(c.name) === "share_id")) {
      this.db.exec("ALTER TABLE paired_clients ADD COLUMN share_id TEXT;");
    }
    if (!pairedCols.some((c) => String(c.name) === "user_id")) {
      this.db.exec("ALTER TABLE paired_clients ADD COLUMN user_id TEXT;");
    }
    if (!pairedCols.some((c) => String(c.name) === "user_display_name")) {
      this.db.exec("ALTER TABLE paired_clients ADD COLUMN user_display_name TEXT;");
    }
    const profileCols = this.db.prepare("PRAGMA table_info(profiles)").all() as SqlRow[];
    if (!profileCols.some((c) => String(c.name) === "secret_refs_json")) {
      // M19: profile secrets live in the OS credential store; this column only holds their references.
      this.db.exec("ALTER TABLE profiles ADD COLUMN secret_refs_json TEXT;");
    }
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS dismissed_sessions (
        id TEXT PRIMARY KEY,
        dismissed_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS provider_bindings (
        agent_id TEXT NOT NULL,
        local_provider_id TEXT NOT NULL,
        source_provider_id TEXT NOT NULL,
        source_format TEXT NOT NULL,
        applied_hash TEXT NOT NULL,
        applied_summary_json TEXT NOT NULL,
        applied_at TEXT NOT NULL,
        PRIMARY KEY (agent_id, local_provider_id)
      );
      CREATE INDEX IF NOT EXISTS idx_provider_bindings_source
        ON provider_bindings (source_provider_id);
    `);
    if (!this.getKv<boolean>(WINDOWS_PROJECT_PATHS_MIGRATION)) {
      this.transaction(() => {
        this.normalizeStoredWindowsPaths();
        this.setKv(WINDOWS_PROJECT_PATHS_MIGRATION, true);
      });
    }
  }

  private normalizeStoredWindowsPaths(): void {
    const groups = new Map<string, ProjectRecord[]>();
    const projects = this.db.prepare("SELECT * FROM projects ORDER BY updated_at DESC, id ASC").all() as SqlRow[];
    for (const row of projects) {
      const project = this.mapProject(row);
      if (!WINDOWS_DRIVE_PATH.test(project.cwd)) continue;
      const cwd = normalizeProjectCwd(project.cwd, "win32");
      const group = groups.get(cwd) ?? [];
      group.push(project);
      groups.set(cwd, group);
    }
    const remove = this.db.prepare("DELETE FROM projects WHERE id = ?");
    const update = this.db.prepare(
      "UPDATE projects SET cwd = ?, name = ?, pinned = ?, sort_key = ?, archived = ?, manual = ?, created_at = ?, updated_at = ? WHERE id = ?",
    );
    for (const [cwd, group] of groups) {
      const latest = group[0]!;
      if (group.length === 1 && latest.cwd === cwd) continue;
      const survivor = group.find((project) => project.cwd === cwd) ?? latest;
      const custom = group.find((project) => project.name !== (path.win32.basename(project.cwd) || project.cwd));
      const pinned = group.find((project) => project.pinned);
      const manual = group.find((project) => project.manual);
      const createdAt = group.reduce((oldest, project) => project.created_at < oldest ? project.created_at : oldest, latest.created_at);
      for (const project of group) {
        if (project.id !== survivor.id) remove.run(project.id);
      }
      update.run(
        cwd,
        custom?.name ?? (path.win32.basename(cwd) || cwd),
        pinned ? 1 : 0,
        (pinned ?? manual ?? survivor).sort_key,
        group.every((project) => project.archived) ? 1 : 0,
        manual ? 1 : 0,
        createdAt,
        latest.updated_at,
        survivor.id,
      );
    }

    const updateSession = this.db.prepare("UPDATE sessions_meta SET cwd = ? WHERE cwd = ?");
    const sessions = this.db.prepare("SELECT DISTINCT cwd FROM sessions_meta").all() as SqlRow[];
    for (const row of sessions) {
      const cwd = String(row.cwd);
      if (!WINDOWS_DRIVE_PATH.test(cwd)) continue;
      const normalized = normalizeProjectCwd(cwd, "win32");
      if (normalized !== cwd) updateSession.run(normalized, cwd);
    }
  }

  private ensureMachineId(): void {
    const existing = this.getKv<string>("machine_id");
    if (!existing) {
      this.setKv("machine_id", randomUUID());
    }
  }

  transaction<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const result = fn();
      this.db.exec("COMMIT");
      return result;
    } catch (err) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        // ignore rollback error
      }
      throw err;
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.db.close();
  }

  // --- KV / Global settings ---

  getKv<T>(key: string): T | null {
    const row = this.db.prepare("SELECT value_json FROM kv WHERE key = ?").get(key) as
      | SqlRow
      | undefined;
    if (!row) return null;
    return parseNullableJson<T>(row.value_json);
  }

  setKv(key: string, value: unknown): void {
    this.db
      .prepare(
        `INSERT INTO kv (key, value_json, updated_at) VALUES (?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`,
      )
      .run(key, JSON.stringify(value), nowIso());
  }

  getMachineId(): string {
    const id = this.getKv<string>("machine_id");
    if (!id) {
      const created = randomUUID();
      this.setKv("machine_id", created);
      return created;
    }
    return id;
  }

  getActiveProfileId(): string | null {
    return this.getKv<string | null>("active_profile_id");
  }

  setActiveProfileId(profileId: string | null): void {
    this.setKv("active_profile_id", profileId);
  }

  getSettings(): GlobalSettings {
    const saved = this.getKv<Partial<GlobalSettings>>("settings") ?? {};
    const allowLocalMcp =
      typeof saved.allowLocalMcp === "boolean"
        ? saved.allowLocalMcp
        : typeof saved.allowMcp === "boolean"
          ? saved.allowMcp
          : true;
    return {
      idleSleepSeconds: saved.idleSleepSeconds === undefined ? 1800 : saved.idleSleepSeconds,
      sortMode: saved.sortMode === "manual" ? "manual" : "recent",
      defaultCwd: saved.defaultCwd ?? null,
      deviceName: typeof saved.deviceName === "string" && saved.deviceName.trim().length > 0 ? saved.deviceName.trim() : null,
      deviceColor: normalizeDeviceColor(saved.deviceColor),
      allowMcp: allowLocalMcp,
      allowLocalMcp,
      serviceProxy: normalizeProxyConfig(saved.serviceProxy, DEFAULT_PROXY_CONFIG),
      terminalProxy: normalizeProxyConfig(saved.terminalProxy, DEFAULT_PROXY_CONFIG),
    };
  }

  /**
   * Effective loopback (`127.0.0.1`) Local MCP policy across offline (`binding == null`),
   * standard (`normal`), and end-to-end encrypted (`encrypted`) modes.
   */
  getEffectiveAllowLocalMcp(binding?: ProfileBindingData | null): boolean {
    if (binding) {
      return typeof binding.allowLocalMcp === "boolean" ? binding.allowLocalMcp : binding.allowMcp;
    }
    return this.getSettings().allowLocalMcp;
  }

  /**
   * Effective Cloud (`/mcp`) policy. Always `false` when offline/unbound or in `encrypted` mode
   * (zero-trust invariant: encrypted devices never accept Cloud MCP calls).
   *
   * Cloud MCP is the one capability the control plane itself can drive, so it is opt-in: a binding that never
   * recorded a decision (older state, or a device enrolled before the flag existed) reads as `false`. It must not
   * fall back to `allowMcp`, which is the legacy *local* (loopback) preference and used to default to `true`.
   */
  getEffectiveAllowCloudMcp(binding?: ProfileBindingData | null): boolean {
    if (!binding || binding.mode === "encrypted") {
      return false;
    }
    return binding.allowCloudMcp === true;
  }

  /**
   * Legacy combined MCP flag (`true` if either Local MCP or Cloud MCP is enabled).
   * Prefer `getEffectiveAllowLocalMcp` / `getEffectiveAllowCloudMcp` for enforcement.
   */
  getEffectiveAllowMcp(binding?: ProfileBindingData | null): boolean {
    return this.getEffectiveAllowLocalMcp(binding) || this.getEffectiveAllowCloudMcp(binding);
  }

  getOrCreateLocalMcpToken(nowMs: number = Date.now()): string {
    const existing = this.getKv<string>(LOCAL_MCP_TOKEN_KV_KEY);
    if (typeof existing === "string" && existing.startsWith("aamcp_local_") && existing.length >= 24) {
      const issuedAt = this.getKv<number>(LOCAL_MCP_TOKEN_ISSUED_AT_KV_KEY);
      if (typeof issuedAt !== "number" || !Number.isFinite(issuedAt)) {
        // Token predates the rotation clock: start the clock now rather than logging everyone out on upgrade.
        this.setKv(LOCAL_MCP_TOKEN_ISSUED_AT_KV_KEY, nowMs);
        return existing;
      }
      if (nowMs - issuedAt < LOCAL_MCP_TOKEN_TTL_MS) return existing;
    }
    return this.rotateLocalMcpToken(nowMs);
  }

  /** Rotates the loopback MCP token and restarts its 90-day lifetime. */
  rotateLocalMcpToken(nowMs: number = Date.now()): string {
    const token = `aamcp_local_${randomBytes(32).toString("base64url")}`;
    this.setKv(LOCAL_MCP_TOKEN_KV_KEY, token);
    this.setKv(LOCAL_MCP_TOKEN_ISSUED_AT_KV_KEY, nowMs);
    return token;
  }

  /** When the current loopback MCP token stops being accepted (`null` when none was ever issued). */
  getLocalMcpTokenExpiresAtMs(): number | null {
    const issuedAt = this.getKv<number>(LOCAL_MCP_TOKEN_ISSUED_AT_KV_KEY);
    if (typeof issuedAt !== "number" || !Number.isFinite(issuedAt)) return null;
    return issuedAt + LOCAL_MCP_TOKEN_TTL_MS;
  }

  getPendingCloudAppearanceSync(): PendingCloudAppearanceSync {
    const raw = this.getKv<Partial<PendingCloudAppearanceSync>>(PENDING_CLOUD_APPEARANCE_SYNC_KV_KEY);
    return {
      name: raw?.name === true,
      color: raw?.color === true,
    };
  }

  markPendingCloudAppearanceSync(patch: Partial<PendingCloudAppearanceSync>): PendingCloudAppearanceSync {
    const cur = this.getPendingCloudAppearanceSync();
    const next: PendingCloudAppearanceSync = {
      name: patch.name === undefined ? cur.name : Boolean(patch.name),
      color: patch.color === undefined ? cur.color : Boolean(patch.color),
    };
    if (!next.name && !next.color) {
      this.setKv(PENDING_CLOUD_APPEARANCE_SYNC_KV_KEY, null);
    } else {
      this.setKv(PENDING_CLOUD_APPEARANCE_SYNC_KV_KEY, next);
    }
    return next;
  }

  clearPendingCloudAppearanceSync(fields?: { name?: boolean; color?: boolean }): PendingCloudAppearanceSync {
    if (!fields) {
      this.setKv(PENDING_CLOUD_APPEARANCE_SYNC_KV_KEY, null);
      return { name: false, color: false };
    }
    return this.markPendingCloudAppearanceSync({
      ...(fields.name ? { name: false } : {}),
      ...(fields.color ? { color: false } : {}),
    });
  }

  updateSettings(
    patch: Partial<GlobalSettings>,
    options?: { markCloudSync?: boolean },
  ): GlobalSettings {
    const current = this.getSettings();
    const normalizedName =
      patch.deviceName === undefined
        ? current.deviceName
        : patch.deviceName === null || patch.deviceName.trim().length === 0
          ? null
          : patch.deviceName.trim();
    const normalizedColor =
      patch.deviceColor === undefined
        ? current.deviceColor
        : patch.deviceColor === null
          ? null
          : normalizeDeviceColor(patch.deviceColor);
    const nextAllowLocalMcp =
      typeof patch.allowLocalMcp === "boolean"
        ? patch.allowLocalMcp
        : typeof patch.allowMcp === "boolean"
          ? patch.allowMcp
          : current.allowLocalMcp;
    const next: GlobalSettings = {
      idleSleepSeconds:
        patch.idleSleepSeconds === undefined ? current.idleSleepSeconds : patch.idleSleepSeconds,
      sortMode: patch.sortMode ?? current.sortMode,
      defaultCwd: patch.defaultCwd === undefined ? current.defaultCwd : patch.defaultCwd,
      deviceName: normalizedName,
      deviceColor: normalizedColor,
      allowMcp: nextAllowLocalMcp,
      allowLocalMcp: nextAllowLocalMcp,
      serviceProxy:
        patch.serviceProxy === undefined
          ? current.serviceProxy
          : normalizeProxyConfig(patch.serviceProxy, DEFAULT_PROXY_CONFIG),
      terminalProxy:
        patch.terminalProxy === undefined
          ? current.terminalProxy
          : normalizeProxyConfig(patch.terminalProxy, DEFAULT_PROXY_CONFIG),
    };
    this.setKv("settings", next);
    if (options?.markCloudSync !== false) {
      const nameChanged = patch.deviceName !== undefined && normalizedName !== current.deviceName && normalizedName !== null;
      const colorChanged = patch.deviceColor !== undefined && normalizedColor !== current.deviceColor;
      if (nameChanged || colorChanged) {
        this.markPendingCloudAppearanceSync({
          ...(nameChanged ? { name: true } : {}),
          ...(colorChanged ? { color: true } : {}),
        });
      }
    }
    if (patch.deviceName !== undefined && normalizedName !== null) {
      const activeProfileId = this.getActiveProfileId();
      if (activeProfileId) {
        const profile = this.getProfile(activeProfileId);
        if (profile?.binding) {
          this.upsertProfileBinding(profile.profileId, profile.serverUrl, profile.userId, {
            ...profile.binding,
            deviceName: normalizedName,
          });
        }
      }
    }
    return next;
  }

  // --- Last session config ---

  getLastSessionConfig(agentId: string): Record<string, unknown> | null {
    const row = this.db
      .prepare("SELECT config_json FROM last_session_config WHERE agent_id = ?")
      .get(agentId) as SqlRow | undefined;
    if (!row) return null;
    return parseNullableJson<Record<string, unknown>>(row.config_json);
  }

  setLastSessionConfig(agentId: string, config: Record<string, unknown>): void {
    this.db
      .prepare(
        `INSERT INTO last_session_config (agent_id, config_json, updated_at) VALUES (?, ?, ?)
         ON CONFLICT(agent_id) DO UPDATE SET config_json = excluded.config_json, updated_at = excluded.updated_at`,
      )
      .run(agentId, JSON.stringify(config), nowIso());
  }

  // --- Agent configs & custom agents ---

  private mapAgentConfig(row: SqlRow): AgentConfigRecord {
    const rawProxy = parseNullableJson<Partial<ProxyConfig>>(row.proxy_json);
    return {
      agentId: String(row.agent_id),
      enabled: Number(row.enabled) === 1,
      command: row.command === null ? null : String(row.command),
      args: parseNullableJson<string[]>(row.args_json),
      env: parseNullableJson<Record<string, string>>(row.env_json),
      gateway: row.gateway === null ? null : String(row.gateway),
      providerId: row.provider_id === null ? null : String(row.provider_id),
      scratchDirs: parseNullableJson<string[]>(row.scratch_dirs_json),
      agyAppDataDir: parseAgyAppDataDir(row.agy_app_data_dir),
      proxy: rawProxy ? normalizeProxyConfig(rawProxy, DEFAULT_PROXY_CONFIG) : null,
      autoTitle: row.auto_title == null ? null : Number(row.auto_title) === 1,
      updatedAt: String(row.updated_at),
    };
  }

  getAgentConfig(agentId: string): AgentConfigRecord | null {
    const row = this.db
      .prepare("SELECT * FROM agent_configs WHERE agent_id = ?")
      .get(agentId) as SqlRow | undefined;
    return row ? this.mapAgentConfig(row) : null;
  }

  listAgentConfigs(): AgentConfigRecord[] {
    const rows = this.db
      .prepare("SELECT * FROM agent_configs ORDER BY agent_id ASC")
      .all() as SqlRow[];
    return rows.map((r) => this.mapAgentConfig(r));
  }

  upsertAgentConfig(
    agentId: string,
    patch: Partial<Omit<AgentConfigRecord, "agentId" | "updatedAt">>,
  ): AgentConfigRecord {
    const existing = this.getAgentConfig(agentId);
    const updatedAt = nowIso();
    const merged: AgentConfigRecord = {
      agentId,
      enabled: patch.enabled ?? existing?.enabled ?? false,
      command: patch.command === undefined ? (existing?.command ?? null) : patch.command,
      args: patch.args === undefined ? (existing?.args ?? null) : patch.args,
      env: patch.env === undefined ? (existing?.env ?? null) : patch.env,
      gateway: patch.gateway === undefined ? (existing?.gateway ?? null) : patch.gateway,
      providerId: patch.providerId === undefined ? (existing?.providerId ?? null) : patch.providerId,
      scratchDirs: patch.scratchDirs === undefined ? (existing?.scratchDirs ?? null) : patch.scratchDirs,
      agyAppDataDir: patch.agyAppDataDir === undefined ? (existing?.agyAppDataDir ?? null) : patch.agyAppDataDir,
      proxy: patch.proxy === undefined ? (existing?.proxy ?? null) : patch.proxy,
      autoTitle: patch.autoTitle === undefined ? (existing?.autoTitle ?? null) : patch.autoTitle,
      updatedAt,
    };
    this.db
      .prepare(
        `INSERT INTO agent_configs (agent_id, enabled, command, args_json, env_json, gateway, provider_id, scratch_dirs_json, agy_app_data_dir, proxy_json, auto_title, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(agent_id) DO UPDATE SET
           enabled = excluded.enabled,
           command = excluded.command,
           args_json = excluded.args_json,
           env_json = excluded.env_json,
           gateway = excluded.gateway,
           provider_id = excluded.provider_id,
           scratch_dirs_json = excluded.scratch_dirs_json,
           agy_app_data_dir = excluded.agy_app_data_dir,
           proxy_json = excluded.proxy_json,
           auto_title = excluded.auto_title,
           updated_at = excluded.updated_at`,
      )
      .run(
        merged.agentId,
        merged.enabled ? 1 : 0,
        merged.command,
        merged.args === null ? null : JSON.stringify(merged.args),
        merged.env === null ? null : JSON.stringify(merged.env),
        merged.gateway,
        merged.providerId,
        merged.scratchDirs === null ? null : JSON.stringify(merged.scratchDirs),
        merged.agyAppDataDir,
        merged.proxy == null ? null : JSON.stringify(merged.proxy),
        merged.autoTitle == null ? null : Number(merged.autoTitle),
        merged.updatedAt,
      );
    return merged;
  }

  private mapCustomAgent(row: SqlRow): CustomAgentRecord {
    const rawProxy = parseNullableJson<Partial<ProxyConfig>>(row.proxy_json);
    return {
      agentId: String(row.agent_id),
      name: String(row.name),
      protocol: row.protocol === "aap" ? "aap" : "acp",
      command: String(row.command),
      args: parseJson<string[]>(row.args_json, []),
      env: parseJson<Record<string, string>>(row.env_json, {}),
      gateway: row.gateway === null ? null : String(row.gateway),
      providerId: row.provider_id === null ? null : String(row.provider_id),
      scratchDirs: parseJson<string[]>(row.scratch_dirs_json, []),
      proxy: rawProxy ? normalizeProxyConfig(rawProxy, DEFAULT_PROXY_CONFIG) : null,
      enabled: Number(row.enabled) === 1,
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }

  listCustomAgents(): CustomAgentRecord[] {
    const rows = this.db
      .prepare("SELECT * FROM custom_agents ORDER BY created_at ASC, agent_id ASC")
      .all() as SqlRow[];
    return rows.map((r) => this.mapCustomAgent(r));
  }

  getCustomAgent(agentId: string): CustomAgentRecord | null {
    const row = this.db
      .prepare("SELECT * FROM custom_agents WHERE agent_id = ?")
      .get(agentId) as SqlRow | undefined;
    return row ? this.mapCustomAgent(row) : null;
  }

  upsertCustomAgent(
    input: Omit<CustomAgentRecord, "createdAt" | "updatedAt" | "protocol" | "scratchDirs" | "gateway" | "providerId" | "proxy"> & {
      protocol?: CustomAgentProtocol;
      scratchDirs?: string[];
      gateway?: string | null;
      providerId?: string | null;
      proxy?: ProxyConfig | null;
    },
  ): CustomAgentRecord {
    const existing = this.getCustomAgent(input.agentId);
    const protocol: CustomAgentProtocol = input.protocol ?? existing?.protocol ?? "acp";
    const scratchDirs = input.scratchDirs ?? existing?.scratchDirs ?? [];
    const gateway = input.gateway === undefined ? (existing?.gateway ?? null) : input.gateway;
    const providerId = input.providerId === undefined ? (existing?.providerId ?? null) : input.providerId;
    const proxy = input.proxy === undefined ? (existing?.proxy ?? null) : input.proxy;
    const now = nowIso();
    const createdAt = existing?.createdAt ?? now;
    this.db
      .prepare(
        `INSERT INTO custom_agents (agent_id, name, protocol, command, args_json, env_json, gateway, provider_id, scratch_dirs_json, proxy_json, enabled, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(agent_id) DO UPDATE SET
           name = excluded.name,
           protocol = excluded.protocol,
           command = excluded.command,
           args_json = excluded.args_json,
           env_json = excluded.env_json,
           gateway = excluded.gateway,
           provider_id = excluded.provider_id,
           scratch_dirs_json = excluded.scratch_dirs_json,
           proxy_json = excluded.proxy_json,
           enabled = excluded.enabled,
           updated_at = excluded.updated_at`,
      )
      .run(
        input.agentId,
        input.name,
        protocol,
        input.command,
        JSON.stringify(input.args),
        JSON.stringify(input.env),
        gateway,
        providerId,
        JSON.stringify(scratchDirs),
        proxy === null ? null : JSON.stringify(proxy),
        input.enabled ? 1 : 0,
        createdAt,
        now,
      );
    return { ...input, protocol, scratchDirs, gateway, providerId, proxy, createdAt, updatedAt: now };
  }

  removeCustomAgent(agentId: string): boolean {
    const res = this.db.prepare("DELETE FROM custom_agents WHERE agent_id = ?").run(agentId);
    return Number(res.changes) > 0;
  }

  // --- Projects ---

  private mapProject(row: SqlRow): ProjectRecord {
    return {
      id: String(row.id),
      cwd: String(row.cwd),
      name: String(row.name),
      pinned: Number(row.pinned) === 1,
      sort_key: String(row.sort_key),
      archived: Number(row.archived) === 1,
      manual: Number(row.manual ?? 0) === 1,
      created_at: String(row.created_at),
      updated_at: String(row.updated_at),
    };
  }

  getProject(id: string): ProjectRecord | null {
    const row = this.db.prepare("SELECT * FROM projects WHERE id = ?").get(id) as
      | SqlRow
      | undefined;
    return row ? this.mapProject(row) : null;
  }

  getProjectByCwd(cwd: string): ProjectRecord | null {
    const normalized = normalizeProjectCwd(cwd);
    const row = this.db.prepare("SELECT * FROM projects WHERE cwd = ?").get(normalized) as
      | SqlRow
      | undefined;
    return row ? this.mapProject(row) : null;
  }

  private lastProjectSortKey(pinned: boolean): string | null {
    const row = this.db
      .prepare("SELECT sort_key FROM projects WHERE pinned = ? ORDER BY sort_key DESC LIMIT 1")
      .get(pinned ? 1 : 0) as SqlRow | undefined;
    return row ? String(row.sort_key) : null;
  }

  ensureProjectForCwd(
    cwd: string,
    customName?: string,
    opts?: { unarchive?: boolean; manual?: boolean; updatedAt?: string },
  ): ProjectRecord {
    const normalized = normalizeProjectCwd(cwd);
    const existing = this.getProjectByCwd(normalized);
    if (existing) {
      const needsManual = Boolean(opts?.manual) && !existing.manual;
      const needsUnarchive = Boolean(opts?.unarchive) && existing.archived;
      if (needsManual || needsUnarchive) {
        const updated = this.updateProject(existing.id, {
          ...(needsUnarchive ? { archived: false } : {}),
          ...(needsManual ? { manual: true } : {}),
          ...(customName?.trim() ? { name: customName.trim() } : {}),
        });
        if (updated) return updated;
      }
      return existing;
    }

    const now = nowIso();
    const updatedAt = opts?.updatedAt?.trim() || now;
    const id = randomUUID();
    const name = customName?.trim() || path.basename(normalized) || normalized;
    const sortKey = midpoint(this.lastProjectSortKey(false), null);
    const manual = Boolean(opts?.manual);
    this.db
      .prepare(
        `INSERT INTO projects (id, cwd, name, pinned, sort_key, archived, manual, created_at, updated_at)
         VALUES (?, ?, ?, 0, ?, 0, ?, ?, ?)`,
      )
      .run(id, normalized, name, sortKey, manual ? 1 : 0, now, updatedAt);
    return {
      id,
      cwd: normalized,
      name,
      pinned: false,
      sort_key: sortKey,
      archived: false,
      manual,
      created_at: now,
      updated_at: updatedAt,
    };
  }

  listProjects(opts?: { includeArchived?: boolean; sortMode?: SortMode }): ProjectRecord[] {
    const includeArchived = opts?.includeArchived ?? false;
    const sortMode = opts?.sortMode ?? this.getSettings().sortMode;
    const where = includeArchived ? "" : "WHERE archived = 0";
    // Both modes keep pinned items at the top ordered by sort_key ASC;
    // unpinned items follow updated_at DESC in `recent` mode or sort_key ASC in `manual` mode.
    const orderBy =
      sortMode === "manual"
        ? "ORDER BY pinned DESC, sort_key ASC, updated_at DESC, id ASC"
        : "ORDER BY pinned DESC, CASE WHEN pinned = 1 THEN sort_key ELSE '' END ASC, updated_at DESC, id ASC";
    const rows = this.db.prepare(`SELECT * FROM projects ${where} ${orderBy}`).all() as SqlRow[];
    return rows.map((r) => this.mapProject(r));
  }

  updateProject(
    id: string,
    patch: { name?: string; pinned?: boolean; archived?: boolean; manual?: boolean; updatedAt?: string },
  ): ProjectRecord | null {
    const existing = this.getProject(id);
    if (!existing) return null;
    const nextArchived = patch.archived ?? existing.archived;
    // Hiding a project automatically unpins it unless the caller explicitly sets `pinned`.
    const nextPinned =
      patch.pinned !== undefined
        ? patch.pinned
        : patch.archived === true
          ? false
          : existing.pinned;
    let nextSortKey = existing.sort_key;
    if (nextPinned !== existing.pinned) {
      nextSortKey = midpoint(this.lastProjectSortKey(nextPinned), null);
    }
    const nextName = patch.name !== undefined ? patch.name.trim() || existing.name : existing.name;
    const nextManual =
      patch.manual ??
      (existing.manual || patch.name !== undefined || patch.pinned !== undefined || patch.archived !== undefined);
    const updatedAt = patch.updatedAt ?? nowIso();
    this.db
      .prepare(
        `UPDATE projects SET name = ?, pinned = ?, sort_key = ?, archived = ?, manual = ?, updated_at = ? WHERE id = ?`,
      )
      .run(nextName, nextPinned ? 1 : 0, nextSortKey, nextArchived ? 1 : 0, nextManual ? 1 : 0, updatedAt, id);
    return {
      ...existing,
      name: nextName,
      pinned: nextPinned,
      sort_key: nextSortKey,
      archived: nextArchived,
      manual: nextManual,
      updated_at: updatedAt,
    };
  }

  private normalizeProjectPartitionSortKeys(pinned: boolean): void {
    const rows = this.db
      .prepare("SELECT id FROM projects WHERE pinned = ? ORDER BY updated_at DESC, id ASC")
      .all(pinned ? 1 : 0) as SqlRow[];
    const stmt = this.db.prepare("UPDATE projects SET sort_key = ? WHERE id = ?");
    let last: string | null = null;
    for (const row of rows) {
      last = midpoint(last, null);
      stmt.run(last, String(row.id));
    }
  }

  reorderProject(
    id: string,
    prevId: string | null,
    nextId: string | null,
  ): ProjectRecord | null {
    const target = this.getProject(id);
    if (!target) return null;
    let prev = prevId ? this.getProject(prevId) : null;
    let next = nextId ? this.getProject(nextId) : null;
    if (prevId && !prev) throw new RangeError(`Unknown prev project: ${prevId}`);
    if (nextId && !next) throw new RangeError(`Unknown next project: ${nextId}`);
    if (prev && prev.pinned !== target.pinned) {
      throw new RangeError("Cannot reorder project across pinned/unpinned partitions");
    }
    if (next && next.pinned !== target.pinned) {
      throw new RangeError("Cannot reorder project across pinned/unpinned partitions");
    }
    if (
      (prev && next && prev.sort_key >= next.sort_key) ||
      (prev && !prev.sort_key) ||
      (next && !next.sort_key)
    ) {
      this.normalizeProjectPartitionSortKeys(target.pinned);
      prev = prevId ? this.getProject(prevId) : null;
      next = nextId ? this.getProject(nextId) : null;
    }
    const prevKey = prev?.sort_key ?? null;
    const nextKey = next?.sort_key ?? null;
    const sortKey =
      prevKey !== null && nextKey !== null && prevKey >= nextKey
        ? midpoint(prevKey, null)
        : midpoint(prevKey, nextKey);
    this.db.prepare("UPDATE projects SET sort_key = ?, manual = 1 WHERE id = ?").run(sortKey, id);
    return { ...target, sort_key: sortKey, manual: true };
  }

  deleteProject(id: string): boolean {
    const res = this.db.prepare("DELETE FROM projects WHERE id = ?").run(id);
    return Number(res.changes) > 0;
  }

  /** Remove auto-discovered (`manual = 0`, `pinned = 0`) project entries whose cwd matches a scratch directory. */
  pruneAutoProjectsMatching(shouldPrune: (cwd: string) => boolean): number {
    const rows = this.db
      .prepare("SELECT id, cwd FROM projects WHERE manual = 0 AND pinned = 0")
      .all() as SqlRow[];
    const stmt = this.db.prepare("DELETE FROM projects WHERE id = ?");
    let removed = 0;
    for (const row of rows) {
      if (shouldPrune(String(row.cwd))) {
        removed += Number(stmt.run(String(row.id)).changes);
      }
    }
    return removed;
  }

  // --- Sessions meta ---

  private mapSessionMeta(row: SqlRow): WorkbenchSessionMeta {
    const customTitle =
      typeof row.custom_title === "string" && row.custom_title.trim().length > 0
        ? row.custom_title
        : null;
    return {
      id: String(row.id),
      native_session_id: String(row.native_session_id),
      agent_id: String(row.agent_id),
      cwd: String(row.cwd),
      title: customTitle ?? String(row.title),
      pinned: Number(row.pinned) === 1,
      sort_key: String(row.sort_key),
      unread: Number(row.unread) === 1,
      archived: Number(row.archived) === 1,
      hidden: Number(row.hidden) === 1,
      created_at: String(row.created_at),
      updated_at: String(row.updated_at),
      selections: parseJson<Record<string, unknown>>(row.selections_json, {}),
      layout: parseNullableJson<SessionLayout>(row.layout_json),
      ...(row.forked_from !== null ? { forked_from: String(row.forked_from) } : {}),
    };
  }

  canAutoTitleSession(id: string): boolean {
    return !!this.db.prepare("SELECT 1 FROM sessions_meta WHERE id = ? AND custom_title IS NULL").get(id);
  }

  setSessionCustomTitle(id: string, customTitle: string): WorkbenchSessionMeta | null {
    const existing = this.getSessionMeta(id);
    if (!existing) return null;
    const trimmed = customTitle.trim();
    if (!trimmed) return existing;
    this.db
      .prepare("UPDATE sessions_meta SET title = ?, custom_title = ? WHERE id = ?")
      .run(trimmed, trimmed, id);
    return { ...existing, title: trimmed };
  }

  private firstSessionSortKey(pinned: boolean): string | null {
    const row = this.db
      .prepare("SELECT sort_key FROM sessions_meta WHERE pinned = ? AND sort_key != '' ORDER BY sort_key ASC LIMIT 1")
      .get(pinned ? 1 : 0) as SqlRow | undefined;
    return row ? String(row.sort_key) : null;
  }

  private lastSessionSortKey(pinned: boolean): string | null {
    const row = this.db
      .prepare("SELECT sort_key FROM sessions_meta WHERE pinned = ? ORDER BY sort_key DESC LIMIT 1")
      .get(pinned ? 1 : 0) as SqlRow | undefined;
    return row ? String(row.sort_key) : null;
  }

  getSessionMeta(id: string): WorkbenchSessionMeta | null {
    const row = this.db.prepare("SELECT * FROM sessions_meta WHERE id = ?").get(id) as
      | SqlRow
      | undefined;
    return row ? this.mapSessionMeta(row) : null;
  }

  getSessionMetaByNative(agentId: string, nativeSessionId: string): WorkbenchSessionMeta | null {
    const row = this.db
      .prepare("SELECT * FROM sessions_meta WHERE agent_id = ? AND native_session_id = ?")
      .get(agentId, nativeSessionId) as SqlRow | undefined;
    return row ? this.mapSessionMeta(row) : null;
  }

  upsertSessionMeta(input: {
    id?: string;
    nativeSessionId: string;
    agentId: string;
    cwd: string;
    title: string;
    pinned?: boolean;
    unread?: boolean;
    createdAt?: string;
    updatedAt?: string;
    selections?: Record<string, unknown>;
    forkedFrom?: string | null;
    /** Where to assign `sort_key` for brand-new rows: `"start"` for newly created sessions, `"end"` (default) for bulk/historical discovery. */
    insertAt?: "start" | "end";
  }): WorkbenchSessionMeta {
    const normalizedCwd = normalizeProjectCwd(input.cwd);
    const existing =
      (input.id ? this.getSessionMeta(input.id) : null) ??
      this.getSessionMetaByNative(input.agentId, input.nativeSessionId);
    const now = nowIso();
    const nonEmptyIso = (value?: string): string | undefined => {
      const trimmed = value?.trim();
      return trimmed ? trimmed : undefined;
    };
    if (existing) {
      const nextPinned = input.pinned ?? existing.pinned;
      let sortKey = existing.sort_key;
      if (input.pinned !== undefined && input.pinned !== existing.pinned) {
        sortKey = midpoint(this.lastSessionSortKey(nextPinned), null);
      } else if (input.insertAt === "start") {
        const firstKey = this.firstSessionSortKey(nextPinned);
        if (firstKey && existing.sort_key !== firstKey) {
          sortKey = midpoint(null, firstKey);
        }
      }
      const incomingUpdatedAt = nonEmptyIso(input.updatedAt);
      const updated: WorkbenchSessionMeta = {
        ...existing,
        cwd: normalizedCwd,
        title: input.title,
        pinned: nextPinned,
        sort_key: sortKey,
        unread: input.unread ?? existing.unread,
        updated_at: incomingUpdatedAt ?? (existing.updated_at || now),
        selections: input.selections ?? existing.selections,
        ...(input.forkedFrom !== undefined
          ? input.forkedFrom
            ? { forked_from: input.forkedFrom }
            : {}
          : existing.forked_from
            ? { forked_from: existing.forked_from }
            : {}),
      };
      this.db
        .prepare(
          `UPDATE sessions_meta
           SET cwd = ?, title = ?, pinned = ?, sort_key = ?, unread = ?, updated_at = ?, selections_json = ?, forked_from = ?
           WHERE id = ?`,
        )
        .run(
          updated.cwd,
          updated.title,
          updated.pinned ? 1 : 0,
          updated.sort_key,
          updated.unread ? 1 : 0,
          updated.updated_at,
          JSON.stringify(updated.selections),
          updated.forked_from ?? null,
          updated.id,
        );
      return updated;
    }

    const id = input.id ?? `${input.agentId}:${input.nativeSessionId}`;
    const pinned = input.pinned ?? false;
    const sortKey =
      input.insertAt === "start"
        ? midpoint(null, this.firstSessionSortKey(pinned))
        : midpoint(this.lastSessionSortKey(pinned), null);
    const incomingCreated = nonEmptyIso(input.createdAt);
    const incomingUpdated = nonEmptyIso(input.updatedAt);
    const createdAt = incomingCreated ?? incomingUpdated ?? now;
    const updatedAt = incomingUpdated && incomingUpdated >= createdAt ? incomingUpdated : createdAt;
    const selections = input.selections ?? {};
    const unread = input.unread ?? false;
    this.db
      .prepare(
        `INSERT INTO sessions_meta (id, native_session_id, agent_id, cwd, title, pinned, sort_key, unread, created_at, updated_at, selections_json, forked_from)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.nativeSessionId,
        input.agentId,
        normalizedCwd,
        input.title,
        pinned ? 1 : 0,
        sortKey,
        unread ? 1 : 0,
        createdAt,
        updatedAt,
        JSON.stringify(selections),
        input.forkedFrom ?? null,
      );
    return {
      id,
      native_session_id: input.nativeSessionId,
      agent_id: input.agentId,
      cwd: normalizedCwd,
      title: input.title,
      pinned,
      sort_key: sortKey,
      unread,
      archived: false,
      hidden: false,
      layout: null,
      created_at: createdAt,
      updated_at: updatedAt,
      selections,
      ...(input.forkedFrom ? { forked_from: input.forkedFrom } : {}),
    };
  }

  listSessionsMeta(opts?: {
    cwd?: string;
    agentId?: string;
    sortMode?: SortMode;
    excludeHidden?: boolean;
    limit?: number;
  }): WorkbenchSessionMeta[] {
    const clauses: string[] = [];
    const params: SQLInputValue[] = [];
    if (opts?.cwd) {
      clauses.push("cwd = ?");
      params.push(normalizeProjectCwd(opts.cwd));
    }
    if (opts?.agentId) {
      clauses.push("agent_id = ?");
      params.push(opts.agentId);
    }
    if (opts?.excludeHidden) {
      clauses.push("hidden = 0");
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    const sortMode = opts?.sortMode ?? this.getSettings().sortMode;
    const orderBy =
      sortMode === "manual"
        ? "ORDER BY pinned DESC, sort_key ASC, updated_at DESC, id ASC"
        : "ORDER BY pinned DESC, CASE WHEN pinned = 1 THEN sort_key ELSE '' END ASC, updated_at DESC, id ASC";
    const limitClause =
      typeof opts?.limit === "number" && Number.isInteger(opts.limit) && opts.limit > 0
        ? " LIMIT ?"
        : "";
    if (limitClause) {
      params.push(opts!.limit!);
    }
    const rows = this.db
      .prepare(`SELECT * FROM sessions_meta ${where} ${orderBy}${limitClause}`)
      .all(...params) as SqlRow[];
    return rows.map((r) => this.mapSessionMeta(r));
  }

  updateSessionMeta(
    id: string,
    patch: {
      title?: string;
      pinned?: boolean;
      unread?: boolean;
      archived?: boolean;
      hidden?: boolean;
      updatedAt?: string;
      selections?: Record<string, unknown>;
      layout?: SessionLayout | null;
    },
  ): WorkbenchSessionMeta | null {
    const existing = this.getSessionMeta(id);
    if (!existing) return null;
    const nextArchived = patch.archived ?? existing.archived;
    // Hiding a conversation automatically unpins it unless the caller explicitly sets `pinned`.
    const nextPinned =
      patch.pinned !== undefined
        ? patch.pinned
        : patch.archived === true
          ? false
          : existing.pinned;
    let sortKey = existing.sort_key;
    if (nextPinned !== existing.pinned) {
      sortKey = midpoint(this.lastSessionSortKey(nextPinned), null);
    }
    const updated: WorkbenchSessionMeta = {
      ...existing,
      title: patch.title ?? existing.title,
      pinned: nextPinned,
      sort_key: sortKey,
      unread: patch.unread ?? existing.unread,
      archived: nextArchived,
      hidden: patch.hidden ?? existing.hidden,
      updated_at: patch.updatedAt ?? existing.updated_at,
      selections: patch.selections ?? existing.selections,
      layout: patch.layout !== undefined ? patch.layout : existing.layout,
    };
    this.db
      .prepare(
        `UPDATE sessions_meta SET title = ?, pinned = ?, sort_key = ?, unread = ?, archived = ?, hidden = ?, updated_at = ?, selections_json = ?, layout_json = ? WHERE id = ?`,
      )
      .run(
        updated.title,
        updated.pinned ? 1 : 0,
        updated.sort_key,
        updated.unread ? 1 : 0,
        updated.archived ? 1 : 0,
        updated.hidden ? 1 : 0,
        updated.updated_at,
        JSON.stringify(updated.selections),
        updated.layout ? JSON.stringify(updated.layout) : null,
        id,
      );
    return updated;
  }

  private normalizeSessionPartitionSortKeys(pinned: boolean, cwd?: string): void {
    const rows = (
      cwd
        ? this.db
            .prepare("SELECT id FROM sessions_meta WHERE pinned = ? AND cwd = ? ORDER BY updated_at DESC, id ASC")
            .all(pinned ? 1 : 0, cwd)
        : this.db
            .prepare("SELECT id FROM sessions_meta WHERE pinned = ? ORDER BY updated_at DESC, id ASC")
            .all(pinned ? 1 : 0)
    ) as SqlRow[];
    const stmt = this.db.prepare("UPDATE sessions_meta SET sort_key = ? WHERE id = ?");
    let last: string | null = null;
    for (const row of rows) {
      last = midpoint(last, null);
      stmt.run(last, String(row.id));
    }
  }

  reorderSession(
    id: string,
    prevId: string | null,
    nextId: string | null,
  ): WorkbenchSessionMeta | null {
    const target = this.getSessionMeta(id);
    if (!target) return null;
    let prev = prevId ? this.getSessionMeta(prevId) : null;
    let next = nextId ? this.getSessionMeta(nextId) : null;
    if (prevId && !prev) throw new RangeError(`Unknown prev session: ${prevId}`);
    if (nextId && !next) throw new RangeError(`Unknown next session: ${nextId}`);
    if (prev && prev.pinned !== target.pinned) {
      throw new RangeError("Cannot reorder session across pinned/unpinned partitions");
    }
    if (next && next.pinned !== target.pinned) {
      throw new RangeError("Cannot reorder session across pinned/unpinned partitions");
    }
    if (
      (prev && next && prev.sort_key >= next.sort_key) ||
      (prev && !prev.sort_key) ||
      (next && !next.sort_key)
    ) {
      this.normalizeSessionPartitionSortKeys(target.pinned, target.cwd);
      prev = prevId ? this.getSessionMeta(prevId) : null;
      next = nextId ? this.getSessionMeta(nextId) : null;
    }
    const prevKey = prev?.sort_key ?? null;
    const nextKey = next?.sort_key ?? null;
    const sortKey =
      prevKey !== null && nextKey !== null && prevKey >= nextKey
        ? midpoint(prevKey, null)
        : midpoint(prevKey, nextKey);
    this.db.prepare("UPDATE sessions_meta SET sort_key = ? WHERE id = ?").run(sortKey, id);
    return { ...target, sort_key: sortKey };
  }

  deleteSessionMeta(id: string): boolean {
    const res = this.db.prepare("DELETE FROM sessions_meta WHERE id = ?").run(id);
    return Number(res.changes) > 0;
  }

  dismissSession(id: string): void {
    this.db
      .prepare(
        `INSERT INTO dismissed_sessions (id, dismissed_at) VALUES (?, ?)
         ON CONFLICT(id) DO UPDATE SET dismissed_at = excluded.dismissed_at`,
      )
      .run(id, nowIso());
  }

  undismissSession(id: string): void {
    this.db.prepare("DELETE FROM dismissed_sessions WHERE id = ?").run(id);
  }

  isSessionDismissed(id: string): boolean {
    const row = this.db
      .prepare("SELECT 1 FROM dismissed_sessions WHERE id = ?")
      .get(id) as SqlRow | undefined;
    return row !== undefined;
  }

  // --- Session sidecar items (auxiliary attribution ONLY — zero message bodies) ---

  private mapSidecarItem(row: SqlRow): SessionSidecarItem {
    return {
      sessionId: String(row.session_id),
      itemKey: String(row.item_key),
      kind: String(row.kind),
      turnIndex: row.turn_index === null ? null : Number(row.turn_index),
      summaryHash: row.summary_hash === null ? null : String(row.summary_hash),
      authorDeviceId: row.author_device_id === null ? null : String(row.author_device_id),
      authorLabel: row.author_label === null ? null : String(row.author_label),
      clientMsgId: row.client_msg_id === null ? null : String(row.client_msg_id),
      createdAt: String(row.created_at),
      extra: parseJson<Record<string, unknown>>(row.extra_json, {}),
    };
  }

  upsertSidecarItem(input: {
    sessionId: string;
    itemKey: string;
    kind: string;
    turnIndex?: number | null;
    summaryHash?: string | null;
    authorDeviceId?: string | null;
    authorLabel?: string | null;
    clientMsgId?: string | null;
    createdAt?: string;
    extra?: Record<string, unknown>;
  }): SessionSidecarItem {
    const extra = input.extra ?? {};
    assertNoForbiddenSidecarKeys(extra);
    const createdAt = input.createdAt ?? nowIso();
    this.db
      .prepare(
        `INSERT INTO session_sidecar_items
           (session_id, item_key, kind, turn_index, summary_hash, author_device_id, author_label, client_msg_id, created_at, extra_json)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(session_id, item_key) DO UPDATE SET
           kind = excluded.kind,
           turn_index = excluded.turn_index,
           summary_hash = excluded.summary_hash,
           author_device_id = excluded.author_device_id,
           author_label = excluded.author_label,
           client_msg_id = excluded.client_msg_id,
           extra_json = excluded.extra_json`,
      )
      .run(
        input.sessionId,
        input.itemKey,
        input.kind,
        input.turnIndex ?? null,
        input.summaryHash ?? null,
        input.authorDeviceId ?? null,
        input.authorLabel ?? null,
        input.clientMsgId ?? null,
        createdAt,
        JSON.stringify(extra),
      );
    return {
      sessionId: input.sessionId,
      itemKey: input.itemKey,
      kind: input.kind,
      turnIndex: input.turnIndex ?? null,
      summaryHash: input.summaryHash ?? null,
      authorDeviceId: input.authorDeviceId ?? null,
      authorLabel: input.authorLabel ?? null,
      clientMsgId: input.clientMsgId ?? null,
      createdAt,
      extra,
    };
  }

  listSidecarItems(sessionId: string): SessionSidecarItem[] {
    const rows = this.db
      .prepare(
        "SELECT * FROM session_sidecar_items WHERE session_id = ? ORDER BY created_at ASC, item_key ASC",
      )
      .all(sessionId) as SqlRow[];
    return rows.map((r) => this.mapSidecarItem(r));
  }

  findSidecarByClientMsgId(sessionId: string, clientMsgId: string): SessionSidecarItem | null {
    const row = this.db
      .prepare(
        "SELECT * FROM session_sidecar_items WHERE session_id = ? AND client_msg_id = ? LIMIT 1",
      )
      .get(sessionId, clientMsgId) as SqlRow | undefined;
    return row ? this.mapSidecarItem(row) : null;
  }

  // --- Profiles & paired clients ---

  private mapProfile(row: SqlRow): ProfileRecord {
    const hydrated = this.hydrateProfileSecrets(row);
    return {
      profileId: String(row.profile_id),
      serverUrl: String(row.server_url),
      userId: String(row.user_id),
      auth: hydrated.auth,
      binding: hydrated.binding,
      pendingLogin: parseNullableJson<PendingLoginData>(row.pending_login_json),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }

  private getRawProfileRow(profileId: string): SqlRow | null {
    const row = this.db.prepare("SELECT * FROM profiles WHERE profile_id = ?").get(profileId) as
      | SqlRow
      | undefined;
    return row ?? null;
  }

  /**
   * Resolves the secret fields of one `profiles` row, moving pre-M19 plaintext into the credential store on the
   * first read.
   *
   * Every branch is deliberately conservative: a value is only dropped from the JSON column once the credential
   * store has accepted *and* returned it, and a reference whose store entry disappeared falls back to whatever
   * plaintext survived. Losing a refresh token or a device secret costs the user their login, which is worse than
   * leaving a secret on disk for one more run.
   */
  private hydrateProfileSecrets(row: SqlRow): {
    auth: ProfileAuthData | null;
    binding: ProfileBindingData | null;
  } {
    const profileId = String(row.profile_id);
    const refs = parseProfileSecretRefs(row.secret_refs_json);
    const rawAuth = parseNullableJson<Record<string, unknown>>(row.auth_json);
    const rawBinding = parseNullableJson<Record<string, unknown>>(row.binding_json);

    const resolve = (field: ProfileSecretField, inline: unknown): string | undefined => {
      const plaintext = typeof inline === "string" && inline.length > 0 ? inline : undefined;
      const ref = refs[field];
      if (ref) {
        const stored = this.secretStore.getSync(ref);
        if (stored !== null && stored.length > 0) {
          return stored;
        }
        if (plaintext !== undefined) {
          // Credential store lost the entry (keychain reset, item removed): keep the surviving plaintext and try
          // to put it back rather than logging the device out.
          this.writeSecret(field, profileId, refs, plaintext);
          return plaintext;
        }
        this.warnSecretOnce(
          `${field}:${ref}`,
          `${field} for profile ${shortProfileId(profileId)} is missing from the OS credential store; treating it as absent (re-login or re-enroll may be required)`,
        );
        return undefined;
      }
      if (plaintext === undefined) return undefined;
      // Pre-M19 row: transparently migrate on first read. A failed write silently keeps the plaintext.
      this.writeSecret(field, profileId, refs, plaintext);
      return plaintext;
    };

    let auth: ProfileAuthData | null = null;
    if (rawAuth) {
      const authCopy: Record<string, unknown> = { ...rawAuth };
      const accessToken = resolve(PROFILE_SECRET_FIELDS.accessToken, rawAuth.accessToken);
      authCopy.accessToken = accessToken ?? "";
      // Resolve the refresh token when the column still carries one *or* when the store owns it: after migration
      // the JSON column has no `refreshToken` key at all.
      if (rawAuth.refreshToken !== undefined || refs[PROFILE_SECRET_FIELDS.refreshToken]) {
        const refreshToken = resolve(PROFILE_SECRET_FIELDS.refreshToken, rawAuth.refreshToken);
        if (refreshToken === undefined) delete authCopy.refreshToken;
        else authCopy.refreshToken = refreshToken;
      }
      auth = authCopy as unknown as ProfileAuthData;
    }

    let binding: ProfileBindingData | null = null;
    if (rawBinding) {
      const bindingCopy: Record<string, unknown> = { ...rawBinding };
      if (
        (rawBinding.deviceSecret !== undefined && rawBinding.deviceSecret !== null) ||
        refs[PROFILE_SECRET_FIELDS.deviceSecret]
      ) {
        const deviceSecret = resolve(PROFILE_SECRET_FIELDS.deviceSecret, rawBinding.deviceSecret);
        if (deviceSecret === undefined) delete bindingCopy.deviceSecret;
        else bindingCopy.deviceSecret = deviceSecret;
      }
      const e2ePrivateKey = resolve(PROFILE_SECRET_FIELDS.e2ePrivateKey, rawBinding.e2ePrivateKey);
      bindingCopy.e2ePrivateKey = e2ePrivateKey ?? "";
      binding = bindingCopy as unknown as ProfileBindingData;
    }

    this.persistHydratedProfileRow(row, auth, binding, refs);
    return { auth, binding };
  }

  /**
   * Writes back the stripped JSON + reference map when hydration changed anything (first read of a pre-M19 row,
   * repair of a lost store entry, retired reference). Comparing serialized columns keeps this a no-op — no write,
   * no `VACUUM` — for every later read.
   */
  private persistHydratedProfileRow(
    row: SqlRow,
    auth: ProfileAuthData | null,
    binding: ProfileBindingData | null,
    refs: ProfileSecretRefs,
  ): void {
    const authJson =
      auth === null
        ? (typeof row.auth_json === "string" ? row.auth_json : null)
        : JSON.stringify(stripProfileAuthSecrets(auth as unknown as Record<string, unknown>, refs));
    const bindingJson =
      binding === null
        ? (typeof row.binding_json === "string" ? row.binding_json : null)
        : JSON.stringify(stripProfileBindingSecrets(binding as unknown as Record<string, unknown>, refs));
    const refsJson = stringifyProfileSecretRefs(refs);
    const previousAuthJson = typeof row.auth_json === "string" ? row.auth_json : null;
    const previousBindingJson = typeof row.binding_json === "string" ? row.binding_json : null;
    const previousRefsJson = typeof row.secret_refs_json === "string" ? row.secret_refs_json : null;
    if (authJson === previousAuthJson && bindingJson === previousBindingJson && refsJson === previousRefsJson) {
      return;
    }
    this.db
      .prepare("UPDATE profiles SET auth_json = ?, binding_json = ?, secret_refs_json = ? WHERE profile_id = ?")
      .run(authJson, bindingJson, refsJson, String(row.profile_id));
    this.compactStateDbAfterSecretRemoval();
  }

  /**
   * Stores one secret and records its reference. Returns `false` — leaving the caller's inline value in place —
   * whenever the OS credential store is unavailable, refuses the write, or cannot read the value back.
   */
  private writeSecret(
    field: ProfileSecretField,
    profileId: string,
    refs: ProfileSecretRefs,
    value: string,
  ): boolean {
    if (value.length === 0) {
      delete refs[field];
      return false;
    }
    const store = this.secretStore;
    if (!store.isAvailable()) {
      // A stale reference must never shadow the inline value that is about to be written.
      delete refs[field];
      return false;
    }
    const existingRef = refs[field];
    const ref = existingRef ?? buildProfileSecretRef(this.secretPrefix, profileId, field);
    if (!existingRef || store.getSync(ref) !== value) {
      if (!store.setVerifiedSync(ref, value)) {
        delete refs[field];
        return false;
      }
    }
    refs[field] = ref;
    return true;
  }

  /** Removes one secret from the store and forgets its reference. Best effort: never throws. */
  private dropSecret(field: ProfileSecretField, refs: ProfileSecretRefs): void {
    const ref = refs[field];
    if (!ref) return;
    this.secretStore.deleteSync(ref);
    delete refs[field];
  }

  private warnSecretOnce(key: string, message: string): void {
    if (this.warnedSecretRefs.has(key)) return;
    this.warnedSecretRefs.add(key);
    try {
      this.onWarn(message);
    } catch {
      // A logging failure must never break a profile read.
    }
  }

  /**
   * Rewrites the database file after plaintext secrets were removed from a row.
   *
   * SQLite keeps the superseded cell content in free pages and the pre-update frames in the WAL, so the secret
   * would remain readable in `state.db` / `state.db-wal` even though the row now holds only a reference.
   * `VACUUM` rebuilds the file from live pages and `wal_checkpoint(TRUNCATE)` drops the WAL frames.
   */
  private compactStateDbAfterSecretRemoval(): void {
    try {
      this.db.exec("PRAGMA wal_checkpoint(TRUNCATE);");
      this.db.exec("VACUUM;");
      this.db.exec("PRAGMA wal_checkpoint(TRUNCATE);");
    } catch (err) {
      this.warnSecretOnce(
        "compact-failed",
        `could not compact state.db after moving credentials to the OS credential store (${err instanceof Error ? err.message : String(err)}); consider deleting stale backups of the data directory`,
      );
    }
  }

  getProfile(profileId: string): ProfileRecord | null {
    const row = this.db
      .prepare("SELECT * FROM profiles WHERE profile_id = ?")
      .get(profileId) as SqlRow | undefined;
    return row ? this.mapProfile(row) : null;
  }

  listProfiles(): ProfileRecord[] {
    const rows = this.db
      .prepare("SELECT * FROM profiles ORDER BY updated_at DESC")
      .all() as SqlRow[];
    return rows.map((r) => this.mapProfile(r));
  }

  upsertProfileAuth(
    profileId: string,
    serverUrl: string,
    userId: string,
    auth: ProfileAuthData,
  ): ProfileRecord {
    const now = nowIso();
    const previous = this.getRawProfileRow(profileId);
    const refs = previous ? parseProfileSecretRefs(previous.secret_refs_json) : {};
    const hadPlaintext = previous !== null && profileRowHasPlaintextSecrets(previous);
    this.stashAuthSecrets(profileId, refs, auth);
    const authJson = JSON.stringify(stripProfileAuthSecrets(auth as unknown as Record<string, unknown>, refs));
    const refsJson = stringifyProfileSecretRefs(refs);
    this.db
      .prepare(
        `INSERT INTO profiles (profile_id, server_url, user_id, auth_json, secret_refs_json, pending_login_json, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, NULL, ?, ?)
         ON CONFLICT(profile_id) DO UPDATE SET
           server_url = excluded.server_url,
           user_id = excluded.user_id,
           auth_json = excluded.auth_json,
           secret_refs_json = excluded.secret_refs_json,
           pending_login_json = NULL,
           updated_at = excluded.updated_at`,
      )
      .run(profileId, serverUrl, userId, authJson, refsJson, now, now);
    if (hadPlaintext) this.compactStateDbAfterSecretRemoval();
    return this.getProfile(profileId)!;
  }

  /** Moves the OAuth tokens of `auth` into the credential store; the JSON column keeps only the rest. */
  private stashAuthSecrets(profileId: string, refs: ProfileSecretRefs, auth: ProfileAuthData): void {
    this.writeSecret(PROFILE_SECRET_FIELDS.accessToken, profileId, refs, auth.accessToken ?? "");
    if (typeof auth.refreshToken === "string" && auth.refreshToken.length > 0) {
      this.writeSecret(PROFILE_SECRET_FIELDS.refreshToken, profileId, refs, auth.refreshToken);
    } else {
      // Token exchange without a refresh token must not leave a previous one reachable through the store.
      this.dropSecret(PROFILE_SECRET_FIELDS.refreshToken, refs);
    }
  }

  /** Moves the device secret and E2E private key of `binding` into the credential store. */
  private stashBindingSecrets(profileId: string, refs: ProfileSecretRefs, binding: ProfileBindingData): void {
    if (typeof binding.deviceSecret === "string" && binding.deviceSecret.length > 0) {
      this.writeSecret(PROFILE_SECRET_FIELDS.deviceSecret, profileId, refs, binding.deviceSecret);
    } else {
      this.dropSecret(PROFILE_SECRET_FIELDS.deviceSecret, refs);
    }
    this.writeSecret(PROFILE_SECRET_FIELDS.e2ePrivateKey, profileId, refs, binding.e2ePrivateKey ?? "");
  }

  /** Normal logout: clears user auth while preserving binding, device keys, and paired client allowlist. */
  clearProfileAuth(profileId: string): boolean {
    const previous = this.getRawProfileRow(profileId);
    const refs = previous ? parseProfileSecretRefs(previous.secret_refs_json) : {};
    const hadPlaintext = previous !== null && profileRowHasPlaintextSecrets(previous);
    const retired = [refs[PROFILE_SECRET_FIELDS.accessToken], refs[PROFILE_SECRET_FIELDS.refreshToken]];
    delete refs[PROFILE_SECRET_FIELDS.accessToken];
    delete refs[PROFILE_SECRET_FIELDS.refreshToken];
    const res = this.db
      .prepare(
        "UPDATE profiles SET auth_json = NULL, pending_login_json = NULL, secret_refs_json = ?, updated_at = ? WHERE profile_id = ?",
      )
      .run(stringifyProfileSecretRefs(refs), nowIso(), profileId);
    const removed = Number(res.changes) > 0;
    if (removed) {
      for (const ref of retired) if (ref) this.secretStore.deleteSync(ref);
      if (hadPlaintext) this.compactStateDbAfterSecretRemoval();
    }
    return removed;
  }

  /**
   * Clears a stale or server-revoked device binding while preserving user auth so the device can
   * re-enroll cleanly without signing out. Also removes paired clients bound to the revoked keys.
   */
  clearProfileBinding(profileId: string): boolean {
    let removed = false;
    let retired: string[] = [];
    let hadPlaintext = false;
    this.transaction(() => {
      const previous = this.getRawProfileRow(profileId);
      const refs = previous ? parseProfileSecretRefs(previous.secret_refs_json) : {};
      hadPlaintext = previous !== null && profileRowHasPlaintextSecrets(previous);
      retired = [
        ...(refs[PROFILE_SECRET_FIELDS.deviceSecret] ? [refs[PROFILE_SECRET_FIELDS.deviceSecret]!] : []),
        ...(refs[PROFILE_SECRET_FIELDS.e2ePrivateKey] ? [refs[PROFILE_SECRET_FIELDS.e2ePrivateKey]!] : []),
      ];
      delete refs[PROFILE_SECRET_FIELDS.deviceSecret];
      delete refs[PROFILE_SECRET_FIELDS.e2ePrivateKey];
      this.db.prepare("DELETE FROM paired_clients WHERE profile_id = ?").run(profileId);
      const res = this.db
        .prepare(
          "UPDATE profiles SET binding_json = NULL, secret_refs_json = ?, updated_at = ? WHERE profile_id = ?",
        )
        .run(stringifyProfileSecretRefs(refs), nowIso(), profileId);
      removed = Number(res.changes) > 0;
    });
    if (removed) {
      for (const ref of retired) this.secretStore.deleteSync(ref);
      if (hadPlaintext) this.compactStateDbAfterSecretRemoval();
    }
    return removed;
  }

  upsertProfileBinding(
    profileId: string,
    serverUrl: string,
    userId: string,
    binding: ProfileBindingData,
  ): ProfileRecord {
    const now = nowIso();
    const previous = this.getRawProfileRow(profileId);
    const refs = previous ? parseProfileSecretRefs(previous.secret_refs_json) : {};
    const hadPlaintext = previous !== null && profileRowHasPlaintextSecrets(previous);
    this.stashBindingSecrets(profileId, refs, binding);
    const bindingJson = JSON.stringify(
      stripProfileBindingSecrets(binding as unknown as Record<string, unknown>, refs),
    );
    const refsJson = stringifyProfileSecretRefs(refs);
    this.db
      .prepare(
        `INSERT INTO profiles (profile_id, server_url, user_id, binding_json, secret_refs_json, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(profile_id) DO UPDATE SET
           binding_json = excluded.binding_json,
           secret_refs_json = excluded.secret_refs_json,
           updated_at = excluded.updated_at`,
      )
      .run(profileId, serverUrl, userId, bindingJson, refsJson, now, now);
    if (hadPlaintext) this.compactStateDbAfterSecretRemoval();
    return this.getProfile(profileId)!;
  }

  setPendingLogin(
    profileId: string,
    serverUrl: string,
    userId: string,
    pending: PendingLoginData | null,
  ): ProfileRecord {
    const now = nowIso();
    this.db
      .prepare(
        `INSERT INTO profiles (profile_id, server_url, user_id, pending_login_json, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(profile_id) DO UPDATE SET
           pending_login_json = excluded.pending_login_json,
           updated_at = excluded.updated_at`,
      )
      .run(profileId, serverUrl, userId, pending ? JSON.stringify(pending) : null, now, now);
    return this.getProfile(profileId)!;
  }

  /** Unbind: removes the profile and cascades deletion of its paired_clients. */
  deleteProfile(profileId: string): boolean {
    let removed = false;
    let refs: string[] = [];
    let hadPlaintext = false;
    this.transaction(() => {
      if (this.getActiveProfileId() === profileId) {
        this.setActiveProfileId(null);
      }
      const previous = this.getRawProfileRow(profileId);
      refs = previous ? Object.values(parseProfileSecretRefs(previous.secret_refs_json)) : [];
      hadPlaintext = previous !== null && profileRowHasPlaintextSecrets(previous);
      const res = this.db.prepare("DELETE FROM profiles WHERE profile_id = ?").run(profileId);
      removed = Number(res.changes) > 0;
    });
    if (!removed) return false;
    // Only retire the credentials once the row is gone: a failed delete must not leave the profile behind
    // without the secrets it needs to authenticate.
    for (const ref of refs) this.secretStore.deleteSync(ref);
    if (hadPlaintext) this.compactStateDbAfterSecretRemoval();
    return true;
  }

  private mapPairedClient(row: SqlRow): PairedClientRecord {
    return {
      profileId: String(row.profile_id),
      clientPubKey: String(row.client_pub_key),
      clientLabel: String(row.client_label),
      platform: row.platform === null ? null : String(row.platform),
      pairedAt: String(row.paired_at),
      lastSeenAt: row.last_seen_at === null ? null : String(row.last_seen_at),
      role: row.role === "collaborator" ? "collaborator" : "owner",
      shareId: row.share_id == null ? null : String(row.share_id),
      userId: row.user_id == null ? null : String(row.user_id),
      userDisplayName: row.user_display_name == null ? null : String(row.user_display_name),
    };
  }

  listPairedClients(profileId: string): PairedClientRecord[] {
    const rows = this.db
      .prepare("SELECT * FROM paired_clients WHERE profile_id = ? ORDER BY paired_at DESC")
      .all(profileId) as SqlRow[];
    return rows.map((r) => this.mapPairedClient(r));
  }

  getPairedClient(profileId: string, clientPubKey: string): PairedClientRecord | null {
    const row = this.db
      .prepare("SELECT * FROM paired_clients WHERE profile_id = ? AND client_pub_key = ?")
      .get(profileId, clientPubKey) as SqlRow | undefined;
    return row ? this.mapPairedClient(row) : null;
  }

  upsertPairedClient(input: {
    profileId: string;
    clientPubKey: string;
    clientLabel: string;
    platform?: string | null;
    pairedAt?: string;
    lastSeenAt?: string | null;
    role?: PairedClientRole;
    shareId?: string | null;
    userId?: string | null;
    userDisplayName?: string | null;
  }): PairedClientRecord {
    const pairedAt = input.pairedAt ?? nowIso();
    const role: PairedClientRole = input.role === "collaborator" ? "collaborator" : "owner";
    this.db
      .prepare(
        `INSERT INTO paired_clients (
           profile_id, client_pub_key, client_label, platform, paired_at, last_seen_at,
           role, share_id, user_id, user_display_name
         )
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(profile_id, client_pub_key) DO UPDATE SET
           client_label = excluded.client_label,
           platform = excluded.platform,
           last_seen_at = COALESCE(excluded.last_seen_at, paired_clients.last_seen_at),
           role = excluded.role,
           share_id = excluded.share_id,
           user_id = excluded.user_id,
           user_display_name = excluded.user_display_name`,
      )
      .run(
        input.profileId,
        input.clientPubKey,
        input.clientLabel,
        input.platform ?? null,
        pairedAt,
        input.lastSeenAt ?? null,
        role,
        role === "collaborator" ? (input.shareId ?? null) : null,
        input.userId ?? null,
        input.userDisplayName ?? null,
      );
    return this.getPairedClient(input.profileId, input.clientPubKey)!;
  }

  touchPairedClient(profileId: string, clientPubKey: string, seenAt = nowIso()): void {
    this.db
      .prepare(
        "UPDATE paired_clients SET last_seen_at = ? WHERE profile_id = ? AND client_pub_key = ?",
      )
      .run(seenAt, profileId, clientPubKey);
  }

  revokePairedClient(profileId: string, clientPubKey: string): boolean {
    const res = this.db
      .prepare("DELETE FROM paired_clients WHERE profile_id = ? AND client_pub_key = ?")
      .run(profileId, clientPubKey);
    return Number(res.changes) > 0;
  }

  /**
   * Shrink-only revocation for shared-device collaborators: strictly requires `role = 'collaborator'`
   * AND at least one selector (`shareId` or `userId`), so control-plane revocation signals can NEVER
   * delete the device owner's paired clients.
   */
  revokeCollaboratorClients(
    profileId: string,
    filter: { shareId?: string; userId?: string },
  ): string[] {
    const clauses: string[] = [];
    const params: string[] = [profileId];
    if (filter.shareId && filter.shareId.trim().length > 0) {
      clauses.push("share_id = ?");
      params.push(filter.shareId.trim());
    }
    if (filter.userId && filter.userId.trim().length > 0) {
      clauses.push("user_id = ?");
      params.push(filter.userId.trim());
    }
    if (clauses.length === 0) return [];
    const whereSql = `profile_id = ? AND role = 'collaborator' AND (${clauses.join(" OR ")})`;
    const matching = this.db
      .prepare(`SELECT client_pub_key FROM paired_clients WHERE ${whereSql}`)
      .all(...params) as SqlRow[];
    if (matching.length === 0) return [];
    const keys = matching.map((r) => String(r.client_pub_key));
    this.db.prepare(`DELETE FROM paired_clients WHERE ${whereSql}`).run(...params);
    return keys;
  }

  // --- Model Gateway provider bindings (no raw secrets ever stored here) ---

  private mapProviderBinding(row: SqlRow): ProviderBindingRecord {
    const summary = parseJson<AppliedBindingSummary>(row.applied_summary_json, {
      name: "",
      base_url: "",
      key_fingerprint: "",
      format: String(row.source_format),
      models: [],
    });
    return {
      agentId: String(row.agent_id),
      localProviderId: String(row.local_provider_id),
      sourceProviderId: String(row.source_provider_id),
      sourceFormat: String(row.source_format),
      appliedHash: String(row.applied_hash),
      appliedSummary: summary,
      appliedAt: String(row.applied_at),
    };
  }

  listProviderBindings(): ProviderBindingRecord[] {
    const rows = this.db
      .prepare("SELECT * FROM provider_bindings ORDER BY applied_at DESC, agent_id ASC, local_provider_id ASC")
      .all() as SqlRow[];
    return rows.map((r) => this.mapProviderBinding(r));
  }

  listProviderBindingsForAgent(agentId: string): ProviderBindingRecord[] {
    const rows = this.db
      .prepare("SELECT * FROM provider_bindings WHERE agent_id = ? ORDER BY applied_at DESC, local_provider_id ASC")
      .all(agentId) as SqlRow[];
    return rows.map((r) => this.mapProviderBinding(r));
  }

  getProviderBinding(agentId: string, localProviderId: string): ProviderBindingRecord | null {
    const row = this.db
      .prepare("SELECT * FROM provider_bindings WHERE agent_id = ? AND local_provider_id = ?")
      .get(agentId, localProviderId) as SqlRow | undefined;
    return row ? this.mapProviderBinding(row) : null;
  }

  upsertProviderBinding(input: {
    agentId: string;
    localProviderId: string;
    sourceProviderId: string;
    sourceFormat: string;
    appliedHash: string;
    appliedSummary: AppliedBindingSummary;
    appliedAt?: string;
  }): ProviderBindingRecord {
    const appliedAt = input.appliedAt ?? nowIso();
    // Strictly sanitize summary so no extraneous fields can leak into state.db.
    const sanitizedSummary: AppliedBindingSummary = {
      name: input.appliedSummary.name,
      base_url: input.appliedSummary.base_url,
      key_fingerprint: input.appliedSummary.key_fingerprint.slice(0, 16),
      format: input.appliedSummary.format,
      models: [...input.appliedSummary.models],
      ...(input.appliedSummary.model_names && Object.keys(input.appliedSummary.model_names).length > 0
        ? { model_names: { ...input.appliedSummary.model_names } }
        : {}),
      ...(input.appliedSummary.model_reasoning && Object.keys(input.appliedSummary.model_reasoning).length > 0
        ? { model_reasoning: { ...input.appliedSummary.model_reasoning } }
        : {}),
    };
    this.db
      .prepare(
        `INSERT INTO provider_bindings (
           agent_id, local_provider_id, source_provider_id, source_format,
           applied_hash, applied_summary_json, applied_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(agent_id, local_provider_id) DO UPDATE SET
           source_provider_id = excluded.source_provider_id,
           source_format = excluded.source_format,
           applied_hash = excluded.applied_hash,
           applied_summary_json = excluded.applied_summary_json,
           applied_at = excluded.applied_at`,
      )
      .run(
        input.agentId,
        input.localProviderId,
        input.sourceProviderId,
        input.sourceFormat,
        input.appliedHash,
        JSON.stringify(sanitizedSummary),
        appliedAt,
      );
    return this.getProviderBinding(input.agentId, input.localProviderId)!;
  }

  deleteProviderBinding(agentId: string, localProviderId: string): boolean {
    const res = this.db
      .prepare("DELETE FROM provider_bindings WHERE agent_id = ? AND local_provider_id = ?")
      .run(agentId, localProviderId);
    return Number(res.changes) > 0;
  }
}
