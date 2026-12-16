/**
 * OS credential store for the Connector's long-lived secrets.
 *
 * `state.db` holds the device binding and OAuth session, which includes material that must not be readable by
 * other processes running as the same user (a poisoned npm package, an IDE extension, a log/sync tool, a disk
 * image): the `deviceSecret` (impersonates this device to the control plane), the E2E private key (breaks the
 * end-to-end encryption promise for this device), and the OAuth access/refresh tokens (a refresh token mints a
 * full-permission access token). This module moves those values into the OS credential store and leaves only a
 * reference behind in SQLite.
 *
 * Backends, chosen by platform (never a native module — native deps would complicate packaging and CI):
 *
 * | Platform | Backend | Detection                          |
 * | -------- | ------- | ---------------------------------- |
 * | macOS    | `security` CLI (login keychain) | `/usr/bin/security` present |
 * | Linux    | `secret-tool` CLI (libsecret / Secret Service over D-Bus) | `secret-tool` on `PATH` |
 * | Windows  | none yet — degrades to plaintext | — |
 * | other    | none — degrades to plaintext | — |
 *
 * Every CLI call has a hard timeout so a locked keychain or a D-Bus prompt can never wedge Connector startup.
 * Secrets are passed on stdin, never in argv, so they do not show up in `ps` output.
 *
 * ## Degradation
 *
 * The credential store is an *upgrade*, not a requirement: self-hosted Connectors legitimately run in containers
 * and CI without a Secret Service. When no backend is usable — or the backend starts failing mid-run — the
 * callers keep the pre-existing plaintext behaviour (see `state-db.ts`) and one warning is logged. Losing the
 * login state is a far worse outcome for a user than keeping the old on-disk layout, so nothing here ever throws
 * out of a `get`/`set`/`delete`.
 *
 * ## Interface
 *
 * The documented interface is asynchronous (`get` / `set` / `delete`); the `*Sync` twins exist because
 * `StateDb` is built on `node:sqlite`'s synchronous API and profile reads sit on the RPC hot path. Both are thin
 * wrappers over the same cached backend call, so the two styles cannot diverge behaviourally.
 */

import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";

/**
 * Hard cap for a single credential CLI call. A locked keychain or a Secret Service prompt would otherwise block
 * Connector startup forever; 2s is generous for a local IPC round trip and keeps the degraded path snappy.
 */
export const SECRET_COMMAND_TIMEOUT_MS = 2_000;

/** Default keychain "service" (macOS) / `service` attribute (libsecret) shared by all Connector secrets. */
export const SECRET_STORE_SERVICE = "aa-connector-v3";

/** Environment variable that forces a backend; `auto` (the default) picks by platform. */
export const SECRET_BACKEND_ENV = "AA_CONNECTOR_SECRET_BACKEND";

/** How long a resolved secret is reused before the backend is consulted again. */
export const DEFAULT_SECRET_CACHE_TTL_MS = 15_000;

export type SecretBackendKind = "macos-keychain" | "linux-secret-tool" | "memory";

export interface SecretCommandResult {
  status: number;
  stdout: string;
  stderr: string;
}

/** Runs one credential CLI call. Injected by tests so no unit test can touch a real keychain. */
export type SecretCommandRunner = (command: string, args: string[], input?: string) => SecretCommandResult;

/** A platform credential store. `set`/`get`/`delete` throw on failure; {@link SecretStore} contains them. */
export interface SecretBackend {
  readonly kind: SecretBackendKind;
  /** Whether this backend can be used at all (CLI present). Real I/O failures surface later. */
  isAvailable(): boolean;
  get(ref: string): string | null;
  set(ref: string, value: string): void;
  delete(ref: string): void;
}

export interface SecretStoreOptions {
  /** Backend override; `undefined` resolves by platform, `null` forces the plaintext fallback. */
  backend?: SecretBackend | null | undefined;
  /** Keychain service / libsecret `service` attribute. */
  service?: string;
  /** Injectable CLI runner (plumbing for tests). */
  runner?: SecretCommandRunner;
  /** Injectable executable lookup (plumbing for tests). */
  locate?: (name: string) => string | null;
  /** Receives one-line warnings (no secret material). Defaults to a stderr line. */
  warn?: (message: string) => void;
  /** How long resolved values are cached; `0` re-reads on every access. */
  cacheTtlMs?: number;
  /** Platform override (defaults to `process.platform`). */
  platform?: NodeJS.Platform;
  /** Environment source for {@link SECRET_BACKEND_ENV} (defaults to `process.env`). */
  env?: NodeJS.ProcessEnv;
}

function defaultWarn(message: string): void {
  process.stderr.write(`[secrets] ${message}\n`);
}

function errorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}

/** Strips only line endings: secrets are single-line tokens and must not be whitespace-trimmed. */
function stripLineEndings(text: string): string {
  return text.replace(/\r?\n$/, "");
}

/** Looks up an executable on `PATH`, or returns `name` when it already is an absolute path. */
export function locateExecutable(name: string, env: NodeJS.ProcessEnv = process.env): string | null {
  if (name.includes(path.sep) || (path.sep === "\\" && name.includes("/"))) {
    return existsSync(name) ? name : null;
  }
  const pathValue = env.PATH ?? env.Path ?? "";
  const separator = process.platform === "win32" ? ";" : path.delimiter;
  for (const dir of pathValue.split(separator)) {
    if (!dir) continue;
    const candidate = path.join(dir, name);
    if (existsSync(candidate)) return candidate;
  }
  return null;
}

/** Default CLI runner: `execFileSync` with a hard timeout, returning a status instead of throwing. */
export function execSecretCommand(
  command: string,
  args: string[],
  input?: string,
): SecretCommandResult {
  try {
    const stdout = execFileSync(command, args, {
      input: input ?? "",
      encoding: "utf8",
      timeout: SECRET_COMMAND_TIMEOUT_MS,
      killSignal: "SIGKILL",
      maxBuffer: 256 * 1024,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });
    return { status: 0, stdout: typeof stdout === "string" ? stdout : String(stdout), stderr: "" };
  } catch (err) {
    const failure = err as { status?: number | null; stdout?: unknown; stderr?: unknown };
    return {
      status: typeof failure.status === "number" ? failure.status : -1,
      stdout: typeof failure.stdout === "string" ? failure.stdout : "",
      stderr: typeof failure.stderr === "string" ? failure.stderr : "",
    };
  }
}

/**
 * In-memory backend: useful for tests and for `AA_CONNECTOR_SECRET_BACKEND=memory`, but *not* a security
 * upgrade — the values live in this process only.
 */
export class MemorySecretBackend implements SecretBackend {
  readonly kind = "memory";
  private readonly values = new Map<string, string>();

  isAvailable(): boolean {
    return true;
  }

  get(ref: string): string | null {
    return this.values.get(ref) ?? null;
  }

  set(ref: string, value: string): void {
    this.values.set(ref, value);
  }

  delete(ref: string): void {
    this.values.delete(ref);
  }
}

/**
 * macOS Keychain through the `security` CLI.
 *
 * `add-generic-password -w` without a value prompts twice on stdin (`password data`, then `retype password`),
 * which is the only way to hand `security` a secret without putting it in argv where `ps` can read it.
 */
export class MacKeychainBackend implements SecretBackend {
  readonly kind = "macos-keychain";
  private readonly service: string;
  private readonly runner: SecretCommandRunner;
  private readonly locate: (name: string) => string | null;

  constructor(options: { service?: string; runner?: SecretCommandRunner; locate?: (name: string) => string | null } = {}) {
    this.service = options.service ?? SECRET_STORE_SERVICE;
    this.runner = options.runner ?? execSecretCommand;
    this.locate = options.locate ?? ((name) => locateExecutable(name));
  }

  private binary(): string | null {
    const located = this.locate("security");
    if (located) return located;
    return existsSync("/usr/bin/security") ? "/usr/bin/security" : null;
  }

  isAvailable(): boolean {
    return this.binary() !== null;
  }

  get(ref: string): string | null {
    const bin = this.binary();
    if (!bin) throw new Error("macOS `security` CLI not found");
    const result = this.runner(bin, ["find-generic-password", "-s", this.service, "-a", ref, "-w"]);
    // 44 (errSecItemNotFound) / 45 (errSecDuplicateItem) mean "no such item", not a broken keychain.
    if (result.status === 44 || result.status === 45) return null;
    if (result.status !== 0) {
      throw new Error(`security find-generic-password failed (exit ${result.status}): ${stripLineEndings(result.stderr)}`);
    }
    const value = stripLineEndings(result.stdout);
    return value.length > 0 ? value : null;
  }

  set(ref: string, value: string): void {
    const bin = this.binary();
    if (!bin) throw new Error("macOS `security` CLI not found");
    const result = this.runner(
      bin,
      ["add-generic-password", "-U", "-s", this.service, "-a", ref, "-w"],
      `${value}\n${value}\n`,
    );
    if (result.status !== 0) {
      throw new Error(`security add-generic-password failed (exit ${result.status}): ${stripLineEndings(result.stderr)}`);
    }
  }

  delete(ref: string): void {
    const bin = this.binary();
    if (!bin) throw new Error("macOS `security` CLI not found");
    const result = this.runner(bin, ["delete-generic-password", "-s", this.service, "-a", ref]);
    if (result.status === 0 || result.status === 44) return;
    throw new Error(`security delete-generic-password failed (exit ${result.status}): ${stripLineEndings(result.stderr)}`);
  }
}

/**
 * Linux Secret Service through `secret-tool` (libsecret). The secret goes in on stdin; a missing item yields
 * exit status 1, which is not an error.
 */
export class SecretToolBackend implements SecretBackend {
  readonly kind = "linux-secret-tool";
  private readonly service: string;
  private readonly runner: SecretCommandRunner;
  private readonly locate: (name: string) => string | null;

  constructor(options: { service?: string; runner?: SecretCommandRunner; locate?: (name: string) => string | null } = {}) {
    this.service = options.service ?? SECRET_STORE_SERVICE;
    this.runner = options.runner ?? execSecretCommand;
    this.locate = options.locate ?? ((name) => locateExecutable(name));
  }

  private binary(): string | null {
    return this.locate("secret-tool");
  }

  isAvailable(): boolean {
    return this.binary() !== null;
  }

  get(ref: string): string | null {
    const bin = this.binary();
    if (!bin) throw new Error("`secret-tool` not found");
    const result = this.runner(bin, ["lookup", "service", this.service, "account", ref]);
    if (result.status !== 0) return null;
    const value = stripLineEndings(result.stdout);
    return value.length > 0 ? value : null;
  }

  set(ref: string, value: string): void {
    const bin = this.binary();
    if (!bin) throw new Error("`secret-tool` not found");
    const result = this.runner(
      bin,
      ["store", `--label=${this.service}`, "service", this.service, "account", ref],
      value,
    );
    if (result.status !== 0) {
      throw new Error(`secret-tool store failed (exit ${result.status}): ${stripLineEndings(result.stderr)}`);
    }
  }

  delete(ref: string): void {
    const bin = this.binary();
    if (!bin) throw new Error("`secret-tool` not found");
    const result = this.runner(bin, ["clear", "service", this.service, "account", ref]);
    if (result.status === 0 || result.status === 1) return;
    throw new Error(`secret-tool clear failed (exit ${result.status}): ${stripLineEndings(result.stderr)}`);
  }
}

interface BackendState {
  writeFailures: number;
  writeDisabled: boolean;
  readFailures: number;
  readRetryAt: number;
  warnedWriteFailure: boolean;
  warnedReadFailure: boolean;
  warnedUnavailable: boolean;
}

interface CacheEntry {
  value: string | null;
  at: number;
}

/**
 * Writes are retried a couple of times and then abandoned for the lifetime of the process: they only happen on
 * login, token refresh, and migration, and falling back to the plaintext layout is enough to keep the Connector
 * working. Reads are *not* abandoned — an already-migrated credential whose store is momentarily unreachable would
 * otherwise be unreadable until restart — so they back off exponentially instead.
 */
const MAX_WRITE_FAILURES = 2;
const READ_BACKOFF_BASE_MS = 2_000;
const READ_BACKOFF_MAX_MS = 300_000;

/**
 * Chooses the platform backend. Returns `null` whenever the platform has no usable store, which is a supported
 * configuration (plaintext fallback), not an error.
 */
export function resolveDefaultBackend(
  options: { platform?: NodeJS.Platform; env?: NodeJS.ProcessEnv; service?: string } = {},
): SecretBackend | null {
  const platform = options.platform ?? process.platform;
  const env = options.env ?? process.env;
  const service = options.service ?? SECRET_STORE_SERVICE;
  const override = (env[SECRET_BACKEND_ENV] ?? "").trim().toLowerCase();
  const locateIn = (name: string): string | null => locateExecutable(name, env);

  const macBackend = (): SecretBackend | null => {
    const backend = new MacKeychainBackend({ service, locate: locateIn });
    return backend.isAvailable() ? backend : null;
  };
  const linuxBackend = (): SecretBackend | null => {
    const backend = new SecretToolBackend({ service, locate: locateIn });
    return backend.isAvailable() ? backend : null;
  };

  switch (override) {
    case "":
    case "auto":
      break;
    case "plaintext":
    case "none":
    case "off":
      return null;
    case "memory":
      return new MemorySecretBackend();
    case "keychain":
    case "macos":
    case "security":
      return macBackend();
    case "secret-tool":
    case "linux":
    case "libsecret":
      return linuxBackend();
    default:
      // Unknown values fall through to auto instead of failing startup.
      break;
  }

  if (platform === "darwin") return macBackend();
  if (platform === "linux") return linuxBackend();
  // Windows: DPAPI has no CLI that can read a secret back (`cmdkey` only lists), and a native module is out of
  // scope, so Connector keeps the plaintext layout there. See the platform matrix in the M19 report.
  return null;
}

/**
 * Cached, never-throwing façade over a {@link SecretBackend}.
 *
 * Reads are cached per reference for {@link DEFAULT_SECRET_CACHE_TTL_MS}. That matters twice: `getProfile()` sits
 * on the RPC hot path, and a single `security` spawn costs tens of milliseconds. The TTL (rather than a
 * process-lifetime cache) keeps a second process — `orches` running a logout while the Connector serves — from
 * being ignored for long; writes through this instance update the cache immediately.
 */
export class SecretStore {
  readonly service: string;
  private readonly backend: SecretBackend | null;
  private warn: (message: string) => void;
  private readonly cacheTtlMs: number;
  private readonly cache = new Map<string, CacheEntry>();
  private readonly state: BackendState = {
    writeFailures: 0,
    writeDisabled: false,
    readFailures: 0,
    readRetryAt: 0,
    warnedWriteFailure: false,
    warnedReadFailure: false,
    warnedUnavailable: false,
  };

  constructor(options: SecretStoreOptions = {}) {
    this.service = options.service ?? SECRET_STORE_SERVICE;
    this.warn = options.warn ?? defaultWarn;
    this.cacheTtlMs = options.cacheTtlMs ?? DEFAULT_SECRET_CACHE_TTL_MS;
    if (options.backend !== undefined) {
      this.backend = options.backend;
    } else {
      this.backend =
        options.runner || options.locate
          ? resolveWithPlumbing(options, this.service)
          : resolveDefaultBackend({ platform: options.platform, env: options.env, service: this.service });
    }
  }

  /** Backend id, or `"plaintext"` when no credential store is usable (secrets stay in `state.db`). */
  get kind(): SecretBackendKind | "plaintext" {
    return this.backend?.kind ?? "plaintext";
  }

  /**
   * True when *new* secrets can be stored outside `state.db`. `false` switches `StateDb` to the legacy plaintext
   * layout; it never throws and never blocks startup. A store that refuses writes does not make existing
   * references unreadable — reads keep being attempted (see {@link getSync}).
   */
  isAvailable(): boolean {
    if (this.backend === null) {
      this.warnUnavailableOnce(
        `no OS credential store available on ${process.platform}; device secret, E2E key, and OAuth tokens stay in state.db (0600)`,
      );
      return false;
    }
    return !this.state.writeDisabled;
  }

  /** Async form of {@link getSync} (documented interface; see the module comment). */
  async get(ref: string): Promise<string | null> {
    return this.getSync(ref);
  }

  /** Async form of {@link setSync}. */
  async set(ref: string, value: string): Promise<boolean> {
    return this.setSync(ref, value);
  }

  /** Async form of {@link deleteSync}. */
  async delete(ref: string): Promise<void> {
    this.deleteSync(ref);
  }

  /** Async form of {@link setVerifiedSync}. */
  async setVerified(ref: string, value: string): Promise<boolean> {
    return this.setVerifiedSync(ref, value);
  }

  /** Reads a secret; `null` when it is absent or the store is unusable. Never throws. */
  getSync(ref: string): string | null {
    const cached = this.cache.get(ref);
    if (cached && this.cacheTtlMs > 0 && Date.now() - cached.at < this.cacheTtlMs) {
      return cached.value;
    }
    const value = this.readBackend(ref);
    this.cache.set(ref, { value, at: Date.now() });
    return value;
  }

  /** Writes a secret; returns `false` (and keeps the caller's plaintext fallback) on any failure. */
  setSync(ref: string, value: string): boolean {
    if (value.length === 0) return false;
    if (!this.isAvailable()) return false;
    try {
      this.backend!.set(ref, value);
      this.state.writeFailures = 0;
      this.cache.set(ref, { value, at: Date.now() });
      return true;
    } catch (err) {
      this.recordWriteFailure(ref, err);
      return false;
    }
  }

  /**
   * Writes and reads the value back. Migration only clears the plaintext column after this returns `true`, so a
   * backend that accepts a write but cannot return it can never cost the user their login.
   */
  setVerifiedSync(ref: string, value: string): boolean {
    if (value.length === 0) return false;
    if (!this.isAvailable()) return false;
    if (!this.setSync(ref, value)) return false;
    const readBack = this.readBackend(ref);
    if (readBack === value) {
      this.cache.set(ref, { value, at: Date.now() });
      return true;
    }
    this.recordWriteFailure(ref, new Error("credential store did not return the written value"));
    return false;
  }

  /** Removes a secret; best effort, never throws. */
  deleteSync(ref: string): void {
    this.cache.delete(ref);
    const backend = this.backend;
    if (backend === null || this.state.writeDisabled) return;
    try {
      backend.delete(ref);
    } catch (err) {
      this.recordWriteFailure(ref, err);
    }
  }

  /** Drops cached values (e.g. before a forced re-read). */
  invalidate(ref?: string): void {
    if (ref === undefined) this.cache.clear();
    else this.cache.delete(ref);
  }

  /** Replaces the warning sink (the host routes it into its LogStore). */
  setWarnHandler(warn: (message: string) => void): void {
    this.warn = warn;
  }

  private readBackend(ref: string): string | null {
    const backend = this.backend;
    if (backend === null) return null;
    if (Date.now() < this.state.readRetryAt) return null;
    try {
      const value = backend.get(ref);
      this.state.readFailures = 0;
      this.state.readRetryAt = 0;
      return value;
    } catch (err) {
      this.recordReadFailure(ref, err);
      return null;
    }
  }

  private recordWriteFailure(ref: string, err: unknown): void {
    this.state.writeFailures += 1;
    if (this.state.writeFailures >= MAX_WRITE_FAILURES) this.state.writeDisabled = true;
    if (this.state.writeDisabled && !this.state.warnedWriteFailure) {
      this.state.warnedWriteFailure = true;
      this.warn(
        `OS credential store (${this.backend?.kind ?? "none"}) failed while writing ${describeRef(ref)}: ${errorMessage(err)}; keeping credentials in state.db (0600) instead`,
      );
    }
    this.cache.delete(ref);
  }

  private recordReadFailure(ref: string, err: unknown): void {
    this.state.readFailures += 1;
    const delay = Math.min(
      READ_BACKOFF_BASE_MS * 2 ** Math.min(this.state.readFailures - 1, 7),
      READ_BACKOFF_MAX_MS,
    );
    this.state.readRetryAt = Date.now() + delay;
    if (!this.state.warnedReadFailure) {
      this.state.warnedReadFailure = true;
      this.warn(
        `OS credential store (${this.backend?.kind ?? "none"}) failed while reading ${describeRef(ref)}: ${errorMessage(err)}; retrying in ${delay}ms (credentials already moved to the store stay unreadable until it recovers)`,
      );
    }
    this.cache.delete(ref);
  }

  private warnUnavailableOnce(message: string): void {
    if (this.state.warnedUnavailable) return;
    this.state.warnedUnavailable = true;
    this.warn(message);
  }
}

function resolveWithPlumbing(options: SecretStoreOptions, service: string): SecretBackend | null {
  const platform = options.platform ?? process.platform;
  const runner = options.runner ?? execSecretCommand;
  const locate = options.locate ?? ((name: string) => locateExecutable(name));
  if (platform === "darwin") {
    const backend = new MacKeychainBackend({ service, runner, locate });
    return backend.isAvailable() ? backend : null;
  }
  if (platform === "linux") {
    const backend = new SecretToolBackend({ service, runner, locate });
    return backend.isAvailable() ? backend : null;
  }
  return null;
}

/** Only the profile id and field are logged: enough to debug, never the secret or the value. */
function describeRef(ref: string): string {
  const parts = ref.split("/");
  const profile = parts[parts.length - 2] ?? "?";
  const field = parts[parts.length - 1] ?? "?";
  return `${profile.slice(0, 8)}…/${field}`;
}

let defaultSecretStore: SecretStore | null = null;

/**
 * Process-wide store used by `StateDb` when no explicit store is injected. Shared so the cache and the
 * "backend is broken" verdict are computed once instead of once per `StateDb` instance.
 */
export function defaultSecretStoreInstance(options: { warn?: (message: string) => void } = {}): SecretStore {
  if (!defaultSecretStore) {
    defaultSecretStore = new SecretStore();
  }
  if (options.warn) defaultSecretStore.setWarnHandler(options.warn);
  return defaultSecretStore;
}

/** Test hook: forget the memoized default store (e.g. after changing the backend env var). */
export function resetDefaultSecretStore(): void {
  defaultSecretStore = null;
}
