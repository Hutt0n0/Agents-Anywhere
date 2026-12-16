import { createHash, randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";

const IS_POSIX = process.platform !== "win32";

export function resolveDataDir(explicitDir?: string, env: NodeJS.ProcessEnv = process.env): string {
  const candidate = explicitDir?.trim() || env.AA_CONNECTOR_DATA_DIR?.trim();
  if (candidate) {
    return path.resolve(candidate);
  }
  return path.join(os.homedir(), ".agents-anywhere", "connector-v3");
}

/**
 * Creates a directory owned by the Connector with 0700 permissions.
 *
 * Only a directory this call actually created is `chmod`ed: tightening an existing directory is not safe in general
 * — `--data-dir /tmp` (or a shared mount) must not quietly turn a world-writable directory into 0700 for everyone
 * else on the machine. Use {@link ensureDataDirSync} for the data directory itself, which additionally proves the
 * directory is ours before touching its mode.
 */
export function ensureSecureDirSync(dirPath: string): void {
  const existed = existsSync(dirPath);
  mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  if (IS_POSIX && !existed) {
    chmodSync(dirPath, 0o700);
  }
}

/** Raised for a `--data-dir` / `AA_CONNECTOR_DATA_DIR` that would put connector state somewhere dangerous. */
export class UnsafeDataDirError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UnsafeDataDirError";
  }
}

/** Files that only a Connector data directory contains; their presence is how we recognise our own directory. */
const DATA_DIR_MARKERS = ["connector.lock", "state.db", "local-admin.json", "cache.db"] as const;

const POSIX_SENSITIVE_DATA_DIRS = [
  "/tmp",
  "/var",
  "/usr",
  "/etc",
  "/bin",
  "/sbin",
  "/lib",
  "/opt",
  "/dev",
  "/proc",
  "/sys",
  "/private/tmp",
  "/private/var",
  "/private/etc",
  "/System",
  "/Library",
  "/Applications",
] as const;

const WINDOWS_SENSITIVE_DATA_DIRS = [
  "C:\\Windows",
  "C:\\Program Files",
  "C:\\Program Files (x86)",
  "C:\\ProgramData",
] as const;

function samePath(a: string, b: string): boolean {
  return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
}

/**
 * True when `dir` is a filesystem root, the home directory (or its parent), or one of the system directories that
 * a Connector must never adopt as its own state directory.
 */
export function isSensitiveDataDir(dir: string, homeDir: string = os.homedir()): boolean {
  const resolved = path.resolve(dir);
  if (path.parse(resolved).root === resolved) return true;
  const home = path.resolve(homeDir);
  if (samePath(resolved, home)) return true;
  if (samePath(resolved, path.dirname(home))) return true;
  if (process.platform === "win32") {
    return WINDOWS_SENSITIVE_DATA_DIRS.some((candidate) => samePath(resolved, path.resolve(candidate)));
  }
  return POSIX_SENSITIVE_DATA_DIRS.some((candidate) => samePath(resolved, path.resolve(candidate)));
}

/** True when `dir` already holds Connector state, i.e. it is safe for us to tighten its permissions. */
export function looksLikeConnectorDataDir(dir: string): boolean {
  return DATA_DIR_MARKERS.some((marker) => existsSync(path.join(dir, marker)));
}

/** Rejects a data directory that must never be used (root, home, `/tmp`, `/var`, `/usr`, ...). */
export function assertSafeDataDirSync(dirPath: string, homeDir: string = os.homedir()): void {
  if (isSensitiveDataDir(dirPath, homeDir)) {
    throw new UnsafeDataDirError(
      `Refusing to use ${path.resolve(dirPath)} as the Connector data directory: it is a system or home directory. Pass --data-dir <dir> with a dedicated subdirectory (default: ~/.agents-anywhere/connector-v3).`,
    );
  }
}

/**
 * Prepares the Connector data directory: refuse dangerous locations, create a missing one with 0700, and only
 * tighten permissions on an existing directory that is provably ours (it already holds `connector.lock` /
 * `state.db` / `local-admin.json` / `cache.db`).
 */
export function ensureDataDirSync(dirPath: string): void {
  assertSafeDataDirSync(dirPath);
  const existed = existsSync(dirPath);
  mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  if (!IS_POSIX) return;
  if (!existed || looksLikeConnectorDataDir(dirPath)) {
    chmodSync(dirPath, 0o700);
  }
}

export function setSecureFileModeSync(filePath: string, mode = 0o600): void {
  if (IS_POSIX) {
    chmodSync(filePath, mode);
  }
}

export function writeAtomicFileSync(
  filePath: string,
  data: string | Uint8Array,
  mode = 0o600,
): void {
  ensureSecureDirSync(path.dirname(filePath));
  const tmpPath = `${filePath}.tmp.${randomBytes(8).toString("hex")}`;
  const fd = openSync(tmpPath, "wx", mode);
  try {
    const buffer = typeof data === "string" ? Buffer.from(data, "utf8") : data;
    writeSync(fd, buffer);
    fsyncSync(fd);
  } catch (err) {
    try {
      closeSync(fd);
    } catch {
      // ignore close failure
    }
    try {
      unlinkSync(tmpPath);
    } catch {
      // ignore cleanup failure
    }
    throw err;
  }
  closeSync(fd);
  setSecureFileModeSync(tmpPath, mode);
  renameSync(tmpPath, filePath);
}

const WINDOWS_DRIVE_ONLY_RE = /^[A-Za-z]:$/;
const WINDOWS_DRIVE_PREFIX_RE = /^([A-Za-z]):([\\/])/;
const WINDOWS_URI_DRIVE_RE = /^[\\/]([A-Za-z]:(?:[\\/]|$).*)$/;

export function normalizeProjectCwd(cwd: string, platform: NodeJS.Platform = process.platform): string {
  let input = cwd.trim();
  if (platform === "win32") {
    const uriDrive = WINDOWS_URI_DRIVE_RE.exec(input);
    if (uriDrive) {
      input = uriDrive[1]!;
    }
    if (WINDOWS_DRIVE_ONLY_RE.test(input)) {
      input = `${input[0]!.toUpperCase()}:\\`;
    } else {
      const m = WINDOWS_DRIVE_PREFIX_RE.exec(input);
      if (m) input = `${m[1]!.toUpperCase()}:${m[2]}${input.slice(3)}`;
    }
  }
  const pathImpl = platform === "win32" ? path.win32 : path;
  const resolved = pathImpl.resolve(input);
  const root = pathImpl.parse(resolved).root;
  let normalized = resolved;
  if (normalized.length > root.length && (normalized.endsWith("/") || normalized.endsWith("\\"))) {
    normalized = normalized.slice(0, -1);
  }
  if (platform === "win32") {
    const m = WINDOWS_DRIVE_PREFIX_RE.exec(normalized);
    if (m) normalized = `${m[1]!.toUpperCase()}:${m[2]}${normalized.slice(3)}`;
  }
  return normalized;
}

/**
 * Canonicalize a filesystem path using `realpathSync` on the path or its deepest existing ancestor,
 * ensuring symlinks (including macOS `/tmp` -> `/private/tmp` and symlinked workspaces) resolve consistently.
 */
export function canonicalizePath(targetPath: string): string {
  const normalized = normalizeProjectCwd(targetPath);
  try {
    return normalizeProjectCwd(realpathSync(normalized));
  } catch {
    // Resolve the deepest existing ancestor so macOS /tmp -> /private/tmp stays consistent even before creation.
    const trailing: string[] = [];
    let current = normalized;
    while (true) {
      const parent = path.dirname(current);
      if (parent === current) return normalized;
      trailing.unshift(path.basename(current));
      current = parent;
      try {
        const real = realpathSync(current);
        return normalizeProjectCwd(path.join(real, ...trailing));
      } catch {
        // continue walking up
      }
    }
  }
}

/**
 * Root directory for Agents Anywhere's own temporary (no-project) conversation workspaces:
 * - Default production `dataDir` (`~/.agents-anywhere/connector-v3`) -> `~/.agents-anywhere/workspaces`
 * - Custom / isolated `dataDir` (e.g. `/tmp/aa-e2e-...`) -> `<dataDir>/workspaces`
 */
export function resolveScratchWorkspacesDir(dataDir: string): string {
  const canonical = canonicalizePath(dataDir);
  if (path.basename(canonical) === "connector-v3") {
    return normalizeProjectCwd(path.join(path.dirname(canonical), "workspaces"));
  }
  return normalizeProjectCwd(path.join(canonical, "workspaces"));
}

/** Create and return a fresh isolated working directory for a no-project temporary conversation. */
export function allocateScratchWorkspaceSync(dataDir: string, now: () => number = Date.now): string {
  const root = resolveScratchWorkspacesDir(dataDir);
  const d = new Date(now());
  const dateFolder = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  const dir = path.join(root, dateFolder, randomBytes(4).toString("hex"));
  ensureSecureDirSync(dir);
  return canonicalizePath(dir);
}

/**
 * Resolve a configured scratch subdirectory (`~/...` or absolute path).
 * Rejects empty strings, filesystem root (`/`), and the home directory itself (`~`) so real projects are never
 * accidentally swallowed into temporary conversations.
 */
export function resolveScratchDir(raw: string, homeDir: string = os.homedir()): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new RangeError("Scratch directory path cannot be empty");
  }
  const expanded = trimmed.replace(/^~(?=$|[\\/])/u, () => homeDir);
  const resolved = canonicalizePath(expanded);
  const root = normalizeProjectCwd(path.parse(resolved).root);
  const canonicalHome = canonicalizePath(homeDir);
  const normalizedHome = normalizeProjectCwd(homeDir);
  const cmp = (a: string, b: string) => (process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b);
  if (cmp(resolved, root) || cmp(resolved, canonicalHome) || cmp(resolved, normalizedHome)) {
    throw new RangeError("Scratch directory must be a subdirectory, not root or home directory");
  }
  return resolved;
}

function normalizeComparisonPath(p: string): string {
  const replaced = p.trim().replace(/[\\/]+/g, "/").replace(/\/+$/, "");
  const macNormalized = replaced.replace(/^\/private\/(tmp|var)(?=\/|$)/, "/$1");
  return process.platform === "win32" ? macNormalized.toLowerCase() : macNormalized;
}

/** Boundary-safe containment check: true if `targetPath` equals `parentDir` or sits inside it. */
export function isPathWithinDir(targetPath: string, parentDir: string): boolean {
  const target = normalizeComparisonPath(targetPath);
  const parent = normalizeComparisonPath(parentDir);
  if (!target || !parent || parent === "/") return false;
  return target === parent || target.startsWith(`${parent}/`);
}

const WORKTREE_PATH_RE = /^(.*)\/\.[a-z0-9-]+\/worktrees\/[^/]+(?:\/.*)?$/i;

/** True when `cwd` sits inside an agent git worktree such as `<repo>/.claude/worktrees/<name>`. */
export function isWorktreeCwd(cwd: string): boolean {
  return /(?:^|\/)\.[a-z0-9-]+\/worktrees(?:\/|$)/i.test(cwd.replace(/\\/g, "/"));
}

/** Rewrite agent worktree paths (`<repo>/.claude/worktrees/<name>`) back to `<repo>`, preserving drive/separator style. */
export function rewriteWorktreeCwd(cwd: string): string {
  const trimmed = cwd.trim();
  if (!trimmed) return "";
  const slash = trimmed.replace(/[\\/]+/g, "/").replace(/\/+$/, "");
  const match = WORKTREE_PATH_RE.exec(slash);
  if (match?.[1]) {
    const useBackslash = /^[A-Za-z]:\\/.test(trimmed) && !trimmed.includes("/");
    return useBackslash ? match[1].replace(/\//g, "\\") : match[1];
  }
  if (trimmed === "/" || /^[A-Za-z]:[\\/]?$/.test(trimmed)) return trimmed;
  return trimmed.replace(/[\\/]+$/, "");
}

/**
 * True when `cwd` sits inside any OS temp directory (`os.tmpdir()`, POSIX `/tmp`, `/var/tmp`,
 * macOS `/private/var/folders`, or Windows `%TEMP%` under `AppData\Local\Temp`).
 */
export function isTempCwd(cwd: string): boolean {
  const trimmed = cwd.trim();
  if (!trimmed) return true;
  if (isPathWithinDir(trimmed, os.tmpdir())) return true;
  const norm = normalizeComparisonPath(trimmed);
  if (!norm || norm === "/") return true;
  return (
    norm === "/tmp" ||
    norm.startsWith("/tmp/") ||
    norm === "/var/tmp" ||
    norm.startsWith("/var/tmp/") ||
    norm === "/var/folders" ||
    norm.startsWith("/var/folders/") ||
    /\/appdata\/local\/temp(?:\/|$)/i.test(norm)
  );
}

/**
 * Single source of truth for classifying any `cwd` into its canonical project path or `null` (temporary/scratch).
 */
export function resolveCanonicalProjectCwd(
  cwd: string,
  options: { scratchRoot?: string; agentScratchDirs?: readonly string[] } = {},
): string | null {
  const trimmed = cwd.trim();
  if (!trimmed) return null;
  const project = rewriteWorktreeCwd(trimmed);
  if (!project) return null;
  if (
    options.scratchRoot &&
    (isPathWithinDir(trimmed, options.scratchRoot) || isPathWithinDir(project, options.scratchRoot))
  ) {
    return null;
  }
  if (isTempCwd(trimmed) || isTempCwd(project)) return null;
  if (
    options.agentScratchDirs?.some((dir) => isPathWithinDir(trimmed, dir) || isPathWithinDir(project, dir))
  ) {
    return null;
  }
  return canonicalizePath(project);
}

/**
 * No cloud server is baked in: self-hosted deployments must supply the control
 * plane explicitly (`--server`, `AA_SERVER_URL`, a stored profile, or the host's
 * `defaultServerUrl`). An empty default surfaces a clear `server_url_required`
 * error instead of silently talking to someone else's server.
 */
export const DEFAULT_CLOUD_SERVER_URL = "";

export function canonicalizeServerUrl(serverUrl: string): string {
  const trimmed = serverUrl.trim();
  try {
    const parsed = new URL(trimmed);
    const pathname = parsed.pathname.replace(/\/+$/, "");
    return `${parsed.protocol.toLowerCase()}//${parsed.host.toLowerCase()}${pathname}`;
  } catch {
    return trimmed.replace(/\/+$/, "").toLowerCase();
  }
}

/**
 * Normalizes a human-supplied `--server` URL:
 * - Bare hostnames (`aa.company.com`) get `https://` (`http://` for loopback).
 * - Explicit paths (e.g. `https://my.host/api/control`, `https://aa.example.test`) are preserved verbatim.
 * - A bare origin with no path is kept verbatim; `bareOriginControlFallback` probes
 *   `${origin}/api/control` for reverse-proxied self-hosted deployments.
 */
export function normalizeCliServerUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  // A bare path (e.g. someone copies `/api/control`) has no host to talk to. Prefixing a scheme
  // would make `new URL` read "api" as the host and produce `https://api/control`, so refuse it
  // here and let the caller report a missing/invalid server instead of dialing a bogus host.
  if (trimmed.startsWith("/")) return "";
  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//iu.test(trimmed);
  const candidate = hasScheme
    ? trimmed
    : /^(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/iu.test(trimmed)
      ? `http://${trimmed}`
      : `https://${trimmed}`;
  try {
    const parsed = new URL(candidate);
    const cleanPath = parsed.pathname.replace(/\/+$/u, "");
    const host = parsed.host.toLowerCase();
    return `${parsed.protocol.toLowerCase()}//${host}${cleanPath}`;
  } catch {
    return canonicalizeServerUrl(trimmed);
  }
}

/**
 * If `serverUrl` is a bare origin (`https://my.host` with no path), returns `${origin}/api/control`
 * as a secondary probe candidate for self-hosted reverse-proxied deployments; otherwise `null`.
 */
export function bareOriginControlFallback(serverUrl: string): string | null {
  try {
    const parsed = new URL(serverUrl);
    const cleanPath = parsed.pathname.replace(/\/+$/u, "");
    if (cleanPath !== "") return null;
    return `${parsed.protocol.toLowerCase()}//${parsed.host.toLowerCase()}/api/control`;
  } catch {
    return null;
  }
}

/** Strips `/api/control` suffix when showing a server URL to a human. */
export function displayServerUrl(serverUrl: string): string {
  return serverUrl.replace(/\/api\/control\/?$/iu, "");
}

export function computeProfileId(serverUrl: string, userId: string): string {
  const canonicalUrl = canonicalizeServerUrl(serverUrl);
  return createHash("sha256").update(`${canonicalUrl}\n${userId.trim()}`, "utf8").digest("hex");
}
