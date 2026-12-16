/**
 * The environment a Connector hands to what it starts for the user (agent processes, terminals).
 *
 * Desktop runs the Connector as `ELECTRON_RUN_AS_NODE=1 <electron> connector serve --rpc`. That switch is about the
 * Connector's own process; passed on, it turns every Electron program the user starts from an agent or a terminal
 * (an editor, a dev server's window) into a plain Node, so it is dropped here.
 */
const PRIVATE_KEYS = ["ELECTRON_RUN_AS_NODE"] as const;

/**
 * Variables that turn a child process's environment into code execution, or that redirect how it finds its
 * libraries, interpreter and tooling. A remote caller (control plane, collaborator, MCP client) may write an agent's
 * `env` through `aa.v3.Agents/add_custom` and `update_settings(env_set)`, and those values are handed to a process
 * spawned by the Connector — `LD_PRELOAD=/tmp/evil.so` or `NODE_OPTIONS=--require /tmp/evil.js` would run arbitrary
 * code with the user's privileges, outside every RPC permission the device gate enforces.
 *
 * These names are refused at the write boundary (clear error to the caller) and again when a launch spec is built, so
 * rows written before this check existed cannot inject anything either.
 */
const DANGEROUS_ENV_KEYS = new Set([
  // Dynamic linker / dyld injection (Linux, macOS).
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
  "LD_AUDIT",
  "LD_DEBUG",
  "LD_PROFILE",
  "DYLD_INSERT_LIBRARIES",
  "DYLD_LIBRARY_PATH",
  "DYLD_FRAMEWORK_PATH",
  "DYLD_FALLBACK_LIBRARY_PATH",
  "DYLD_FALLBACK_FRAMEWORK_PATH",
  "DYLD_PRINT_LIBRARIES",
  "DYLD_PRINT_TO_FILE",
  "DYLD_VERSIONED_LIBRARY_PATH",
  // Node / Electron runtime.
  "NODE_OPTIONS",
  "NODE_PATH",
  "NODE_REPL_EXTERNAL_MODULE",
  "NODE_V8_COVERAGE",
  "ELECTRON_RUN_AS_NODE",
  "ELECTRON_ENABLE_LOGGING",
  // Python.
  "PYTHONPATH",
  "PYTHONHOME",
  "PYTHONSTARTUP",
  "PYTHONINSPECT",
  "PYTHONUSERBASE",
  // Shells and process lookup.
  "PATH",
  "PATHEXT",
  "COMSPEC",
  "BASH_ENV",
  "ENV",
  "SHELLOPTS",
  "BASHOPTS",
  "PS4",
  "IFS",
  "PROMPT_COMMAND",
  // Other interpreters / toolchains.
  "GCONV_PATH",
  "GLIBC_TUNABLES",
  "MALLOC_CONF",
  "JAVA_TOOL_OPTIONS",
  "_JAVA_OPTIONS",
  "JDK_JAVA_OPTIONS",
  "PERL5LIB",
  "PERLLIB",
  "PERL5OPT",
  "RUBYOPT",
  "RUBYLIB",
  "GEM_HOME",
  "GEM_PATH",
  "LUA_PATH",
  "LUA_CPATH",
  "NPM_CONFIG_SCRIPT_SHELL",
  // Git / OpenSSH helpers that execute a command.
  "GIT_SSH",
  "GIT_SSH_COMMAND",
  "GIT_ASKPASS",
  "SSH_ASKPASS",
  "GIT_PROXY_COMMAND",
  "GIT_EXTERNAL_DIFF",
  // Terminal / pager hooks.
  "PAGER",
  "LESSOPEN",
  "LESSCLOSE",
]);

/** Prefixes whose whole family is unsafe (`DYLD_*` covers future macOS injection switches). */
const DANGEROUS_ENV_PREFIXES = ["LD_", "DYLD_"] as const;

export function isDangerousChildEnvKey(key: string): boolean {
  const upper = key.trim().toUpperCase();
  if (upper === "") return false;
  if (DANGEROUS_ENV_KEYS.has(upper)) return true;
  return DANGEROUS_ENV_PREFIXES.some((prefix) => upper.startsWith(prefix));
}

export class DangerousChildEnvError extends Error {
  readonly keys: readonly string[];

  constructor(context: string, keys: readonly string[]) {
    super(
      `${context} must not set ${keys.join(", ")}: ${
        keys.length === 1 ? "this variable" : "these variables"
      } can run code or take over the process environment`,
    );
    this.name = "DangerousChildEnvError";
    this.keys = [...keys];
  }
}

/** Returns the dangerous keys present in `env` (empty when the map is safe). */
export function findDangerousChildEnvKeys(env: Record<string, string> | null | undefined): string[] {
  if (!env) return [];
  return Object.keys(env).filter((key) => isDangerousChildEnvKey(key));
}

/** Throws `DangerousChildEnvError` when `env` contains a variable that must not reach a child process. */
export function assertSafeChildEnv(env: Record<string, string> | null | undefined, context: string): void {
  const keys = findDangerousChildEnvKeys(env);
  if (keys.length > 0) throw new DangerousChildEnvError(context, keys);
}

export function inheritedEnv(source: NodeJS.ProcessEnv = process.env): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(source)) {
    if (value === undefined || (PRIVATE_KEYS as readonly string[]).includes(key)) continue;
    out[key] = value;
  }
  return out;
}
