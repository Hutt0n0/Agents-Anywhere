/**
 * Outbound URL guard for caller-supplied download/upload addresses.
 *
 * A Connector sits inside the user's network, so any RPC that fetches a URL the caller picked turns the device into
 * an SSRF proxy unless the destination is checked. The checks here reject anything that can only be reached from the
 * user's machine (loopback, link-local metadata endpoints, RFC1918 / CGNAT ranges, IPv6 ULA, `0.0.0.0/8`), plus the
 * textual tricks that used to slip past naive `hostname.startsWith("127.")` filters — WHATWG `URL` already folds
 * decimal / hex / octal IPv4 forms and IPv4-mapped IPv6 into a canonical literal, and this module strips trailing
 * dots and brackets before classifying, so `http://0x7f0000000001/`, `http://2130706433/`, `http://[::ffff:127.0.0.1]/`
 * and `http://localhost./` all land in the same blocked bucket.
 *
 * Hostnames are additionally resolved (`dns.lookup`, all addresses) and every answer is classified, so a public name
 * that points at `169.254.169.254` is refused too. An operator can allow specific hosts with
 * `AA_EGRESS_ALLOW_HOSTS` (comma separated, `*.example.com` matches subdomains) — that escape hatch is meant for
 * self-hosted drive endpoints on a private network, and it skips both the literal and the DNS check for those hosts.
 */
import { lookup } from "node:dns/promises";

export type EgressBlockReason =
  | "invalid_url"
  | "unsupported_scheme"
  | "blocked_host"
  | "single_label_host"
  | "private_network"
  | "loopback"
  | "link_local"
  | "cgnat"
  | "unspecified"
  | "multicast"
  | "reserved";

export class EgressBlockedError extends Error {
  readonly reason: EgressBlockReason;
  readonly host: string;
  readonly address: string | null;

  constructor(
    reason: EgressBlockReason,
    message: string,
    options: { host?: string; address?: string | null; cause?: unknown } = {},
  ) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = "EgressBlockedError";
    this.reason = reason;
    this.host = options.host ?? "";
    this.address = options.address ?? null;
  }
}

/** Environment variable operators use to allow specific outbound hosts (exact or `*.suffix`). */
export const EGRESS_ALLOW_HOSTS_ENV = "AA_EGRESS_ALLOW_HOSTS";

export interface EgressPolicy {
  /** Exact host names or `*.suffix` patterns that skip the private-network checks. */
  allowHosts: readonly string[];
}

export type EgressScope =
  | "public"
  | "loopback"
  | "private"
  | "link_local"
  | "cgnat"
  | "unspecified"
  | "multicast"
  | "reserved";

export interface HostVerdict {
  allowed: boolean;
  /** Classification of a literal address; `null` for host names that still need DNS resolution. */
  scope: EgressScope | null;
  reason: EgressBlockReason | null;
  address: string | null;
}

const EMPTY_POLICY: EgressPolicy = { allowHosts: [] };

function stripBrackets(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith("[") && trimmed.endsWith("]")) return trimmed.slice(1, -1);
  return trimmed;
}

/**
 * Canonical host key: lower case, no brackets, no trailing dots (a trailing dot is a valid FQDN spelling and would
 * otherwise dodge an exact-match allowlist or `localhost` check), no IPv6 zone id.
 */
export function normalizeEgressHost(raw: string): string {
  let host = stripBrackets(raw).toLowerCase();
  const zone = host.indexOf("%");
  if (zone >= 0) host = host.slice(0, zone);
  while (host.endsWith(".") && host.length > 1) host = host.slice(0, -1);
  return host;
}

export function parseEgressAllowHosts(raw: string | null | undefined): string[] {
  if (typeof raw !== "string") return [];
  const out: string[] = [];
  for (const part of raw.split(/[,\s]+/u)) {
    const host = normalizeEgressHost(part);
    if (host === "" || host === "*") continue;
    if (!out.includes(host)) out.push(host);
  }
  return out;
}

export function egressPolicyFromEnv(env: NodeJS.ProcessEnv = process.env): EgressPolicy {
  return { allowHosts: parseEgressAllowHosts(env[EGRESS_ALLOW_HOSTS_ENV]) };
}

/** True when `host` matches an allowlist entry (exact, or `*.suffix` for subdomains). */
export function isHostEgressAllowed(host: string, policy: EgressPolicy): boolean {
  const target = normalizeEgressHost(host);
  if (target === "") return false;
  for (const entry of policy.allowHosts) {
    if (entry === target) return true;
    if (entry.startsWith("*.")) {
      const suffix = entry.slice(1); // ".example.com"
      if (target.endsWith(suffix) && target.length > suffix.length) return true;
    }
  }
  return false;
}

function parseIpv4(raw: string): number[] | null {
  const parts = raw.split(".");
  if (parts.length !== 4) return null;
  const bytes: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/u.test(part)) return null;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    bytes.push(n);
  }
  return bytes;
}

/** Parses an IPv6 literal (with `::` compression, an embedded IPv4 tail, or a zone id) into 16 bytes. */
function parseIpv6(raw: string): number[] | null {
  let input = raw.toLowerCase();
  const zone = input.indexOf("%");
  if (zone >= 0) input = input.slice(0, zone);
  if (!input.includes(":")) return null;

  const toGroups = (segment: string): number[] | null => {
    if (segment === "") return [];
    const out: number[] = [];
    const groups = segment.split(":");
    for (let i = 0; i < groups.length; i += 1) {
      const group = groups[i]!;
      if (group.includes(".")) {
        if (i !== groups.length - 1) return null;
        const v4 = parseIpv4(group);
        if (!v4) return null;
        out.push(((v4[0]! << 8) | v4[1]!) & 0xffff, ((v4[2]! << 8) | v4[3]!) & 0xffff);
        continue;
      }
      if (!/^[0-9a-f]{1,4}$/u.test(group)) return null;
      out.push(Number.parseInt(group, 16));
    }
    return out;
  };

  const toBytes = (groups: number[]): number[] =>
    groups.flatMap((g) => [(g >> 8) & 0xff, g & 0xff]);

  const doubleIdx = input.indexOf("::");
  if (doubleIdx >= 0) {
    if (input.indexOf("::", doubleIdx + 1) >= 0) return null;
    const head = toGroups(input.slice(0, doubleIdx));
    const tail = toGroups(input.slice(doubleIdx + 2));
    if (!head || !tail) return null;
    if (head.length + tail.length > 7) return null;
    const zeros = new Array<number>(8 - head.length - tail.length).fill(0);
    return toBytes([...head, ...zeros, ...tail]);
  }

  const groups = toGroups(input);
  if (!groups || groups.length !== 8) return null;
  return toBytes(groups);
}

function classifyIpv4(b: readonly number[]): EgressScope {
  const b0 = b[0]!;
  const b1 = b[1]!;
  if (b0 === 127) return "loopback";
  if (b0 === 0) return "unspecified";
  if (b0 === 10) return "private";
  if (b0 === 172 && b1 >= 16 && b1 <= 31) return "private";
  if (b0 === 192 && b1 === 168) return "private";
  if (b0 === 169 && b1 === 254) return "link_local";
  if (b0 === 100 && b1 >= 64 && b1 <= 127) return "cgnat";
  if (b0 === 192 && b1 === 0 && b[2] === 0) return "reserved";
  if (b0 === 198 && (b1 === 18 || b1 === 19)) return "reserved";
  if (b0 >= 224 && b0 <= 239) return "multicast";
  if (b0 >= 240) return "reserved";
  return "public";
}

function classifyIpv6(b: readonly number[]): EgressScope {
  const allZeroButLast = b.slice(0, 15).every((x) => x === 0);
  if (allZeroButLast && b[15] === 0) return "unspecified";
  if (allZeroButLast && b[15] === 1) return "loopback";
  const firstTenZero = b.slice(0, 10).every((x) => x === 0);
  // IPv4-mapped (::ffff:a.b.c.d): classify the embedded address, so [::ffff:127.0.0.1] is loopback.
  if (firstTenZero && b[10] === 0xff && b[11] === 0xff) {
    return classifyIpv4(b.slice(12));
  }
  // IPv4-compatible (::a.b.c.d, deprecated): same treatment.
  if (firstTenZero && b[10] === 0 && b[11] === 0 && !(b[12] === 0 && b[13] === 0 && b[14] === 0)) {
    return classifyIpv4(b.slice(12));
  }
  if ((b[0]! & 0xfe) === 0xfc) return "private"; // fc00::/7 ULA
  if (b[0] === 0xfe && (b[1]! & 0xc0) === 0x80) return "link_local"; // fe80::/10
  if (b[0] === 0xff) return "multicast"; // ff00::/8
  return "public";
}

const SCOPE_BLOCK_REASON: Record<EgressScope, EgressBlockReason | null> = {
  public: null,
  loopback: "loopback",
  private: "private_network",
  link_local: "link_local",
  cgnat: "cgnat",
  unspecified: "unspecified",
  multicast: "multicast",
  reserved: "reserved",
};

/** Classifies an already-canonical IP literal, or returns `null` when `host` is not one. */
export function classifyEgressAddress(host: string): { scope: EgressScope; version: 4 | 6 } | null {
  const canonical = normalizeEgressHost(host);
  const v4 = parseIpv4(canonical);
  if (v4) return { scope: classifyIpv4(v4), version: 4 };
  const v6 = parseIpv6(canonical);
  if (v6) return { scope: classifyIpv6(v6), version: 6 };
  return null;
}

/** Loopback check for binding targets (`serve --host`, preview `local_host`). Never consults DNS. */
export function isLoopbackHost(raw: string): boolean {
  const host = normalizeEgressHost(raw);
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  const literal = classifyEgressAddress(host);
  return literal?.scope === "loopback";
}

/**
 * Synchronous verdict for a host without DNS: literal addresses are classified, and names that can only resolve
 * locally (single label, `.localhost`, `.local`, `.internal`, `.home.arpa`) are rejected. Other names pass to the
 * async, DNS-backed check.
 */
export function assessEgressHost(raw: string): HostVerdict {
  const host = normalizeEgressHost(raw);
  if (host === "") {
    return { allowed: false, scope: null, reason: "blocked_host", address: null };
  }
  const literal = classifyEgressAddress(host);
  if (literal) {
    const reason = SCOPE_BLOCK_REASON[literal.scope];
    return { allowed: reason === null, scope: literal.scope, reason, address: host };
  }
  if (!host.includes(".")) {
    return { allowed: false, scope: null, reason: "single_label_host", address: null };
  }
  for (const suffix of [".localhost", ".local", ".internal", ".home.arpa", ".lan"]) {
    if (host.endsWith(suffix)) {
      return { allowed: false, scope: null, reason: "blocked_host", address: null };
    }
  }
  return { allowed: true, scope: null, reason: null, address: null };
}

export type EgressResolver = (hostname: string) => Promise<string[]>;

async function defaultResolve(hostname: string): Promise<string[]> {
  const records = await lookup(hostname, { all: true, verbatim: true });
  return records.map((r) => r.address);
}

export interface AssertEgressOptions {
  policy?: EgressPolicy;
  /** Environment used when `policy` is omitted (defaults to `process.env`). */
  env?: NodeJS.ProcessEnv;
  /** Injectable resolver (tests); defaults to `dns.lookup` with all records. */
  resolve?: EgressResolver;
  /** Skip DNS resolution and only classify the URL/host text (sync-equivalent behaviour). */
  skipResolve?: boolean;
}

export interface EgressUrlCheck {
  url: URL;
  /** Addresses the name resolved to; empty for literal IPs / skipped resolution. */
  addresses: string[];
}

function blockedError(reason: EgressBlockReason, message: string, host: string, address: string | null): EgressBlockedError {
  return new EgressBlockedError(reason, message, { host, address });
}

/**
 * Validates an outbound URL for a caller-supplied fetch: scheme, host text, then every address the host resolves to.
 * Throws `EgressBlockedError` on anything that is not publicly routable, unless the host is allowlisted by policy.
 */
export async function assertEgressUrlAllowed(
  rawUrl: string,
  options: AssertEgressOptions = {},
): Promise<EgressUrlCheck> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch (err) {
    throw new EgressBlockedError("invalid_url", "URL is not valid absolute http(s)", {
      host: "",
      cause: err,
    });
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new EgressBlockedError("unsupported_scheme", "URL must use http or https", {
      host: parsed.hostname,
    });
  }

  const policy = options.policy ?? egressPolicyFromEnv(options.env ?? process.env);
  const host = normalizeEgressHost(parsed.hostname);
  if (isHostEgressAllowed(host, policy)) {
    return { url: parsed, addresses: [] };
  }

  const verdict = assessEgressHost(host);
  if (!verdict.allowed) {
    throw blockedError(
      verdict.reason ?? "blocked_host",
      `outbound URL host is not allowed: ${host} (${verdict.reason ?? "blocked"})`,
      host,
      verdict.address,
    );
  }
  if (verdict.scope !== null) {
    return { url: parsed, addresses: [host] };
  }
  if (options.skipResolve === true) {
    return { url: parsed, addresses: [] };
  }

  const resolve = options.resolve ?? defaultResolve;
  let addresses: string[];
  try {
    addresses = await resolve(host);
  } catch {
    // An unresolvable name cannot reach anything; let fetch report its own network error.
    return { url: parsed, addresses: [] };
  }
  for (const address of addresses) {
    const resolvedVerdict = assessEgressHost(address);
    if (!resolvedVerdict.allowed) {
      throw blockedError(
        resolvedVerdict.reason ?? "blocked_host",
        `outbound URL host ${host} resolves to a non-public address: ${address}`,
        host,
        address,
      );
    }
  }
  return { url: parsed, addresses };
}

export const DEFAULT_MAX_EGRESS_REDIRECTS = 5;

/**
 * `fetch` wrapper that follows redirects itself so every hop is re-validated (fetch's own `follow` would walk
 * straight into `Location: http://169.254.169.254/` without asking). Redirect bodies are cancelled.
 */
export async function fetchWithEgressGuard(
  fetchFn: typeof fetch,
  input: URL | string,
  init: RequestInit,
  options: AssertEgressOptions & { maxRedirects?: number } = {},
): Promise<Response> {
  const maxRedirects = options.maxRedirects ?? DEFAULT_MAX_EGRESS_REDIRECTS;
  let current = await assertEgressUrlAllowed(input.toString(), options);
  for (let hop = 0; ; hop += 1) {
    const res = await fetchFn(current.url.toString(), { ...init, redirect: "manual" });
    const isRedirect = res.status >= 300 && res.status < 400;
    if (!isRedirect) return res;
    const location = res.headers.get("location");
    if (location === null || hop >= maxRedirects) {
      await res.body?.cancel().catch(() => undefined);
      return res;
    }
    await res.body?.cancel().catch(() => undefined);
    const nextUrl = new URL(location, current.url);
    current = await assertEgressUrlAllowed(nextUrl.toString(), options);
  }
}
