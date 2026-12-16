// Where a Markdown `<img src>` is allowed to point, and whether it may load without the reader asking.
//
// Thread text is model output: `![](https://attacker.example/pixel.png)` in a reply is a request that fires the
// moment the message renders, which leaks that the message was read and, with `http://127.0.0.1:<port>/…`, can
// poke services on this machine that are only reachable from localhost (and read the timing/oracle out of the
// reply). So: same-origin and inline sources load as before, ordinary remote images need one explicit click, and
// anything aimed at a loopback/link-local/private address never loads at all.

export type MarkdownImageState =
  /** Rendered immediately: same-origin path, `data:`, `blob:` or a `drive:` reference. */
  | "inline"
  /** A normal remote `http(s)` image: a placeholder until the reader clicks "Load image". */
  | "needs-consent"
  /** Loopback / link-local / private network target: never loaded, no button offered. */
  | "blocked-local"
  /** Not an image URL this app will ever render (`javascript:`, `file:`, a malformed string). */
  | "blocked"

const INLINE_SCHEMES = new Set(["data:", "blob:", "drive:"])

/** Loopback, link-local and RFC 1918 ranges — a blind request there reaches this machine or its LAN. */
const LOCAL_HOSTNAMES = new Set(["localhost", "localhost.", "ip6-localhost", "ip6-loopback"])

function parseIpv4(hostname: string): [number, number, number, number] | null {
  const parts = hostname.split(".")
  if (parts.length !== 4) return null
  const octets: number[] = []
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null
    const value = Number(part)
    if (value > 255) return null
    octets.push(value)
  }
  return octets as [number, number, number, number]
}

/** `true` when the host is this machine or a private/link-local network address. */
export function isLocalOrPrivateHost(hostname: string): boolean {
  const host = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "")
  if (!host) return false
  if (LOCAL_HOSTNAMES.has(host)) return true
  // Any `*.localhost` name resolves to loopback in modern browsers.
  if (host.endsWith(".localhost")) return true
  if (host === "::1" || host === "::") return true
  // IPv6 unique-local (fc00::/7) and link-local (fe80::/10).
  if (/^f[cd][0-9a-f]{2}:/.test(host) || /^fe[89ab][0-9a-f]:/.test(host)) return true
  const ipv4 = parseIpv4(host)
  if (ipv4) {
    const [a, b] = ipv4
    if (a === 127) return true // 127.0.0.0/8 — loopback
    if (a === 10) return true // 10.0.0.0/8
    if (a === 172 && b >= 16 && b <= 31) return true // 172.16.0.0/12
    if (a === 192 && b === 168) return true // 192.168.0.0/16
    if (a === 169 && b === 254) return true // 169.254.0.0/16 — link-local, cloud metadata
    if (a === 0) return true // 0.0.0.0/8
  }
  return false
}

/**
 * Classify an `<img src>` from model output. `baseOrigin` is the page origin (injectable so Node tests are
 * deterministic); a path that resolves off it is treated as remote, not inline.
 */
export function classifyMarkdownImage(
  src: string | null | undefined,
  baseOrigin: string = "http://localhost"
): MarkdownImageState {
  if (typeof src !== "string") return "blocked"
  const trimmed = src.trim()
  if (!trimmed) return "blocked"
  // Plain relative references and fragments cannot leave the page.
  if (trimmed.startsWith("#") || trimmed.startsWith("./") || trimmed.startsWith("../")) return "inline"
  let parsed: URL
  try {
    parsed = new URL(trimmed, baseOrigin)
  } catch {
    return "blocked"
  }
  if (INLINE_SCHEMES.has(parsed.protocol)) return "inline"
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "blocked"
  let origin: string
  try {
    origin = new URL(baseOrigin).origin
  } catch {
    origin = ""
  }
  // This app's own origin comes first: a dev server on `127.0.0.1:3001` serving its own `/logo.png` is same-origin
  // content, not a blind probe at another port.
  if (origin && parsed.origin === origin) return "inline"
  if (isLocalOrPrivateHost(parsed.hostname)) return "blocked-local"
  return "needs-consent"
}

/** `true` when the image may be rendered without asking the reader. */
export function isMarkdownImageAutoAllowed(
  src: string | null | undefined,
  baseOrigin?: string
): boolean {
  return classifyMarkdownImage(src, baseOrigin) === "inline"
}
