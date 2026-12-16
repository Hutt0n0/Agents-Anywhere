// Same-origin path validation, the single gate every "come back to this page after signing in" destination goes
// through (`?next=`, the sign-in round trip, OIDC `pending.returnTo`, the preview gateway's `/__aa/auth?next=`).
//
// Hand-written character blacklists are not enough: the browser's URL parser deletes TAB/LF/CR *before* parsing,
// so `"/\t/evil.example"` really is the protocol-relative `"//evil.example"`; and it resolves dot segments,
// so `"/..//evil"` is protocol-relative too. Instead of guessing, one parser — the same WHATWG `URL` the browser
// uses — decides: the destination is kept only if it resolves to an absolute path on the base origin *and* the
// normalised path is still a single-slash path (never `//host` or `/\host`) when parsed a second time.

/**
 * Basis origin used when no browser origin is available (server rendering, unit tests under Node). Only its
 * `origin` matters: a path is rejected unless it resolves to the very same one.
 */
export const SAME_ORIGIN_PATH_BASE = "http://localhost"

/** Maximum parse rounds. URL normalisation is idempotent after one round; a third guards against future changes. */
const MAX_PARSE_ROUNDS = 3

function defaultBaseOrigin(): string {
  if (typeof window !== "undefined") {
    const origin = window.location?.origin
    if (origin && origin !== "null") return origin
  }
  return SAME_ORIGIN_PATH_BASE
}

function parseBaseOrigin(baseOrigin: string): URL | null {
  try {
    const base = new URL(baseOrigin)
    // `file:`, `data:` and opaque origins have no comparable origin: never a valid destination basis.
    if (!base.origin || base.origin === "null") return null
    return base
  } catch {
    return null
  }
}

function isRootedSingleSlashPath(value: string): boolean {
  return value.startsWith("/") && !value.startsWith("//") && !value.startsWith("/\\")
}

/**
 * Resolve `raw` to a same-origin absolute path (`/path?query#hash`), or `null` when it is not one.
 *
 * Rejects absolute URLs (`https://…`, `javascript:…`), protocol-relative and backslash forms (`//host`, `/\host`,
 * `/\t/host`), control-character smuggling (the parser deletes them, which turns `/	/host` into `//host`), and
 * dot-segment escapes (`/..//host`, `/%2e%2e//host`) that normalise to a protocol-relative path.
 */
export function sameOriginPath(
  raw: string | null | undefined,
  baseOrigin: string = defaultBaseOrigin()
): string | null {
  if (typeof raw !== "string" || !raw) return null
  // Only paths are accepted; a URL with a scheme (`https:`, `javascript:`) never starts with `/`.
  if (!isRootedSingleSlashPath(raw)) return null
  const base = parseBaseOrigin(baseOrigin)
  if (!base) return null

  let candidate = raw
  for (let round = 0; round < MAX_PARSE_ROUNDS; round++) {
    let parsed: URL
    try {
      parsed = new URL(candidate, base)
    } catch {
      return null
    }
    if (parsed.origin !== base.origin) return null
    const normalised = `${parsed.pathname}${parsed.search}${parsed.hash}`
    if (normalised === candidate) {
      // Fully normalised by the browser's own parser: must still be a rooted single-slash path, or navigating to it
      // would be resolved again as `//host` and leave the origin.
      return isRootedSingleSlashPath(normalised) ? normalised : null
    }
    candidate = normalised
  }
  return null
}

/** `sameOriginPath(raw) ?? fallback` — for destinations that always need a value. */
export function sameOriginPathOr(
  raw: string | null | undefined,
  fallback = "/",
  baseOrigin?: string
): string {
  return sameOriginPath(raw, baseOrigin) ?? fallback
}

/**
 * Defence in depth for `router.replace(destination)`: re-check a destination that should already have been
 * sanitised, so a code path that forgets `sameOriginPath` can never hand the router an off-origin URL.
 */
export function assertSameOriginPath(destination: string, baseOrigin?: string): string {
  return sameOriginPath(destination, baseOrigin) ?? "/"
}

/** Absolute `http:`/`https:` URL check shared by callers that need a full URL rather than a path. */
export function isHttpUrl(raw: string | null | undefined): boolean {
  if (typeof raw !== "string" || !raw) return false
  try {
    const parsed = new URL(raw)
    return parsed.protocol === "http:" || parsed.protocol === "https:"
  } catch {
    return false
  }
}
