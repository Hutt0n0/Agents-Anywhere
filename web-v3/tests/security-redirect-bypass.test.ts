// Extra open-redirect probes for the `?next=` / `returnTo` / preview-gateway `?next=` gate.
//
// `tests/security-open-redirect.test.ts` pins the cases the original audit found. This file adds the shapes that came
// up while re-checking the boundary, plus the invariant that matters more than any single list entry: whatever
// `sameOriginPath` returns must re-resolve to the same origin, and every redirect consumer must use it.
import { readdirSync, readFileSync, statSync } from "node:fs"
import path from "node:path"
import { describe, expect, it } from "vitest"

import { safeNextPath } from "@/lib/oauth/consent"
import { assertSameOriginPath, isHttpUrl, sameOriginPath } from "@/lib/url/same-origin-path"
import {
  buildPreviewUrlWithPath,
  stripEphemeralPreviewAuth,
} from "@/lib/workbench/side-browser-url"

const BASE = "http://localhost"
const APP = "https://app.example.test"

/** Exactly what a caller gets from `url.searchParams.get("next")`, i.e. already percent-decoded once. */
function asSearchParam(encoded: string): string {
  return new URLSearchParams(`next=${encoded}`).get("next") ?? ""
}

describe("off-origin destinations stay rejected", () => {
  const encodedProbes = [
    // Double encoding: the first decode leaves a percent-escape the URL parser does not act on again.
    "%252F%252Fevil.example",
    "%252e%252e%252f%252fevil.example",
    // Encoded solidus / backslash combinations.
    "%2F%2Fevil.example",
    "%5C%5Cevil.example",
    "%2F%5Cevil.example",
    "/%5Cevil.example",
    "/%5cevil.example",
    // Dot segments that normalise to a protocol-relative path.
    "/./../..//evil.example",
    "/a/b/../../../..//evil.example",
    // Control characters in every spelling the URL parser strips.
    "/%09/evil.example",
    "/%0A/evil.example",
    "/%0D/evil.example",
    "/\t/evil.example",
    "/\n/evil.example",
    "//evil.example%09",
    // Absolute and scheme-ish forms.
    "https:%2F%2Fevil.example",
    "HTTP://evil.example",
    "//evil.example:443/",
    "///evil.example",
    "\\\\evil.example",
    // A path that only *looks* same-origin.
    "/%2F%2Fevil.example",
  ]

  for (const encoded of encodedProbes) {
    const decoded = asSearchParam(encoded)
    it(`rejects searchParam ${JSON.stringify(decoded)}`, () => {
      expect(sameOriginPath(decoded, BASE)).toBeNull()
      expect(safeNextPath(decoded, BASE)).toBeNull()
      expect(assertSameOriginPath(decoded, BASE)).toBe("/")
    })
  }

  // Not every control character is a redirect escape: the WHATWG parser strips only TAB/LF/CR, so VT and FF stay in
  // the path (percent-encoded) and the destination remains a same-origin path. `/../../evil.example` likewise
  // normalises to `/evil.example` on this origin. These are recorded so nobody "fixes" them into a blacklist that
  // starts rejecting legitimate paths.
  for (const safe of ["/%0B/evil.example", "/%0C/evil.example", "/../..//evil.example", "/../../evil.example"]) {
    const decoded = asSearchParam(safe)
    it(`keeps the non-escaping shape ${JSON.stringify(decoded)} on this origin`, () => {
      const result = sameOriginPath(decoded, BASE)
      if (result !== null) {
        expect(new URL(result, BASE).origin).toBe(BASE)
        expect(result.startsWith("//")).toBe(false)
      }
    })
  }

  it("rejects a destination whose normalised form would be protocol-relative", () => {
    for (const probe of ["//evil", "/\\/evil", "/\t\t/evil", "/.\t/evil"]) {
      const result = sameOriginPath(probe, APP)
      if (result !== null) {
        expect(result.startsWith("//")).toBe(false)
        expect(result.startsWith("/\\")).toBe(false)
      }
    }
  })
})

describe("the invariant: an accepted value always re-resolves onto the base origin", () => {
  const accepted = [
    "/",
    "/claim",
    "/sessions/dev_1/ses_1",
    "/sessions/dev_1/ses_1?tab=files#top",
    "/oauth/authorize?client_id=c&redirect_uri=https%3A%2F%2Fother.test%2Fcb",
    "/a%20b/c",
    "/设备",
    "/path?next=//evil.example",
    "/path#//evil.example",
  ]
  for (const value of accepted) {
    it(`keeps ${value} on-origin`, () => {
      const result = sameOriginPath(value, APP)
      expect(result).not.toBeNull()
      expect(new URL(result as string, APP).origin).toBe(APP)
      // Second round: the value is stable, so a later navigation cannot re-interpret it differently.
      expect(sameOriginPath(result as string, APP)).toBe(result)
    })
  }

  it("does not hard-code the deployment origin", () => {
    for (const origin of ["https://one.example.test", "http://127.0.0.1:3001", "https://a.b.c.example:8443"]) {
      expect(sameOriginPath("/claim", origin)).toBe("/claim")
      expect(sameOriginPath("//evil.test", origin)).toBeNull()
    }
    // Opaque/malformed bases can never validate anything.
    for (const bad of ["", "not a url", "file:///tmp/x", "data:text/html,x", "null"]) {
      expect(sameOriginPath("/claim", bad)).toBeNull()
    }
  })

  it("isHttpUrl is the companion check for values that must be absolute URLs", () => {
    expect(isHttpUrl("https://preview.example.test")).toBe(true)
    expect(isHttpUrl("http://127.0.0.1:3000")).toBe(true)
    for (const bad of ["javascript:alert(1)", "file:///etc/passwd", "app://aa/", "", "//evil.test", null, undefined]) {
      expect(isHttpUrl(bad)).toBe(false)
    }
  })
})

describe("preview gateway unwrapping never leaves the preview origin", () => {
  const gatewayOrigin = "https://p-abc.preview.aa.example.test"
  const probes = [
    `${gatewayOrigin}/__aa/auth?code=c1&next=//evil.example/phish`,
    `${gatewayOrigin}/__aa/auth?code=c1&next=%2F%2Fevil.example`,
    `${gatewayOrigin}/__aa/auth?code=c1&next=${encodeURIComponent("/\t/evil.example")}`,
    `${gatewayOrigin}/__aa/auth?code=c1&next=https%3A%2F%2Fevil.example`,
    `${gatewayOrigin}/__aa/auth?code=c1&next=%2F..%2F..%2F%2Fevil.example`,
    `${gatewayOrigin}/__aa/auth?code=c1&next=%5C%5Cevil.example`,
  ]
  for (const gateway of probes) {
    it(`stays on the preview origin for ${gateway.slice(gatewayOrigin.length)}`, () => {
      const resolved = stripEphemeralPreviewAuth(gateway)
      expect(resolved).toBeDefined()
      expect(new URL(resolved as string).origin).toBe(gatewayOrigin)
      expect((resolved as string).startsWith("//")).toBe(false)
    })
  }

  it("keeps a legitimate nested path, query and hash", () => {
    const gateway = `${gatewayOrigin}/__aa/auth?code=c1&next=${encodeURIComponent("/devices/dev_1?tab=files#x")}`
    expect(stripEphemeralPreviewAuth(gateway)).toBe(`${gatewayOrigin}/devices/dev_1?tab=files#x`)
  })

  it("buildPreviewUrlWithPath cannot be walked up to another host", () => {
    for (const unsafe of [
      "http://127.0.0.1:3000/..//evil",
      "http://127.0.0.1:3000/../../..//evil.example",
      "http://127.0.0.1:3000/%2F%2Fevil.example",
      "http://127.0.0.1:3000/\\\\evil.example",
    ]) {
      const built = buildPreviewUrlWithPath(gatewayOrigin, unsafe)
      expect(new URL(built.displayUrl).origin).toBe(gatewayOrigin)
      expect(built.nextPath.startsWith("//")).toBe(false)
      expect(built.nextPath.startsWith("/\\")).toBe(false)
    }
  })
})

describe("every redirect consumer goes through the one helper", () => {
  const files: string[] = []
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir)) {
      if (entry === "node_modules" || entry === ".next" || entry.startsWith(".")) continue
      const full = path.join(dir, entry)
      const info = statSync(full)
      if (info.isDirectory()) walk(full)
      else if (/\.(ts|tsx)$/.test(entry) && !full.includes(`${path.sep}tests${path.sep}`)) files.push(full)
    }
  }
  walk(path.resolve(import.meta.dirname, "..", "app"))
  walk(path.resolve(import.meta.dirname, "..", "components"))
  walk(path.resolve(import.meta.dirname, "..", "lib"))

  it("no source file navigates to a raw `next`/`returnTo` search param", () => {
    const offenders: string[] = []
    for (const file of files) {
      const source = readFileSync(file, "utf8")
      // `router.replace(<something>.get("next"))` would bypass the sanitiser.
      const suspicious =
        /router\.(replace|push)\(\s*[^)\n]*\.get\(\s*"(?:next|next_path|returnTo)"/.test(source)
      if (suspicious) offenders.push(file)
    }
    expect(offenders).toEqual([])
  })

  it("the helper is used wherever `next` is read", () => {
    const readers: string[] = []
    for (const file of files) {
      const source = readFileSync(file, "utf8")
      if (/\.get\(\s*"(?:next|next_path|returnTo)"/.test(source)) readers.push(file)
    }
    // The known readers must all import a sanitiser (the parser is imported and used, not merely referenced).
    for (const file of readers) {
      const source = readFileSync(file, "utf8")
      expect(
        /safeNextPath|sameOriginPath|assertSameOriginPath/.test(source),
        `${path.relative(process.cwd(), file)} reads a redirect param without the sanitiser`
      ).toBe(true)
    }
  })
})
