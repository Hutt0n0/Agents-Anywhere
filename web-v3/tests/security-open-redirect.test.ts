// Regression tests for the open-redirect class the audit found: `?next=` (sign-in, sign-in dialog, OIDC returnTo)
// and the preview gateway's `/__aa/auth?next=`. A hand-written blacklist missed `/%09/evil.example`, because
// `URLSearchParams` decodes it to a real TAB, the URL parser deletes the TAB, and `"/\t/evil.example"` becomes the
// protocol-relative `"//evil.example"` that Next.js hard-navigates to. The fix lets the browser's own parser decide.
import { describe, expect, it } from "vitest"

import { safeNextPath } from "@/lib/oauth/consent"
import { assertSameOriginPath, sameOriginPath } from "@/lib/url/same-origin-path"
import {
  buildPreviewUrlWithPath,
  stripEphemeralPreviewAuth,
} from "@/lib/workbench/side-browser-url"

const BASE = "http://localhost"
const APP = "https://app.example.test"

/** What a caller really receives from `useSearchParams().get("next")` / `url.searchParams.get("next")`. */
function decodeNext(value: string): string {
  return new URLSearchParams(`next=${value}`).get("next") ?? ""
}

describe("sameOriginPath rejects every off-origin escape", () => {
  const rejected: [name: string, value: string][] = [
    ["tab smuggled as %09 (URLSearchParams decodes it to a real TAB)", decodeNext("/%09/evil.example")],
    ["line feed smuggled as %0A", decodeNext("/%0A/evil.example")],
    ["carriage return smuggled as %0D", decodeNext("/%0D/evil.example")],
    ["raw TAB", "/\t/evil.example"],
    ["raw CR", "/\r/evil"],
    ["protocol-relative", "//evil.example"],
    ["backslash-duplicated", "/\\evil.example"],
    ["backslash then host after a tab", "/\\t/evil"],
    ["absolute https URL", "https://evil.example"],
    ["javascript scheme", "javascript:alert(1)"],
    ["dot segments normalising to protocol-relative", "/..//evil"],
    ["percent-encoded dot segments", "/%2e%2e//evil"],
    ["dot segments with a backslash", "/..\\/evil"],
    ["leading whitespace before the path", " /claim"],
    ["empty", ""],
    ["relative path", "claim"],
  ]

  for (const [name, value] of rejected) {
    it(`rejects ${name}`, () => {
      expect(sameOriginPath(value, BASE)).toBeNull()
      expect(safeNextPath(value, BASE)).toBeNull()
    })
  }

  const accepted: [name: string, value: string][] = [
    ["a consent page with a query", "/oauth/authorize?x=1"],
    ["a plain path", "/claim"],
    ["a path with a hash", "/sessions/dev_1/ses_1?tab=files#top"],
  ]

  for (const [name, value] of accepted) {
    it(`accepts ${name}`, () => {
      expect(sameOriginPath(value, BASE)).toBe(value)
      expect(safeNextPath(value, BASE)).toBe(value)
    })
  }

  it("never returns a value that resolves off the base origin", () => {
    const probes = [
      "/\t/evil.example",
      "/%09/evil.example",
      "/..//evil",
      "/%2e%2e//evil",
      "//evil.example",
      "/\\evil.example",
      "/a/../../..//evil",
      "/oauth/authorize?next=//evil.example",
    ]
    for (const probe of probes) {
      const result = sameOriginPath(probe, APP)
      if (result === null) continue
      expect(new URL(result, APP).origin).toBe(APP)
      expect(result.startsWith("//")).toBe(false)
    }
  })

  it("compares against the injected origin rather than a hard-coded one", () => {
    expect(sameOriginPath("/claim", APP)).toBe("/claim")
    expect(sameOriginPath("/claim", "https://other.example.test")).toBe("/claim")
    // An opaque or malformed basis can never validate anything.
    expect(sameOriginPath("/claim", "not a url")).toBeNull()
  })

  it("assertSameOriginPath degrades to / instead of throwing", () => {
    expect(assertSameOriginPath("/claim", BASE)).toBe("/claim")
    expect(assertSameOriginPath("//evil.example", BASE)).toBe("/")
    expect(assertSameOriginPath("https://evil.example", BASE)).toBe("/")
  })
})

describe("preview gateway /__aa/auth?next= stays on the preview origin", () => {
  it("keeps a protocol-relative next on the preview origin", () => {
    const gateway = "https://p-abc.preview.aa.example.test/__aa/auth?code=c1&next=//evil.example/phish"
    expect(stripEphemeralPreviewAuth(gateway)).toBe("https://p-abc.preview.aa.example.test/")
  })

  it("neutralises a tab-smuggled next", () => {
    const gateway = `https://p-abc.preview.aa.example.test/__aa/auth?next=${encodeURIComponent("/\t/evil.example")}`
    expect(stripEphemeralPreviewAuth(gateway)).toBe("https://p-abc.preview.aa.example.test/")
  })

  it("still unwraps a legitimate next path", () => {
    const gateway =
      "https://p-abc.preview.aa.example.test/__aa/auth?code=c1&next=%2Fdevices%2Fdev_1%3Ftab%3Dfiles"
    expect(stripEphemeralPreviewAuth(gateway)).toBe(
      "https://p-abc.preview.aa.example.test/devices/dev_1?tab=files"
    )
  })

  it("keeps buildPreviewUrlWithPath on the preview origin", () => {
    // A synced URL can carry a normalised `//host` pathname, which used to be re-joined into another origin.
    const escaped = buildPreviewUrlWithPath("https://p-abc.preview.aa.example.test", "http://127.0.0.1:3000/..//evil")
    expect(new URL(escaped.displayUrl).origin).toBe("https://p-abc.preview.aa.example.test")
    expect(escaped.nextPath.startsWith("//")).toBe(false)

    const normal = buildPreviewUrlWithPath("https://p-abc.preview.aa.example.test", "http://127.0.0.1:3000/docs?a=1")
    expect(normal.nextPath).toBe("/docs?a=1")
    expect(normal.displayUrl).toBe("https://p-abc.preview.aa.example.test/docs?a=1")
  })
})
