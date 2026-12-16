// Regression tests for the two configuration-level fixes: the HTML preview sandbox policy and the response
// security headers.
//
// P2-7: `allow-popups-to-escape-sandbox` let a previewed HTML file open a real popup that left the opaque origin
// behind. The token is gone; `allow-popups` stays, so a popup still opens but stays sandboxed.
//
// P3-8: the deployment sent only `frame-ancestors 'none'`. The policy now also pins `object-src 'none'`,
// `base-uri 'none'` and `form-action 'self'`, which cannot break this app, while the fetch/script directives stay
// permissive on purpose (remote control planes, preview origins, QuickJS WASM).
import { describe, expect, it } from "vitest"

import {
  HTML_PREVIEW_SANDBOX_SCRIPTS,
  HTML_PREVIEW_SANDBOX_STATIC,
} from "@/components/workbench/media-file-viewers"
import nextConfig, { CONTENT_SECURITY_POLICY, SECURITY_RESPONSE_HEADERS } from "../next.config"

describe("HTML preview sandbox", () => {
  it("does not let a popup escape the sandbox", () => {
    expect(HTML_PREVIEW_SANDBOX_SCRIPTS).not.toContain("allow-popups-to-escape-sandbox")
  })

  it("keeps the isolation it always had", () => {
    expect(HTML_PREVIEW_SANDBOX_SCRIPTS).toContain("allow-scripts")
    expect(HTML_PREVIEW_SANDBOX_SCRIPTS).not.toContain("allow-same-origin")
    expect(HTML_PREVIEW_SANDBOX_SCRIPTS).not.toContain("allow-top-navigation")
    expect(HTML_PREVIEW_SANDBOX_SCRIPTS).not.toContain("allow-modals")
    expect(HTML_PREVIEW_SANDBOX_STATIC).toBe("")
  })

  it("still allows a popup, just a sandboxed one", () => {
    expect(HTML_PREVIEW_SANDBOX_SCRIPTS.split(" ")).toContain("allow-popups")
    expect(HTML_PREVIEW_SANDBOX_SCRIPTS.split(" ")).toContain("allow-forms")
  })
})

describe("response security headers", () => {
  it("keeps the directives that were already there", () => {
    expect(CONTENT_SECURITY_POLICY).toContain("frame-ancestors 'none'")
    const keys = SECURITY_RESPONSE_HEADERS.map((header) => header.key)
    expect(keys).toContain("X-Content-Type-Options")
    expect(keys).toContain("Referrer-Policy")
    expect(keys).toContain("X-Frame-Options")
  })

  it("closes plugin, base-uri and form-action injection", () => {
    expect(CONTENT_SECURITY_POLICY).toContain("object-src 'none'")
    expect(CONTENT_SECURITY_POLICY).toContain("base-uri 'none'")
    expect(CONTENT_SECURITY_POLICY).toContain("form-action 'self'")
    expect(CONTENT_SECURITY_POLICY).toContain("default-src 'self'")
  })

  it("keeps the QuickJS sandbox and remote control planes working", () => {
    // `js_run` evaluates WASM in a worker; Next.js injects inline bootstrap scripts.
    expect(CONTENT_SECURITY_POLICY).toContain("'wasm-unsafe-eval'")
    expect(CONTENT_SECURITY_POLICY).toContain("worker-src 'self' blob:")
    expect(CONTENT_SECURITY_POLICY).toContain("connect-src 'self' http: https: ws: wss:")
  })

  it("is served on every route by the standalone build", async () => {
    expect(typeof nextConfig.headers).toBe("function")
    const rules = await nextConfig.headers!()
    expect(rules).toHaveLength(1)
    expect(rules[0].source).toBe("/:path*")
    const headers = new Map(rules[0].headers.map((entry) => [entry.key, entry.value]))
    expect(headers.get("Content-Security-Policy")).toBe(CONTENT_SECURITY_POLICY)
    expect(headers.get("Content-Security-Policy")).toContain("frame-ancestors 'none'")
    expect(headers.get("X-Frame-Options")).toBe("DENY")
    expect(headers.get("X-Content-Type-Options")).toBe("nosniff")
    expect(headers.get("Referrer-Policy")).toBe("strict-origin-when-cross-origin")
  })
})
