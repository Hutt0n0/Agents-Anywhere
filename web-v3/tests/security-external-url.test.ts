// Regression tests for protocol allowlisting on URLs that come from outside this app: an Agent's `open_url`
// interaction action, a paired device's preview URL, announcement links. `shell.openExternal` hands the string to
// the operating system, so `javascript:`, `file:` or a custom scheme there can start a local handler.
import { describe, expect, it, vi } from "vitest"

import { openExternalUrl } from "@/lib/platform/desktop"
import {
  isSafeAgentUrl,
  isSafeExternalUrl,
  isSafePreviewUrl,
  safeAgentUrl,
  safeExternalUrl,
} from "@/lib/platform/safe-url"
import { resolvePreviewOpenUrl } from "@/lib/workbench/preview-auth"

describe("shared external-URL allowlist", () => {
  it("allows documents and mail, nothing else", () => {
    expect(isSafeExternalUrl("https://example.com/a")).toBe(true)
    expect(isSafeExternalUrl("http://127.0.0.1:3000")).toBe(true)
    expect(isSafeExternalUrl("mailto:hi@example.com")).toBe(true)
    expect(isSafeExternalUrl("javascript:alert(1)")).toBe(false)
    expect(isSafeExternalUrl("file:///etc/passwd")).toBe(false)
    expect(isSafeExternalUrl("data:text/html,<script>alert(1)</script>")).toBe(false)
    expect(isSafeExternalUrl("aa-pair://v1/abc")).toBe(false)
    expect(isSafeExternalUrl("  ")).toBe(false)
    expect(isSafeExternalUrl(undefined)).toBe(false)
    expect(safeExternalUrl("javascript:alert(1)")).toBeNull()
  })

  it("restricts Agent-authored open_url actions to https", () => {
    expect(isSafeAgentUrl("https://example.com/docs")).toBe(true)
    expect(isSafeAgentUrl("http://example.com/docs")).toBe(false)
    expect(isSafeAgentUrl("javascript:alert(1)")).toBe(false)
    expect(isSafeAgentUrl("mailto:hi@example.com")).toBe(false)
    expect(safeAgentUrl("http://example.com")).toBeNull()
  })

  it("restricts preview URLs to http(s) web pages", () => {
    expect(isSafePreviewUrl("https://p-abc.preview.example.test")).toBe(true)
    expect(isSafePreviewUrl("http://127.0.0.1:3000")).toBe(true)
    expect(isSafePreviewUrl("javascript:alert(1)")).toBe(false)
    expect(isSafePreviewUrl("file:///tmp/x.html")).toBe(false)
  })
})

describe("openExternalUrl refuses unsafe protocols before touching the host", () => {
  it("returns false for a non-document URL and never reaches Electron/browser", () => {
    // No `window` in this test environment: reaching `window.open` would throw, so `false` proves the early return.
    expect(openExternalUrl("javascript:alert(1)")).toBe(false)
    expect(openExternalUrl("file:///etc/passwd")).toBe(false)
    expect(openExternalUrl("aa-pair://v1/abc")).toBe(false)
    expect(openExternalUrl("")).toBe(false)
  })
})

describe("resolvePreviewOpenUrl refuses a device-supplied non-web URL", () => {
  it("rejects a javascript: preview URL from a paired device", async () => {
    await expect(
      resolvePreviewOpenUrl({
        preview: { preview_id: "pv_x", url: "javascript:alert(1)", visibility: "public" },
        serverUrl: "https://aa.example.test/api/control",
        getFreshAccessToken: async () => "tok",
      })
    ).rejects.toThrow(/unsafe preview URL/)
  })

  it("rejects a gateway redirect that is not an http(s) URL", async () => {
    await expect(
      resolvePreviewOpenUrl({
        preview: {
          preview_id: "pv_x",
          url: "https://p-abc.preview.example.test",
          visibility: "private",
        },
        serverUrl: "https://aa.example.test/api/control",
        getFreshAccessToken: async () => "tok",
        issueAuthCode: vi.fn(async () => ({ code: "abc", redirect_url: "file:///etc/passwd", expires_in: 60 })),
      })
    ).rejects.toThrow(/unsafe preview URL/)
  })

  it("still opens a legitimate preview", async () => {
    await expect(
      resolvePreviewOpenUrl({
        preview: { preview_id: "pv_ok", url: "https://p-ok.preview.example.test", visibility: "public" },
        serverUrl: "https://aa.example.test/api/control",
        getFreshAccessToken: async () => "tok",
      })
    ).resolves.toBe("https://p-ok.preview.example.test")
  })
})

describe("approval dock and announcement links go through the shared rule", () => {
  it("keeps the Agent action path https-only", () => {
    // `ApprovalDock` opens `open_url` action URLs through `safeAgentUrl` then `openExternalUrl`.
    const agentUrl = "http://attacker.example/phish"
    expect(safeAgentUrl(agentUrl)).toBeNull()
    expect(safeAgentUrl("https://example.com/plan")).toBe("https://example.com/plan")
  })
})
