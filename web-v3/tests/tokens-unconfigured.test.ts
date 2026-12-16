import fs from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"
import { describe, expect, it } from "vitest"

import { ControlApiError } from "@/lib/api/control-http"
import {
  isTokensConfigured,
  isTokensNotConfiguredError,
  resolveAvailableTokensSites,
  resolveTokensConnectAvailability,
  TOKENS_NOT_CONFIGURED_ERROR_CODE,
  TOKENS_SITES,
  TokensAuthError,
  type TokensConnectAvailability,
} from "@/lib/assistant/tokens"
import type { AssistantTokensView } from "@/lib/types/v3"

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")

/** Self-hosted fixture origin (no official Tokens Anywhere site is baked into the app). */
const TOKENS_TEST_SITE = "https://tokens.aa.example.test"

const CONFIGURED_STATUS: AssistantTokensView = {
  configured: true,
  connected: false,
  key: null,
  prefix: null,
  connected_at: null,
  refreshed_at: null,
  kept: null,
  hint: null,
  tokens_url: TOKENS_TEST_SITE,
  client_id: "aa-web",
  available_sites: [TOKENS_TEST_SITE],
}

/** What server-v3 returns when AA_CONTROL_TOKENS_URL / AA_CONTROL_TOKENS_CLIENT_ID are unset. */
const UNCONFIGURED_STATUS: AssistantTokensView = {
  ...CONFIGURED_STATUS,
  configured: false,
  tokens_url: "",
  client_id: "",
  available_sites: [],
  hint: "Set AA_CONTROL_TOKENS_URL and AA_CONTROL_TOKENS_CLIENT_ID to enable Tokens Anywhere.",
}

function availabilityOf(status: AssistantTokensView | null): TokensConnectAvailability {
  return resolveTokensConnectAvailability(status, false)
}

describe("Tokens Anywhere is never assumed to exist", () => {
  it("ships no built-in site and treats older servers as configured", () => {
    expect(TOKENS_SITES).toEqual({ cn: "", com: "" })
    expect(isTokensConfigured(null)).toBe(true)
    expect(isTokensConfigured({ configured: true })).toBe(true)
    // Control planes that predate the field keep working exactly as before.
    expect(isTokensConfigured({} as { configured: boolean })).toBe(true)
    expect(isTokensConfigured({ configured: false })).toBe(false)
  })

  it("hides every connect entry point and surfaces the server hint when unconfigured", () => {
    expect(resolveAvailableTokensSites(UNCONFIGURED_STATUS)).toEqual([])

    const web = availabilityOf(UNCONFIGURED_STATUS)
    expect(web).toEqual({
      configured: false,
      sites: [],
      canConnect: false,
      hint: "Set AA_CONTROL_TOKENS_URL and AA_CONTROL_TOKENS_CLIENT_ID to enable Tokens Anywhere.",
    })
    // The deployment opted out, so even the desktop device flow waits for explicit configuration.
    expect(resolveTokensConnectAvailability(UNCONFIGURED_STATUS, true).canConnect).toBe(false)
  })

  it("offers the deployment's own site once it is configured", () => {
    const web = availabilityOf(CONFIGURED_STATUS)
    expect(web.configured).toBe(true)
    expect(web.sites).toEqual([TOKENS_TEST_SITE])
    expect(web.hint).toBe("")
    expect(web.canConnect).toBe(true)
    // Desktop reaches the site through the RFC 8628 device flow, so it needs no client id.
    expect(resolveTokensConnectAvailability(CONFIGURED_STATUS, true).canConnect).toBe(true)
    // Without a site and without the device flow there is nothing to connect to.
    expect(availabilityOf({ ...CONFIGURED_STATUS, client_id: "" }).canConnect).toBe(false)
    expect(availabilityOf(null).canConnect).toBe(false)
  })

  it("recognizes only the 503 tokens_not_configured answer of the control plane", () => {
    const notConfigured = new ControlApiError(
      503,
      TOKENS_NOT_CONFIGURED_ERROR_CODE,
      "Tokens Anywhere is not configured"
    )
    expect(TOKENS_NOT_CONFIGURED_ERROR_CODE).toBe("tokens_not_configured")
    expect(isTokensNotConfiguredError(notConfigured)).toBe(true)

    // Nothing else may be mistaken for "the server is unconfigured".
    expect(isTokensNotConfiguredError(new ControlApiError(500, "internal_error", "boom"))).toBe(false)
    expect(isTokensNotConfiguredError(new ControlApiError(503, "unavailable", "later"))).toBe(false)
    expect(isTokensNotConfiguredError(new TokensAuthError("revoked", 401))).toBe(false)
    expect(isTokensNotConfiguredError(new Error("Failed to fetch"))).toBe(false)
    expect(isTokensNotConfiguredError(null)).toBe(false)
  })
})

describe("Tokens Anywhere entry points follow the deployment configuration", () => {
  function readSource(relativePath: string): string {
    return fs.readFileSync(path.join(ROOT, relativePath), "utf8")
  }

  it("gates the connect dialog, settings and Orches entries on the shared availability helper", () => {
    const dialog = readSource("components/orches/tokens-connect-controls.tsx")
    expect(dialog).toContain("resolveTokensConnectAvailability")
    expect(dialog).toContain("isTokensNotConfiguredError")
    expect(dialog).toContain("!configured")
    // No hard-coded host may come back as a fallback entry point.
    expect(dialog).not.toContain("TOKENS_SITES")
    expect(dialog).not.toMatch(/tokens-anywhere\.(cn|com)/)

    const settings = readSource("components/workbench/account-providers-settings.tsx")
    expect(settings).toContain("resolveTokensConnectAvailability")
    expect(settings).toContain("canConnectTokens = tokensAvailability.canConnect")
    expect(settings).toContain("tokensUnconfigured")
    expect(settings).toContain("isTokensNotConfiguredError")

    const orches = readSource("components/orches/orches-workspace.tsx")
    expect(orches).toContain("resolveTokensConnectAvailability")
    expect(orches).toContain("canConnectTokens = tokensAvailability.canConnect")
    expect(orches).toContain("tokensUnconfigured")
    expect(orches).toContain("isTokensNotConfiguredError")
  })

  it("turns the 503 into a clear message instead of a generic failure", () => {
    for (const file of [
      "app/oauth/tokens/callback/page.tsx",
      "components/workbench/model-profile-editor.tsx",
    ]) {
      const src = readSource(file)
      expect(src, file).toContain("isTokensNotConfiguredError")
      expect(src, file).toContain('t("assistant.tokensNotConfigured")')
    }
  })

  it("keeps the contract field required, matching the control-plane schema", () => {
    const types = readSource("lib/types/v3.ts")
    const start = types.indexOf("export interface AssistantTokensView")
    expect(start).toBeGreaterThan(-1)
    // The interface closes at the first line that starts with a brace.
    const view = types.slice(start, types.indexOf("\n}", start))
    expect(view).toContain("configured: boolean")
    expect(view).not.toContain("configured?: boolean")
  })
})
