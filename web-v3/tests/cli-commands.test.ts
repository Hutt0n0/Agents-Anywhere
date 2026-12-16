import { afterEach, describe, expect, it, vi } from "vitest"

import { formatCliLoginCommand, resolveCliServerOrigin } from "@/lib/cli-commands"

describe("formatCliLoginCommand", () => {
  it("omits --server only for empty values, and always passes any configured address", () => {
    expect(formatCliLoginCommand("aa-connector", null)).toBe("aa-connector login")
    expect(formatCliLoginCommand("aa-connector", "")).toBe("aa-connector login")
    expect(formatCliLoginCommand("orches", "   ")).toBe("orches login")
    expect(
      formatCliLoginCommand("aa-connector", "https://aa.example.test/api/control")
    ).toBe("aa-connector login --server https://aa.example.test")
    expect(formatCliLoginCommand("orches", "https://aa.example.test/")).toBe(
      "orches login --server https://aa.example.test"
    )
    expect(
      formatCliLoginCommand("aa-connector", "https://aa.company.local/api/control")
    ).toBe("aa-connector login --server https://aa.company.local")
    expect(
      formatCliLoginCommand("orches", "https://aa.company.local/api/control/")
    ).toBe("orches login --server https://aa.company.local")
    expect(
      formatCliLoginCommand("aa-connector", "http://localhost:8000/custom/api/")
    ).toBe("aa-connector login --server http://localhost:8000/custom/api")
  })
})

describe("resolveCliServerOrigin", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  /** Mirrors the deployment default: the app is served from one origin with the control plane behind it. */
  function stubPageOrigin(origin: string) {
    vi.stubGlobal("window", { location: { origin } })
  }

  it("keeps an absolute control URL and strips the control suffix", () => {
    expect(resolveCliServerOrigin("https://aa.example.test/api/control")).toBe("https://aa.example.test")
    expect(resolveCliServerOrigin("https://aa.example.test/api/control/")).toBe("https://aa.example.test")
    expect(resolveCliServerOrigin(" http://127.0.0.1:8080 ")).toBe("http://127.0.0.1:8080")
  })

  it("completes a same-origin deployment path with the page origin", () => {
    // Docker's default (`NEXT_PUBLIC_AA_CONTROL_URL=/api/control`) stores only a path; copying that
    // into `--server` produced an empty value and the CLI rejected it with a usage error.
    stubPageOrigin("https://web.example.test")
    expect(resolveCliServerOrigin("/api/control")).toBe("https://web.example.test")
    expect(resolveCliServerOrigin("/api/control/")).toBe("https://web.example.test")
  })

  it("falls back to the bare command when the shell origin is not http(s)", () => {
    // Packaged desktop shells serve the UI from `aa-workbench://web`, which no CLI can reach.
    stubPageOrigin("aa-workbench://web")
    expect(resolveCliServerOrigin("/api/control")).toBe("")
  })

  it("returns empty when no reachable origin exists so callers print the bare command", () => {
    expect(resolveCliServerOrigin(undefined)).toBe("")
    expect(resolveCliServerOrigin(null)).toBe("")
    expect(resolveCliServerOrigin("   ")).toBe("")
  })

  it("never produces an empty --server value", () => {
    stubPageOrigin("https://web.example.test")
    const command = formatCliLoginCommand("aa-connector", resolveCliServerOrigin("/api/control"))
    expect(command).toBe("aa-connector login --server https://web.example.test")
    expect(command.trim()).toBe(command)
    expect(command).not.toMatch(/--server\s*$/)
  })
})
