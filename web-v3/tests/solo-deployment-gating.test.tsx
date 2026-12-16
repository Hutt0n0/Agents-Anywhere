import fs from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"
import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, it } from "vitest"

import { RegisterModeSwitch } from "@/components/sign-in/register-mode-switch"
import { ShareAcceptDisabledNotice } from "@/components/share/share-accept-disabled"
import { DeviceSharePanel } from "@/components/workbench/device-share-panel"
import { DeviceSharingGate } from "@/components/workbench/device-sharing-gate"
import { shouldShowDeviceSharingTab } from "@/components/workbench/device-settings-dialog"
import { translate } from "@/lib/i18n"
import { enV3 } from "@/lib/locales/en-v3"
import { zhCNV3 } from "@/lib/locales/zh-CN-v3"
import { WorkbenchContext, type WorkbenchContextValue } from "@/lib/state/workbench-context"
import {
  isDeviceSharingEnabled,
  readServerCapabilityFlags,
  shouldOfferRegistration,
} from "@/lib/server-capabilities"
import type { AuthConfigResponse } from "@/lib/types/v3"

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")

function authConfig(overrides: Partial<AuthConfigResponse> = {}): AuthConfigResponse {
  return {
    auth_mode: "local",
    needs_bootstrap: false,
    registration_open: false,
    oauth_enabled: false,
    oauth_provider_label: null,
    oidc: null,
    server_time: "2026-12-15T00:00:00Z",
    ...overrides,
  }
}

describe("solo deployment: Device Sharing is opt-in from /auth/config", () => {
  it("treats an explicit false, a missing field and a missing config as 'sharing off'", () => {
    expect(isDeviceSharingEnabled(readServerCapabilityFlags(authConfig({ device_sharing_enabled: false })))).toBe(false)
    // Older servers predate the field: absent must hide sharing, never show it.
    expect("device_sharing_enabled" in authConfig()).toBe(false)
    expect(isDeviceSharingEnabled(readServerCapabilityFlags(authConfig()))).toBe(false)
    expect(isDeviceSharingEnabled(readServerCapabilityFlags(null))).toBe(false)
    expect(isDeviceSharingEnabled(readServerCapabilityFlags(undefined))).toBe(false)
    expect(isDeviceSharingEnabled(null)).toBe(false)
    expect(isDeviceSharingEnabled(undefined)).toBe(false)
    expect(isDeviceSharingEnabled({})).toBe(false)
    expect(isDeviceSharingEnabled({ device_sharing_enabled: null })).toBe(false)
  })

  it("only an explicit true enables sharing, and keeps the legacy value working", () => {
    expect(isDeviceSharingEnabled(readServerCapabilityFlags(authConfig({ device_sharing_enabled: true })))).toBe(true)
    expect(isDeviceSharingEnabled({ device_sharing_enabled: true })).toBe(true)
  })

  it("carries the gate end to end: gate renders nothing when off, the panel when on", () => {
    const shareTitle = translate("zh-CN", "sharing.title")
    expect(shareTitle.length).toBeGreaterThan(0)

    const panel = <span>{shareTitle}</span>
    expect(renderToStaticMarkup(<DeviceSharingGate enabled={false}>{panel}</DeviceSharingGate>)).toBe("")
    expect(
      renderToStaticMarkup(<DeviceSharingGate enabled={true}>{panel}</DeviceSharingGate>)
    ).toContain(shareTitle)
  })

  it("never mounts the real share panel when off, and mounts it unchanged when on", () => {
    // A minimal stand-in for the workbench providers: enough for the panel's own render branch
    // (effects never run during a static render, so nothing is fetched).
    const workbench = {
      activeAccount: {
        accountId: "acct_1",
        serverUrl: "https://aa.example.com",
        user: { id: "u_owner", display_name: "Owner", email: "owner@example.com" },
      },
      getFreshAccessToken: async () => "token",
    } as unknown as WorkbenchContextValue

    const renderPanel = (enabled: boolean) =>
      renderToStaticMarkup(
        <WorkbenchContext.Provider value={workbench}>
          <DeviceSharingGate enabled={enabled}>
            <DeviceSharePanel deviceId="dev_1" encrypted={false} />
          </DeviceSharingGate>
        </WorkbenchContext.Provider>
      )

    // Off: not disabled, not hidden with CSS — the panel's DOM is absent entirely.
    expect(renderPanel(false)).toBe("")

    // On: the same component renders its title and the sharing toggle (behaviour unchanged).
    const on = renderPanel(true)
    expect(on).toContain(translate("zh-CN", "sharing.title"))
    expect(on).toContain(translate("zh-CN", "sharing.toggleLabel"))
    expect(on).toContain(translate("zh-CN", "sharing.desc"))
    expect(on).not.toContain(translate("zh-CN", "sharing.signInRequired"))
  })

  it("hides the device Sharing tab for a sharing-disabled deployment, a shared device, or a signed-out user", () => {
    expect(
      shouldShowDeviceSharingTab({ isShared: false, hasActiveAccount: true, deviceSharingEnabled: true })
    ).toBe(true)
    expect(
      shouldShowDeviceSharingTab({ isShared: false, hasActiveAccount: true, deviceSharingEnabled: false })
    ).toBe(false)
    expect(
      shouldShowDeviceSharingTab({ isShared: true, hasActiveAccount: true, deviceSharingEnabled: true })
    ).toBe(false)
    expect(
      shouldShowDeviceSharingTab({ isShared: false, hasActiveAccount: false, deviceSharingEnabled: true })
    ).toBe(false)
  })

  it("wires the switch into the settings dialog and keeps the share panel code in place", () => {
    const src = fs.readFileSync(path.join(ROOT, "components/workbench/device-settings-dialog.tsx"), "utf8")
    // Entry point (tab) is driven by the server flag...
    expect(src).toContain("deviceSharingEnabled")
    expect(src).toContain("shouldShowDeviceSharingTab({")
    // ...and the panel itself is gated, not deleted: the component and its import stay.
    expect(src).toContain('import { DeviceSharePanel } from "@/components/workbench/device-share-panel"')
    expect(src).toContain("DeviceSharingGate enabled={deviceSharingEnabled}")

    const panelSrc = fs.readFileSync(path.join(ROOT, "components/workbench/device-share-panel.tsx"), "utf8")
    expect(panelSrc).toContain("export function DeviceSharePanel(")
    expect(panelSrc).toContain("sharing.toggleLabel")
  })

  it("keeps every sharing.* translation key in both locales (taken down, not deleted)", () => {
    const sharingKeys = Object.keys(enV3).filter((key) => key.startsWith("sharing."))
    expect(sharingKeys.length).toBeGreaterThanOrEqual(50)
    for (const key of sharingKeys) {
      expect(typeof zhCNV3[key as keyof typeof zhCNV3]).toBe("string")
      expect(zhCNV3[key as keyof typeof zhCNV3].length).toBeGreaterThan(0)
    }
  })
})

describe("solo deployment: /share/accept invite page when sharing is off", () => {
  it("renders a plain explanation with a way back instead of crashing or going blank", () => {
    const html = renderToStaticMarkup(<ShareAcceptDisabledNotice onBack={() => undefined} />)
    expect(html).toContain('data-slot="share-accept-disabled"')
    expect(html).toContain(translate("zh-CN", "sharing.disabledTitle"))
    expect(html).toContain(translate("zh-CN", "sharing.disabledDesc"))
    expect(html).toContain(translate("zh-CN", "sharing.acceptBackHome"))
    expect(html).toContain("<button")
    expect(html).not.toContain("undefined")
  })

  it("gates the page on the server switch before previewing or accepting an invite", () => {
    const src = fs.readFileSync(path.join(ROOT, "app/share/accept/page.tsx"), "utf8")
    expect(src).toContain("useServerCapabilities")
    expect(src).toContain("ShareAcceptDisabledNotice")
    // The explanation replaces the flow while the preview request is skipped entirely.
    expect(src).toContain("if (capabilitiesLoaded && !deviceSharingEnabled) return")
    expect(src).toMatch(/capabilitiesLoaded && !deviceSharingEnabled[\s\S]{0,400}ShareAcceptDisabledNotice/)
  })

  it("lands a ?section=sharing deep link on General instead of a blank panel when sharing is off", () => {
    // The devices page still parses the query string…
    const page = fs.readFileSync(path.join(ROOT, "app/(workbench)/devices/[deviceId]/page.tsx"), "utf8")
    expect(page).toContain('normalized === "sharing"')

    // …but the dialog only keeps "sharing" among its sections when the deployment allows it, and an
    // unknown section falls back to the first (General) in both the dialog and its split shell.
    const dialog = fs.readFileSync(path.join(ROOT, "components/workbench/device-settings-dialog.tsx"), "utf8")
    expect(dialog).toContain("(sections.find((s) => s.id === section) ?? sections[0]).id")
    expect(dialog).toContain("...(showSharingTab")

    const split = fs.readFileSync(path.join(ROOT, "components/workbench/split-dialog.tsx"), "utf8")
    expect(split).toContain("sections.find((s) => s.id === section) ?? sections[0]")
  })
})

describe("solo deployment: registration entry points", () => {
  it("offers sign-up only when the server reports registration open", () => {
    expect(shouldOfferRegistration({ registration_open: false })).toBe(false)
    expect(shouldOfferRegistration({ registration_open: true })).toBe(true)
    expect(shouldOfferRegistration({ registration_open: undefined })).toBe(false)
    expect(shouldOfferRegistration(null)).toBe(false)
    // Bootstrap drives the register form itself; the switch is not offered there (unchanged behaviour).
    expect(shouldOfferRegistration({ registration_open: true, needs_bootstrap: true })).toBe(false)
  })

  it("renders no registration entry on the sign-in form when registration is closed", () => {
    const closed = renderToStaticMarkup(
      <RegisterModeSwitch config={{ registration_open: false }} mode="login" onChange={() => undefined} />
    )
    expect(closed).toBe("")

    const legacy = renderToStaticMarkup(<RegisterModeSwitch config={null} mode="login" onChange={() => undefined} />)
    expect(legacy).toBe("")

    const open = renderToStaticMarkup(
      <RegisterModeSwitch config={{ registration_open: true }} mode="login" onChange={() => undefined} />
    )
    expect(open).toContain('data-slot="register-mode-switch"')
    expect(open).toContain(translate("zh-CN", "signIn.switchToRegister"))
  })

  it("routes every sign-in surface (page, dialog, onboarding) through the guarded switch", () => {
    const flow = fs.readFileSync(path.join(ROOT, "components/sign-in/sign-in-flow.tsx"), "utf8")
    expect(flow).toContain("<RegisterModeSwitch config={config} mode={mode} onChange={setMode} />")
    // The inline, always-visible register link is gone from the flow itself.
    expect(flow).not.toContain("signIn.switchToRegister")
    expect(flow).toContain('import { RegisterModeSwitch } from "@/components/sign-in/register-mode-switch"')
  })

  it("withdraws member-management entries in the admin console but keeps the member list readable", () => {
    const src = fs.readFileSync(path.join(ROOT, "app/(workbench)/admin/users/page.tsx"), "utf8")
    expect(src).toContain("registrationClosed")
    // Entry points hidden...
    expect(src).toContain("{!registrationClosed && (")
    expect(src).toContain('data-slot="admin-users-registration-closed"')
    expect(src).toContain("registrationClosed\n                ? null\n                : {")
    // ...while the admin user APIs stay untouched and remain callable from the page.
    expect(src).toContain("createAdminUser(activeAccount.serverUrl")
    expect(src).toContain("updateAdminUser(activeAccount.serverUrl")
    // Member list itself stays: the table and its read-only columns are unchanged.
    expect(src).toContain("<DataTable")
    expect(src).toContain('header: t("admin.users.colUser")')
    expect(src).toContain('header: t("admin.users.colRole")')
  })
})
