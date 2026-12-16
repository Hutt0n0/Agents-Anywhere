// Regression tests for what a sign-out leaves behind on the device.
//
// `removeAccountSession` used to delete only the session row, four sealed secrets and `assistant_keys`. The offline
// session cache, local assistant conversations, Cloud VFS entries, local model providers and pinned device-trust
// records stayed in IndexedDB (readable after the next sign-in, or by anyone with the device), and the browser-local
// composer drafts / recent files / panel layouts stayed in localStorage — drafts may hold whatever the user typed.
import "fake-indexeddb/auto"

import { beforeEach, describe, expect, it } from "vitest"

import type { StoredAccountSession } from "@/lib/storage/idb"
import { vault } from "@/lib/storage/idb"
import {
  clearDeviceLocalUiData,
  DEVICE_LOCAL_UI_STORAGE_PREFIXES,
  type RemovableStorage,
} from "@/lib/storage/account-local-data"
import type { UserView } from "@/lib/types/v3"

const ACCOUNT = "https://aa.example.test::user_1"
const OTHER_ACCOUNT = "https://aa.example.test::user_2"

function user(id: string): UserView {
  return {
    id,
    email: `${id}@example.test`,
    display_name: id,
    role: "member",
    created_at: "2026-01-01T00:00:00Z",
    plan: "free",
    entitlements: {},
    active_context: null,
  }
}

function accountSession(accountId: string, userId: string): StoredAccountSession {
  return {
    accountId,
    serverUrl: "https://aa.example.test",
    authMode: "local",
    accessToken: "access",
    refreshToken: "refresh",
    expiresAt: Date.now() + 3600_000,
    user: user(userId),
    lastUsedAt: Date.now(),
  }
}

/** Minimal localStorage stand-in (Node has none), shared with the vault through `globalThis.window`. */
function fakeStorage(initial: Record<string, string>): RemovableStorage & { snapshot(): string[] } {
  const map = new Map(Object.entries(initial))
  return {
    get length() {
      return map.size
    },
    key(index: number) {
      return [...map.keys()][index] ?? null
    },
    removeItem(key: string) {
      map.delete(key)
    },
    snapshot: () => [...map.keys()].sort(),
  }
}

const DRAFTS = {
  "aa-v3.draft.dev_1:ses_1": "my unsent secret",
  "aa-v3.draft.orches:new": "another draft",
  "aa-v3.recent-files.dev_1.ses_1": "[]",
  "aa.conversation.panel.tabs:dev_1:ses_1": "{}",
  "anywhere-ui.locale": "zh-CN",
  "aa.sidebar.width": "280",
}

function storageKeys(): string[] {
  const storage = (globalThis as unknown as { window: { localStorage: RemovableStorage & { snapshot(): string[] } } })
    .window.localStorage
  return storage.snapshot()
}

describe("clearDeviceLocalUiData", () => {
  it("removes drafts, recent files and panel layouts, and nothing else", () => {
    const storage = fakeStorage(DRAFTS)
    const removed = clearDeviceLocalUiData(storage)
    expect(removed.sort()).toEqual(
      [
        "aa-v3.draft.dev_1:ses_1",
        "aa-v3.draft.orches:new",
        "aa-v3.recent-files.dev_1.ses_1",
        "aa.conversation.panel.tabs:dev_1:ses_1",
      ].sort()
    )
    expect(storage.snapshot()).toEqual(["aa.sidebar.width", "anywhere-ui.locale"])
  })

  it("covers exactly the three documented prefixes", () => {
    expect([...DEVICE_LOCAL_UI_STORAGE_PREFIXES]).toEqual([
      "aa-v3.draft.",
      "aa-v3.recent-files.",
      "aa.conversation.panel.tabs:",
    ])
  })

  it("is a no-op without storage", () => {
    expect(clearDeviceLocalUiData(null)).toEqual([])
  })
})

describe("removeAccountSession purges the account's local vault data", () => {
  beforeEach(async () => {
    await vault.clearAllAccountSessions({ keepLocalData: true })
    const storage = fakeStorage(DRAFTS)
    ;(globalThis as unknown as { window: { localStorage: RemovableStorage } }).window = { localStorage: storage }
  })

  it("drops caches, conversations, VFS, providers, device trust and the account's local tokens", async () => {
    await vault.saveAccountSession(accountSession(ACCOUNT, "user_1"))
    await vault.saveDeviceSessionCache(ACCOUNT, "dev_1", {
      sessions: [],
      projects: [],
      devices: [],
    } as never)
    await vault.saveAssistantConversation({
      key: `${ACCOUNT}::conv_1`,
      accountId: ACCOUNT,
      id: "conv_1",
      title: "Private notes",
      updatedAt: Date.now(),
      hash: "h",
      syncedHash: null,
      encrypted: false,
      messages: [{ role: "user", text: "secret" }],
      settings: null,
    })
    await vault.saveVfsEntry({
      key: `${ACCOUNT}::/notes.md`,
      accountId: ACCOUNT,
      path: "/notes.md",
      contentBase64: "aGk=",
      sha256: "s",
      size: 2,
      updatedAt: Date.now(),
      syncedSha256: null,
      driveFileId: null,
      encrypted: false,
    })
    await vault.saveAccountProvider({
      key: `${ACCOUNT}::prov_1`,
      accountId: ACCOUNT,
      id: "prov_1",
      name: "Gateway",
      baseUrl: "https://gateway.example.test",
      apiFormat: "openai-completions",
      apiKey: "sk-secret",
      models: ["m1"],
      updatedAt: Date.now(),
      hash: "h",
      syncedHash: null,
      encrypted: false,
    })
    await vault.saveDeviceTrust(ACCOUNT, {
      device_id: "dev_1",
      device_name: "Mac",
      device_pub_key: "pk",
      require_e2ee: true,
      trust_tier: "web_browser",
      pinned_at: Date.now(),
    } as never)

    // Witness data for a second account: sign-out must be scoped, not a wipe.
    await vault.saveAccountSession(accountSession(OTHER_ACCOUNT, "user_2"))
    await vault.saveAssistantConversation({
      key: `${OTHER_ACCOUNT}::conv_2`,
      accountId: OTHER_ACCOUNT,
      id: "conv_2",
      title: "Other account",
      updatedAt: Date.now(),
      hash: "h2",
      syncedHash: null,
      encrypted: false,
      messages: [],
      settings: null,
    })

    await vault.removeAccountSession(ACCOUNT)

    expect(await vault.listAccounts()).toHaveLength(1)
    expect(await vault.getAssistantConversation(ACCOUNT, "conv_1")).toBeNull()
    expect(await vault.getVfsEntry(ACCOUNT, "/notes.md")).toBeNull()
    expect(await vault.getDeviceTrust(ACCOUNT, "dev_1")).toBeNull()
    expect(await vault.listDeviceTrusts(ACCOUNT)).toEqual([])
    expect(await vault.listAssistantConversations(ACCOUNT)).toEqual([])
    expect(await vault.listAccountProviders(ACCOUNT, true)).toEqual([])

    // The other account is untouched.
    expect(await vault.getAssistantConversation(OTHER_ACCOUNT, "conv_2")).not.toBeNull()

    // It was not the last account on this device: device-local keys are not account-scoped, so they are kept
    // (clearing them would destroy the drafts of the account that is still signed in).
    expect(storageKeys()).toContain("aa-v3.draft.dev_1:ses_1")
    expect(storageKeys()).toContain("aa.conversation.panel.tabs:dev_1:ses_1")
  })

  it("clears the device-local drafts once the last account signs out", async () => {
    await vault.saveAccountSession(accountSession(ACCOUNT, "user_1"))
    await vault.removeAccountSession(ACCOUNT)
    expect(await vault.listAccounts()).toHaveLength(0)
    expect(storageKeys()).toEqual(["aa.sidebar.width", "anywhere-ui.locale"])
  })

  it("keeps local data when the caller opts out explicitly", async () => {
    await vault.saveAccountSession(accountSession(ACCOUNT, "user_1"))
    await vault.removeAccountSession(ACCOUNT, { keepLocalData: true })
    expect(storageKeys()).toContain("aa-v3.draft.dev_1:ses_1")
  })

  it("clears every account's vault data on sign-out of all accounts", async () => {
    await vault.saveAccountSession(accountSession(ACCOUNT, "user_1"))
    await vault.saveAccountSession(accountSession(OTHER_ACCOUNT, "user_2"))
    await vault.saveAssistantConversation({
      key: `${ACCOUNT}::conv_1`,
      accountId: ACCOUNT,
      id: "conv_1",
      title: "One",
      updatedAt: Date.now(),
      hash: "h",
      syncedHash: null,
      encrypted: false,
      messages: [],
      settings: null,
    })
    await vault.saveAssistantConversation({
      key: `${OTHER_ACCOUNT}::conv_2`,
      accountId: OTHER_ACCOUNT,
      id: "conv_2",
      title: "Two",
      updatedAt: Date.now(),
      hash: "h2",
      syncedHash: null,
      encrypted: false,
      messages: [],
      settings: null,
    })

    await vault.clearAllAccountSessions()

    expect(await vault.listAccounts()).toHaveLength(0)
    expect(await vault.listAssistantConversations(ACCOUNT)).toEqual([])
    expect(await vault.listAssistantConversations(OTHER_ACCOUNT)).toEqual([])
    expect(storageKeys()).toEqual(["aa.sidebar.width", "anywhere-ui.locale"])
  })
})
