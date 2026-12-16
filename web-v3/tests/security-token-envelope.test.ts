// M8 regression tests: browser vault secrets must never reach IndexedDB as plaintext.
//
// Before this change `sealSecret()` (`lib/platform/desktop.ts`) was the identity function in a browser, so an
// access/refresh token, the browser-local X25519 private key or a provider API key was written verbatim to the
// `aa-v3-vault` object stores. They are now sealed with a per-profile AES-GCM key that only ever exists as a
// non-extractable `CryptoKey` object in IndexedDB (`lib/platform/secret-envelope.ts`).
//
// This is defence in depth for the data at rest (someone who copies the browser profile directory, or the next person
// on a shared machine), NOT protection against script running in this origin: an XSS payload can call `openSecret`
// exactly like the app does.
import "fake-indexeddb/auto"

import { afterEach, beforeEach, describe, expect, it, type MockInstance, vi } from "vitest"

import { openSecret, sealSecret } from "@/lib/platform/desktop"
import {
  EnvelopeCipher,
  EnvelopeDecryptError,
  IndexedDbEnvelopeKeyStore,
  isSealedSecret,
  MemoryEnvelopeKeyStore,
  _resetSecretEnvelopeForTests,
} from "@/lib/platform/secret-envelope"
import { vault, type StoredAccountSession } from "@/lib/storage/idb"
import type { UserView } from "@/lib/types/v3"

const ACCOUNT = "https://aa.example.test::user_1"
const ACCESS_SECRET = `account.${ACCOUNT}.access_token`
const REFRESH_SECRET = `account.${ACCOUNT}.refresh_token`
const ACCESS_TOKEN = "aart_live_access_token_1"
const REFRESH_TOKEN = "eyJhbGciOiJSUzI1NiJ9.refresh.payload.signature"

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

function accountSession(overrides: Partial<StoredAccountSession> = {}): StoredAccountSession {
  return {
    accountId: ACCOUNT,
    serverUrl: "https://aa.example.test",
    authMode: "local",
    accessToken: ACCESS_TOKEN,
    refreshToken: REFRESH_TOKEN,
    expiresAt: Date.now() + 3_600_000,
    user: user("user_1"),
    lastUsedAt: Date.now(),
    ...overrides,
  }
}

function openRawDb(name: string): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = globalThis.indexedDB.open(name)
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error ?? new Error(`open failed: ${name}`))
  })
}

/** Read the row exactly as it sits in IndexedDB, bypassing the vault's seal/open layer. */
async function readRawAccountRow(accountId: string): Promise<StoredAccountSession | null> {
  const db = await openRawDb("aa-v3-vault")
  try {
    return await new Promise<StoredAccountSession | null>((resolve, reject) => {
      const tx = db.transaction("account_sessions", "readonly")
      const req = tx.objectStore("account_sessions").get(accountId)
      req.onsuccess = () => resolve((req.result as StoredAccountSession | undefined) ?? null)
      req.onerror = () => reject(req.error ?? new Error("read failed"))
    })
  } finally {
    db.close()
  }
}

async function writeRawAccountRow(row: StoredAccountSession): Promise<void> {
  const db = await openRawDb("aa-v3-vault")
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction("account_sessions", "readwrite")
      tx.objectStore("account_sessions").put(row, row.accountId)
      tx.oncomplete = () => resolve()
      tx.onerror = () => reject(tx.error ?? new Error("write failed"))
    })
  } finally {
    db.close()
  }
}

/** The persisted profile key, read straight out of its own object store. */
async function readEnvelopeKey(): Promise<CryptoKey | null> {
  const db = await openRawDb("aa-v3-envelope")
  try {
    return await new Promise<CryptoKey | null>((resolve, reject) => {
      const tx = db.transaction("keys", "readonly")
      const req = tx.objectStore("keys").get("master.v1")
      req.onsuccess = () => resolve((req.result as CryptoKey | undefined) ?? null)
      req.onerror = () => reject(req.error ?? new Error("key read failed"))
    })
  } finally {
    db.close()
  }
}

/** Remove `crypto.subtle` the way an insecure (plain-HTTP) origin does. */
function stubInsecureContext(): void {
  vi.stubGlobal("crypto", {
    getRandomValues: <T>(array: T): T => array,
  })
}

let warnSpy: MockInstance

beforeEach(async () => {
  warnSpy = vi.spyOn(console, "warn").mockImplementation(() => undefined)
  await vault.clearAll().catch(() => undefined)
  await vault._resetForTests()
  await _resetSecretEnvelopeForTests()
  warnSpy.mockClear()
})

afterEach(async () => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
  await vault._resetForTests()
  await _resetSecretEnvelopeForTests()
})

describe("browser vault secrets are envelope-encrypted at rest (M8)", () => {
  it("seals a token so the stored string is neither the plaintext nor recognisable as a token", async () => {
    const sealedAccess = await sealSecret(ACCESS_SECRET, ACCESS_TOKEN)
    const sealedRefresh = await sealSecret(REFRESH_SECRET, REFRESH_TOKEN)

    expect(sealedAccess).toBeTypeOf("string")
    expect(sealedAccess).not.toBe(ACCESS_TOKEN)
    expect(sealedAccess).not.toContain(ACCESS_TOKEN)
    expect(sealedAccess).not.toContain("aart_")
    expect(sealedRefresh).not.toContain("eyJ")
    expect(isSealedSecret(sealedAccess)).toBe(true)
    expect(isSealedSecret(sealedRefresh)).toBe(true)
    // Fresh IV per value: sealing the same token twice yields different ciphertext.
    expect(await sealSecret(ACCESS_SECRET, ACCESS_TOKEN)).not.toBe(sealedAccess)

    // Round-trip.
    expect(await openSecret(ACCESS_SECRET, sealedAccess)).toBe(ACCESS_TOKEN)
    expect(await openSecret(REFRESH_SECRET, sealedRefresh)).toBe(REFRESH_TOKEN)
    expect(warnSpy).not.toHaveBeenCalled()
  })

  it("leaves other values untouched (empty / null still short-circuit as before)", async () => {
    expect(await sealSecret("k", "")).toBe("")
    expect(await sealSecret("k", null)).toBeNull()
    expect(await sealSecret("k", undefined)).toBeNull()
    expect(await openSecret("k", null)).toBeNull()
    expect(await openSecret("k", "")).toBe("")
  })

  it("stores only ciphertext in the account_sessions row while the API still returns the tokens", async () => {
    await vault.saveAccountSession(accountSession())

    const raw = await readRawAccountRow(ACCOUNT)
    expect(raw).not.toBeNull()
    expect(isSealedSecret(raw!.accessToken)).toBe(true)
    expect(isSealedSecret(raw!.refreshToken)).toBe(true)
    // Nothing in the persisted row (any field) exposes the tokens.
    const rawJson = JSON.stringify(raw)
    expect(rawJson).not.toContain(ACCESS_TOKEN)
    expect(rawJson).not.toContain(REFRESH_TOKEN)
    expect(rawJson).not.toContain("aart_")
    expect(rawJson).not.toContain("eyJ")

    const [account] = await vault.listAccounts()
    expect(account?.accessToken).toBe(ACCESS_TOKEN)
    expect(account?.refreshToken).toBe(REFRESH_TOKEN)
  })

  it("keeps the profile key non-extractable and unusable outside this browser profile", async () => {
    await vault.saveAccountSession(accountSession())

    const key = await readEnvelopeKey()
    expect(key).not.toBeNull()
    expect(key!.constructor.name).toBe("CryptoKey")
    expect(key!.type).toBe("secret")
    expect(key!.algorithm).toMatchObject({ name: "AES-GCM", length: 256 })
    expect(key!.usages.sort()).toEqual(["decrypt", "encrypt"])
    // The whole point: the key cannot be exported, so a copied IndexedDB cannot be unwrapped in another program.
    expect(key!.extractable).toBe(false)
    await expect(globalThis.crypto.subtle.exportKey("raw", key!)).rejects.toBeTruthy()
  })

  it("reads legacy plaintext rows and re-seals them transparently on first read", async () => {
    // Simulate a vault written by the previous build: no WebCrypto, so `saveAccountSession` stored the plaintext.
    stubInsecureContext()
    await vault.saveAccountSession(accountSession())
    vi.unstubAllGlobals()

    const before = await readRawAccountRow(ACCOUNT)
    expect(before!.accessToken).toBe(ACCESS_TOKEN)
    expect(before!.refreshToken).toBe(REFRESH_TOKEN)

    const [account] = await vault.listAccounts()
    expect(account?.accessToken).toBe(ACCESS_TOKEN)
    expect(account?.refreshToken).toBe(REFRESH_TOKEN)

    // Transparent migration: the row is now ciphertext, and later reads still return the tokens.
    const after = await readRawAccountRow(ACCOUNT)
    expect(isSealedSecret(after!.accessToken)).toBe(true)
    expect(isSealedSecret(after!.refreshToken)).toBe(true)
    expect(JSON.stringify(after)).not.toContain(ACCESS_TOKEN)
    expect(JSON.stringify(after)).not.toContain(REFRESH_TOKEN)
    const [again] = await vault.listAccounts()
    expect(again?.accessToken).toBe(ACCESS_TOKEN)
    expect(again?.refreshToken).toBe(REFRESH_TOKEN)
  })

  it("cannot decrypt ciphertext written under another profile's key", async () => {
    const profileA = new EnvelopeCipher({ keyStore: new MemoryEnvelopeKeyStore() })
    const profileB = new EnvelopeCipher({ keyStore: new MemoryEnvelopeKeyStore() })

    const sealed = await profileA.seal(ACCESS_SECRET, ACCESS_TOKEN)
    expect(await profileA.open(ACCESS_SECRET, sealed)).toBe(ACCESS_TOKEN)
    await expect(profileB.open(ACCESS_SECRET, sealed)).rejects.toBeInstanceOf(EnvelopeDecryptError)

    // The row name is authenticated too, so a ciphertext cannot be replayed under a different secret.
    await expect(profileA.open(REFRESH_SECRET, sealed)).rejects.toBeInstanceOf(EnvelopeDecryptError)
  })

  it("reuses the persisted profile key after a reload instead of re-keying", async () => {
    const sealed = await sealSecret(ACCESS_SECRET, ACCESS_TOKEN)

    // Simulate a page reload: every in-memory handle is dropped, IndexedDB stays.
    await _resetSecretEnvelopeForTests()

    expect(await openSecret(ACCESS_SECRET, sealed)).toBe(ACCESS_TOKEN)
    // A fresh cipher over the same profile reads the same key back out of the store.
    const reloaded = new EnvelopeCipher({ keyStore: new IndexedDbEnvelopeKeyStore() })
    expect(await reloaded.open(ACCESS_SECRET, sealed!)).toBe(ACCESS_TOKEN)
    expect(await readEnvelopeKey()).not.toBeNull()
  })

  it("converges two tabs opening a fresh profile on one profile key", async () => {
    const tabA = new EnvelopeCipher({ keyStore: new IndexedDbEnvelopeKeyStore() })
    const tabB = new EnvelopeCipher({ keyStore: new IndexedDbEnvelopeKeyStore() })

    const [sealedA, sealedB] = await Promise.all([
      tabA.seal(ACCESS_SECRET, "aart_tab_a"),
      tabB.seal(REFRESH_SECRET, "eyJ_tab_b"),
    ])

    // Whichever tab stored its key first wins; the other must read it back, or it would invalidate the first tab's
    // tokens and sign the user out on the next read.
    const reader = new EnvelopeCipher({ keyStore: new IndexedDbEnvelopeKeyStore() })
    expect(await reader.open(ACCESS_SECRET, sealedA)).toBe("aart_tab_a")
    expect(await reader.open(REFRESH_SECRET, sealedB)).toBe("eyJ_tab_b")
  })

  it("falls back to plaintext with a single warning when crypto.subtle is unavailable", async () => {
    stubInsecureContext()

    // Sign-in must keep working: no throw, the old behaviour, and the warning is logged once, not per token.
    await expect(sealSecret(ACCESS_SECRET, ACCESS_TOKEN)).resolves.toBe(ACCESS_TOKEN)
    await expect(sealSecret(REFRESH_SECRET, REFRESH_TOKEN)).resolves.toBe(REFRESH_TOKEN)
    await expect(vault.saveAccountSession(accountSession())).resolves.toBeUndefined()
    expect(warnSpy).toHaveBeenCalledTimes(1)
    expect(String(warnSpy.mock.calls[0]?.[0])).toContain("WebCrypto")

    // Plaintext data stays readable, and the vault API works as it did before the change.
    expect(await openSecret(ACCESS_SECRET, ACCESS_TOKEN)).toBe(ACCESS_TOKEN)
    const [account] = await vault.listAccounts()
    expect(account?.accessToken).toBe(ACCESS_TOKEN)
  })

  it("leaves the Desktop keychain path untouched (reads never re-seal)", async () => {
    const keychain = new Map<string, string>()
    let keychainWrites = 0
    ;(globalThis as { window?: unknown }).window = {
      aaDesktop: {
        version: "test",
        platform: "darwin",
        secureStore: {
          available: async () => true,
          get: async (key: string) => keychain.get(key) ?? null,
          set: async (key: string, value: string) => {
            keychainWrites += 1
            keychain.set(key, value)
          },
          delete: async (key: string) => void keychain.delete(key),
        },
      },
    }
    try {
      await vault.saveAccountSession(accountSession())
      // Two writes: access + refresh token into the OS keychain.
      expect(keychainWrites).toBe(2)
      expect(keychain.get(ACCESS_SECRET)).toBe(ACCESS_TOKEN)

      const [account] = await vault.listAccounts()
      expect(account?.accessToken).toBe(ACCESS_TOKEN)
      expect(account?.refreshToken).toBe(REFRESH_TOKEN)
      // Reading back must not touch the keychain again (a write there can prompt the user on macOS).
      expect(keychainWrites).toBe(2)

      // And the row keeps the Desktop placeholder, not browser ciphertext.
      const raw = await readRawAccountRow(ACCOUNT)
      expect(raw!.accessToken).toBe("@aa-desktop-keychain")
      expect(isSealedSecret(raw!.accessToken)).toBe(false)
    } finally {
      delete (globalThis as { window?: unknown }).window
    }
  })

  it("resolves unreadable ciphertext to null and drops it instead of failing on every read", async () => {
    await vault.saveAccountSession(accountSession())
    const row = (await readRawAccountRow(ACCOUNT))!

    // Row copied from another profile (or corrupted): valid envelope shape, wrong key.
    const foreign = await new EnvelopeCipher({ keyStore: new MemoryEnvelopeKeyStore() }).seal(
      ACCESS_SECRET,
      ACCESS_TOKEN
    )
    await writeRawAccountRow({ ...row, accessToken: foreign })

    // Never throws at the caller (`openSecret` also never leaves a rejected promise in the vault path).
    await expect(openSecret(ACCESS_SECRET, foreign)).resolves.toBeNull()
    await expect(openSecret(ACCESS_SECRET, "@aa-env:v1:not*base64*.nope")).resolves.toBeNull()

    const [account] = await vault.listAccounts()
    expect(account?.accessToken).toBe("")
    expect(account?.refreshToken).toBe(REFRESH_TOKEN)
    // The bad ciphertext is cleared so the app takes the signed-out path once, not on every read.
    const after = await readRawAccountRow(ACCOUNT)
    expect(after!.accessToken).toBe("")
    expect(after!.refreshToken).toBe(row.refreshToken)
  })

  it("resolves to null when the profile envelope key is gone", async () => {
    const sealed = await sealSecret(ACCESS_SECRET, ACCESS_TOKEN)
    expect(await openSecret(ACCESS_SECRET, sealed)).toBe(ACCESS_TOKEN)

    // Factory reset / cleared site data: the key is gone, so existing ciphertext is dead but must not throw.
    await vault.clearAll()

    expect(await openSecret(ACCESS_SECRET, sealed!)).toBeNull()
  })
})
