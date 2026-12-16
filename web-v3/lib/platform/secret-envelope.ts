// At-rest envelope encryption for the secrets the browser vault keeps in IndexedDB.
//
// Desktop (`desktop-v3/`) moves these values into the OS keychain through `secureStore`, so this module only matters
// in a plain browser: `sealSecret` used to be the identity function there, which left access/refresh tokens, the
// browser-local X25519 private key and provider API keys sitting in IndexedDB as plaintext for anyone who can read
// the browser profile directory off the disk.
//
// Now the browser generates ONE AES-256-GCM key per browser profile with `extractable: false` and stores the
// `CryptoKey` object itself in IndexedDB (structured clone keeps the key non-extractable). Every vault secret is
// encrypted with a fresh 96-bit IV, and the secret's row name is bound in as additional authenticated data so a
// ciphertext cannot be moved from one row to another. Copying the profile directory elsewhere does not yield the
// key: browsers persist non-extractable keys as blobs wrapped by a secret that lives in the OS credential store.
//
// What this does NOT protect against (do not oversell it):
//   - Script running in this origin. An XSS payload can call `openSecret` exactly like the app does, so this is
//     depth-in-depth only, never a substitute for not having XSS.
//   - An attacker who controls the running browser profile, the OS account, a debugger, or a browser extension with
//     page access — all of them can drive the same decrypt path.
//   - Plaintext fallback: when WebCrypto is unavailable (plain-HTTP origin, very old browser, some WebViews)
//     `sealSecret` logs one warning and keeps writing plaintext rather than breaking sign-in.
//   - Platforms where the browser has no OS keyring to wrap keys with (e.g. Chromium on Linux without a secret
//     service) reduce "non-extractable" to obfuscation, because the wrapping secret is then a build-time constant.
//   - Metadata: row keys, timestamps, account ids and token lifetimes stay readable. Only values are encrypted.

import { optionalSubtleCrypto } from "@/lib/crypto/webcrypto"

/** Prefix identifying a value encrypted by this module (never emitted for Desktop keychain placeholders). */
export const ENVELOPE_PREFIX = "@aa-env:v1:"

const KEY_DB_NAME = "aa-v3-envelope"
const KEY_DB_VERSION = 1
const KEY_STORE = "keys"
const MASTER_KEY_ID = "master.v1"
const IV_BYTES = 12
const AAD_PREFIX = "aa-v3-envelope|v1|"

/** Thrown by `seal`/`open` when this runtime has no usable WebCrypto (insecure context, old browser, bare runtime). */
export class EnvelopeUnavailableError extends Error {
  readonly code = "envelope_unavailable" as const

  constructor() {
    super("Envelope encryption needs WebCrypto (secure context / modern browser).")
    this.name = "EnvelopeUnavailableError"
  }
}

/** Thrown by `open` when the ciphertext is malformed, was written under another key, or the key is gone. */
export class EnvelopeDecryptError extends Error {
  readonly code = "envelope_decrypt_failed" as const

  constructor(cause?: unknown) {
    super("Stored ciphertext cannot be decrypted with this browser profile's envelope key.")
    this.name = "EnvelopeDecryptError"
    if (cause !== undefined) (this as { cause?: unknown }).cause = cause
  }
}

/**
 * Holding place for the profile's envelope key. IndexedDB stores `CryptoKey` objects by structured clone, which is
 * why the key itself is persisted instead of raw key bytes the JavaScript side could ever read.
 */
export interface EnvelopeKeyStore {
  /** Return the profile key, creating it with `create()` (never extractable) only when the store is still empty. */
  getOrCreate(create: () => Promise<CryptoKey>): Promise<CryptoKey>
  /** Drop the profile key (factory reset); anything sealed under it becomes unreadable. */
  clear(): Promise<void>
}

/** In-memory key store: used when IndexedDB is unavailable (SSR / non-IDB embed) and by tests. */
export class MemoryEnvelopeKeyStore implements EnvelopeKeyStore {
  private key: CryptoKey | null = null

  async getOrCreate(create: () => Promise<CryptoKey>): Promise<CryptoKey> {
    if (!this.key) this.key = await create()
    return this.key
  }

  async clear(): Promise<void> {
    this.key = null
  }

  /** Inspection hook (the key itself is non-extractable, so this only exposes the handle). */
  current(): CryptoKey | null {
    return this.key
  }
}

/**
 * IndexedDB-backed key store, one non-extractable AES-GCM key per browser profile.
 *
 * The record is inserted with `add` rather than `put` so two tabs that open a fresh profile at the same time cannot
 * silently overwrite each other's key: the loser of that race reads back the winner's key instead.
 */
export class IndexedDbEnvelopeKeyStore implements EnvelopeKeyStore {
  private dbPromise: Promise<IDBDatabase> | null = null
  /** Only used when `indexedDB` is missing; the vault itself is memory-only in that case too. */
  private memoryKey: CryptoKey | null = null

  private hasIndexedDb(): boolean {
    return typeof globalThis !== "undefined" && typeof globalThis.indexedDB !== "undefined"
  }

  private open(): Promise<IDBDatabase> {
    if (this.dbPromise) return this.dbPromise
    const pending = new Promise<IDBDatabase>((resolve, reject) => {
      const req = globalThis.indexedDB.open(KEY_DB_NAME, KEY_DB_VERSION)
      req.onupgradeneeded = () => {
        const db = req.result
        if (!db.objectStoreNames.contains(KEY_STORE)) db.createObjectStore(KEY_STORE)
      }
      req.onsuccess = () => {
        const db = req.result
        db.onclose = () => {
          if (this.dbPromise === pending) this.dbPromise = null
        }
        db.onversionchange = () => {
          db.close()
          if (this.dbPromise === pending) this.dbPromise = null
        }
        resolve(db)
      }
      req.onerror = () => {
        if (this.dbPromise === pending) this.dbPromise = null
        reject(req.error ?? new Error("Failed to open the envelope key store"))
      }
      req.onblocked = () => {
        if (this.dbPromise === pending) this.dbPromise = null
        reject(new Error("Envelope key store open blocked by another connection"))
      }
    })
    this.dbPromise = pending
    return pending
  }

  private async read(): Promise<CryptoKey | null> {
    const db = await this.open()
    return new Promise<CryptoKey | null>((resolve, reject) => {
      const tx = db.transaction(KEY_STORE, "readonly")
      const req = tx.objectStore(KEY_STORE).get(MASTER_KEY_ID)
      req.onsuccess = () => resolve((req.result as CryptoKey | undefined) ?? null)
      req.onerror = () => reject(req.error ?? new Error("Failed to read the envelope key"))
    })
  }

  /** `true` when this call inserted the key; `false` when another tab already stored one. */
  private async addIfAbsent(key: CryptoKey): Promise<boolean> {
    const db = await this.open()
    return new Promise<boolean>((resolve, reject) => {
      const tx = db.transaction(KEY_STORE, "readwrite")
      const req = tx.objectStore(KEY_STORE).add(key, MASTER_KEY_ID)
      req.onsuccess = () => resolve(true)
      req.onerror = (event) => {
        // `ConstraintError` means the record already exists: another tab won the race, its key is the canonical one.
        if (req.error?.name === "ConstraintError") {
          event.preventDefault()
          event.stopPropagation()
          resolve(false)
          return
        }
        reject(req.error ?? new Error("Failed to store the envelope key"))
      }
      // The request error is handled above; swallow the transaction abort that follows it so it is not reported as
      // an unhandled error when the constraint simply means "someone else got here first".
      tx.onabort = () => {
        if (req.error?.name === "ConstraintError") resolve(false)
      }
    })
  }

  async getOrCreate(create: () => Promise<CryptoKey>): Promise<CryptoKey> {
    if (!this.hasIndexedDb()) {
      if (!this.memoryKey) this.memoryKey = await create()
      return this.memoryKey
    }
    const existing = await this.read()
    if (existing) return existing
    const created = await create()
    const inserted = await this.addIfAbsent(created).catch(() => false)
    if (inserted) return created
    return (await this.read()) ?? created
  }

  async clear(): Promise<void> {
    this.memoryKey = null
    if (!this.hasIndexedDb()) return
    const db = await this.open()
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(KEY_STORE, "readwrite")
      tx.objectStore(KEY_STORE).delete(MASTER_KEY_ID)
      tx.oncomplete = () => resolve()
      tx.onerror = () => reject(tx.error ?? new Error("Failed to drop the envelope key"))
    })
  }

  /** Drop the cached connection so the next call re-opens IndexedDB (tests simulating a reload). */
  resetConnection(): void {
    const pending = this.dbPromise
    this.dbPromise = null
    this.memoryKey = null
    void pending?.then((db) => db.close()).catch(() => undefined)
  }
}

/** WebCrypto when this runtime can actually encrypt, otherwise `null` (never throws). */
function defaultSubtle(): SubtleCrypto | null {
  const subtle = optionalSubtleCrypto()
  if (!subtle || typeof subtle.encrypt !== "function" || typeof subtle.decrypt !== "function") return null
  if (typeof globalThis.crypto?.getRandomValues !== "function") return null
  return subtle
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = ""
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!)
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

function base64UrlToBytes(encoded: string): Uint8Array<ArrayBuffer> {
  const normalized = encoded.replace(/-/g, "+").replace(/_/g, "/")
  const padding = "=".repeat((4 - (normalized.length % 4)) % 4)
  const binary = atob(normalized + padding)
  const out = new Uint8Array(new ArrayBuffer(binary.length))
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i)
  return out
}

function additionalData(keyName: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(`${AAD_PREFIX}${keyName}`)
}

/** `true` when `value` is a vault value written by `seal` (as opposed to plaintext or a Desktop placeholder). */
export function isSealedSecret(value: string | null | undefined): value is string {
  return typeof value === "string" && value.startsWith(ENVELOPE_PREFIX)
}

function parseEnvelope(value: string): { iv: Uint8Array<ArrayBuffer>; ciphertext: Uint8Array<ArrayBuffer> } | null {
  if (!isSealedSecret(value)) return null
  const parts = value.slice(ENVELOPE_PREFIX.length).split(".")
  if (parts.length !== 2) return null
  try {
    const iv = base64UrlToBytes(parts[0]!)
    const ciphertext = base64UrlToBytes(parts[1]!)
    if (iv.length !== IV_BYTES || ciphertext.length <= IV_BYTES) return null
    return { iv, ciphertext }
  } catch {
    return null
  }
}

const warnings = new Set<string>()

/**
 * Emit at most one `console.warn` per `tag` for the lifetime of the page.
 * Encryption is a defence-in-depth measure: when it cannot run we degrade quietly instead of spamming the console
 * on every token write or breaking sign-in.
 */
export function warnEnvelopeOnce(tag: string, message: string): void {
  if (warnings.has(tag)) return
  warnings.add(tag)
  console.warn(`[secret-envelope] ${message}`)
}

export interface EnvelopeCipherOptions {
  keyStore: EnvelopeKeyStore
  /** Resolve WebCrypto (defaults to the global one). Returning `null` means "use the plaintext fallback". */
  subtle?: () => SubtleCrypto | null
  /** Warning sink (defaults to `warnEnvelopeOnce`). */
  onWarn?: (tag: string, message: string) => void
}

/**
 * AES-GCM envelope encryption: one non-extractable profile key, one fresh IV per value, row name bound as AAD.
 *
 * `seal`/`open` throw (`EnvelopeUnavailableError`, `EnvelopeDecryptError`, or a storage error); `lib/platform/desktop.ts`
 * is the layer that turns those into the graceful plaintext / signed-out behaviour the vault needs.
 */
export class EnvelopeCipher {
  private keyPromise: Promise<CryptoKey> | null = null

  constructor(private readonly options: EnvelopeCipherOptions) {}

  available(): boolean {
    return this.subtle() !== null
  }

  private subtle(): SubtleCrypto | null {
    return this.options.subtle ? this.options.subtle() : defaultSubtle()
  }

  private warn(tag: string, message: string): void {
    ;(this.options.onWarn ?? warnEnvelopeOnce)(tag, message)
  }

  /** The profile key, created non-extractable on first use and cached for the lifetime of this cipher. */
  private masterKey(subtle: SubtleCrypto): Promise<CryptoKey> {
    if (!this.keyPromise) {
      const pending = this.options.keyStore.getOrCreate(async () => {
        const created = await subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"])
        return created as CryptoKey
      })
      this.keyPromise = pending
      // A failed key creation must not poison every later attempt: drop the rejected promise so the next call retries.
      pending.catch(() => {
        if (this.keyPromise === pending) this.keyPromise = null
      })
    }
    return this.keyPromise
  }

  async seal(keyName: string, plaintext: string): Promise<string> {
    const subtle = this.subtle()
    if (!subtle) throw new EnvelopeUnavailableError()
    const key = await this.masterKey(subtle)
    const iv = new Uint8Array(new ArrayBuffer(IV_BYTES))
    globalThis.crypto.getRandomValues(iv)
    const ciphertext = await subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: additionalData(keyName) },
      key,
      new TextEncoder().encode(plaintext)
    )
    return `${ENVELOPE_PREFIX}${bytesToBase64Url(iv)}.${bytesToBase64Url(new Uint8Array(ciphertext))}`
  }

  async open(keyName: string, sealed: string): Promise<string> {
    const subtle = this.subtle()
    if (!subtle) throw new EnvelopeUnavailableError()
    const parsed = parseEnvelope(sealed)
    if (!parsed) throw new EnvelopeDecryptError()
    const key = await this.masterKey(subtle)
    let plaintext: ArrayBuffer
    try {
      plaintext = await subtle.decrypt(
        { name: "AES-GCM", iv: parsed.iv, additionalData: additionalData(keyName) },
        key,
        parsed.ciphertext
      )
    } catch (err) {
      throw new EnvelopeDecryptError(err)
    }
    return new TextDecoder().decode(plaintext)
  }

  /** Forget the cached key handle so the next call re-reads the store (used after `clear()`). */
  reset(): void {
    this.keyPromise = null
  }
}

const defaultKeyStore = new IndexedDbEnvelopeKeyStore()

/**
 * The browser profile's envelope cipher, used by `sealSecret`/`openSecret` when no Desktop bridge is present.
 *
 * WebCrypto is resolved lazily on every call (never captured at module load) so tests — and pages that start
 * on an insecure origin — observe the current runtime rather than a stale snapshot.
 */
export const browserEnvelope = new EnvelopeCipher({ keyStore: defaultKeyStore })

/**
 * Drop the envelope key, e.g. on factory reset. Ciphertext written under it can never be opened again, so callers
 * must have cleared the rows that hold it first (the vault does).
 */
export async function forgetSecretEnvelopeKey(): Promise<void> {
  browserEnvelope.reset()
  await defaultKeyStore.clear()
}

/** Test hook: forget cached handles/warnings so the next call re-reads IndexedDB like a fresh page load. */
export async function _resetSecretEnvelopeForTests(): Promise<void> {
  warnings.clear()
  browserEnvelope.reset()
  defaultKeyStore.resetConnection()
}
