// `aa.native/3` bidirectional runtime bridge supporting:
//   - iOS `WKWebView`: `window.webkit.messageHandlers.aa.postMessage(obj)` ←→ `window.aa.receive(obj)`
//   - Android `WebView`: `window.AndroidAAWebMsg` (`WebMessageListener`) preferred, fallback to
//     `window.AndroidAA.postMessage(JSON.stringify(obj))` (`@JavascriptInterface`) ←→ `window.aa.receive(obj)`
//   - Browser Debug Harness: `window.parent.postMessage` ←→ `window.postMessage` / `window.aa.receive`

import {
  CallCancelledError,
  DeadlineExceededError,
  ErrorCode,
  InvalidArgumentError,
  MeshCallError,
  MethodNotFoundError,
  PermissionDeniedError,
  ResourceExhaustedError,
  UnauthenticatedError,
  UnavailableError,
  type RpcStream,
} from "meshcall/web"

import { PairingError } from "@/lib/mesh/pairing"
import type { PairingErrorCode } from "@/lib/types/v3"
import { randomUuid } from "@/lib/crypto/webcrypto"

import {
  ALLOWED_HTTP_METHODS,
  BRIDGE_PROTOCOL_ID,
  BRIDGE_PROTOCOL_VERSION,
  FORBIDDEN_HTTP_HEADERS,
  isAllowedBridgeService,
  MOBILE_EMBED_BUNDLE_VERSION,
  parseNativeMessage,
  SIDE_EFFECTING_CHROME_ACTION_IDS,
  validateBridgeRelativePath,
  type BridgeAnchorRect,
  type DeviceSettingsSection,
  type HapticKind,
  type NativeBarAction,
  type NativeMenuOption,
  type NonBatchNativeMessage,
  type ToastTone,
  type WebToNativeMessage,
  type WebToNativePayload,
} from "./protocol"

export type BridgeTransportKind = "ios" | "android-webmsg" | "android-jsi" | "iframe" | "none"

interface WebKitHost {
  messageHandlers?: {
    aa?: { postMessage: (msg: unknown) => void }
  }
}

interface AndroidWebMsgHost {
  postMessage: (data: string) => void
  onmessage?: ((event: { data: unknown }) => void) | null
  addEventListener?: (type: "message", listener: (event: { data: unknown }) => void) => void
  removeEventListener?: (type: "message", listener: (event: { data: unknown }) => void) => void
}

interface AndroidJsiHost {
  postMessage: (json: string) => void
}

interface MobileEmbedWindow extends Window {
  webkit?: WebKitHost
  AndroidAAWebMsg?: AndroidWebMsgHost
  AndroidAA?: AndroidJsiHost
  aa?: { receive: (raw: unknown) => void }
  aaNative?: boolean
  __aaPendingMessages?: unknown[]
}

const PAIRING_ERROR_CODES = new Set<PairingErrorCode>([
  "e2e_not_paired",
  "e2e_required_locally",
  "device_pub_mismatch",
  "e2e_handshake_failed",
  "tunnel_revoked",
  "pairing_expired",
  "pairing_invalidated",
  "pairing_rejected",
  "pairing_in_progress",
  "pairing_rate_limited",
  "device_offline",
])

export const DEFAULT_BRIDGE_CAPABILITIES = [
  "batch",
  "chrome.theme",
  "chrome.locale",
  "chrome.route",
  "chrome.actions",
  "aap.v0.1",
  "rpc.unary",
  "rpc.stream",
  "http.request",
  "term.duplex",
  "term.key",
  "ui.confirm",
  "ui.menu",
  "ui.prompt",
  "ui.toast",
  "ui.image_viewer",
  "nav.open_file",
  "nav.open_panel",
  "nav.open_preview",
  "nav.open_link",
  "nav.open_drive",
  "nav.open_session",
  "nav.open_new_session",
  "nav.open_device_settings",
  "nav.pair_device",
] as const

export function isMobileEmbedBuild(): boolean {
  return process.env.NEXT_PUBLIC_AA_MOBILE_EMBED === "1"
}

export function detectBridgeTransport(win?: Window | null): BridgeTransportKind {
  const target = (win ?? (typeof window !== "undefined" ? window : null)) as MobileEmbedWindow | null
  if (!target) return "none"
  if (typeof target.webkit?.messageHandlers?.aa?.postMessage === "function") {
    return "ios"
  }
  if (typeof target.AndroidAAWebMsg?.postMessage === "function") {
    return "android-webmsg"
  }
  if (typeof target.AndroidAA?.postMessage === "function") {
    return "android-jsi"
  }
  try {
    if (target.parent && target.parent !== target) {
      return "iframe"
    }
  } catch {
    // Cross-origin parent check; ignore.
  }
  return "none"
}

let forceNativeActive = false

/** Explicitly enable or disable native mobile bridge mode (used by `/embed` route and unit tests). */
export function setMobileBridgeActive(active: boolean): void {
  forceNativeActive = active
}

export function isNativeMobileBridgeActive(): boolean {
  if (forceNativeActive || isMobileEmbedBuild()) return true
  if (typeof window === "undefined") return false
  const win = window as MobileEmbedWindow
  if (win.aaNative) return true
  const kind = detectBridgeTransport(win)
  return kind === "ios" || kind === "android-webmsg" || kind === "android-jsi"
}

// ── Inbound channel authentication ───────────────────────────────────────────────────────────────────────────
//
// Messages reach this bridge over two very different channels:
//
//  1. native — `window.aa.receive()`, installed by the iOS `WKScriptMessageHandler` / Android
//     `WebMessageListener` / JSBridge. Only the host application can call it: a sandboxed child iframe (the HTML
//     file preview in the workbench, `allow-scripts` without `allow-same-origin`) is an opaque origin and cannot
//     reach its parent's globals. Treated as authenticated.
//  2. browser harness — `window.addEventListener("message")`, i.e. `parent.postMessage(...)`. Anything on the page
//     can post here, so it is disabled unless a build flag or `?harness=1` asks for it, requires
//     `event.source === window.parent`, requires an allow-listed `event.origin`, and requires a one-shot nonce for
//     side-effecting chrome actions.

/** Where an inbound message came from. */
export type BridgeInboundChannel = "native" | "harness"

function parseOriginOnly(value: unknown): string | null {
  if (typeof value !== "string" || !value || value === "null") return null
  try {
    const parsed = new URL(value)
    return parsed.origin && parsed.origin !== "null" ? parsed.origin : null
  } catch {
    return null
  }
}

/**
 * The browser harness channel must be opted into. `?harness=1` covers local debugging of the embed page in an
 * iframe; `NEXT_PUBLIC_AA_MOBILE_HARNESS=1` covers a dedicated harness build. Neither is on in a shipped mobile
 * WebView, where the host talks over `window.aa.receive`.
 */
export function isBrowserHarnessChannelEnabled(win?: Window | null): boolean {
  if (process.env.NEXT_PUBLIC_AA_MOBILE_HARNESS === "1") return true
  const target = (win ?? (typeof window !== "undefined" ? window : null)) as
    | (Window & { location?: { search?: string } })
    | null
  if (!target) return false
  try {
    const search = target.location?.search
    if (typeof search !== "string" || !search) return false
    return new URLSearchParams(search).get("harness") === "1"
  } catch {
    return false
  }
}

/** Origins the browser harness channel accepts, from `?harness_origin=`, the bridge options and this page itself. */
export function harnessAllowedOrigins(
  win?: (Window & { location?: { search?: string; origin?: string } }) | null,
  extra: readonly string[] = []
): Set<string> {
  const origins = new Set<string>()
  const add = (value: unknown) => {
    const origin = parseOriginOnly(value)
    if (origin) origins.add(origin)
  }
  for (const value of extra) add(value)
  add(win?.location?.origin)
  try {
    const search = win?.location?.search
    if (typeof search === "string" && search) {
      add(new URLSearchParams(search).get("harness_origin"))
    }
  } catch {
    // A location we cannot read simply contributes no origin.
  }
  return origins
}

/**
 * The origin web → native messages are addressed to on the browser harness channel (`"*"` would hand every RPC
 * payload and session frame to whatever page embedded this one).
 */
export function resolveHarnessTargetOrigin(
  win?: (Window & { location?: { search?: string; origin?: string } }) | null,
  explicit?: string | null
): string | null {
  const direct = parseOriginOnly(explicit)
  if (direct) return direct
  try {
    const search = win?.location?.search
    if (typeof search === "string" && search) {
      const fromQuery = parseOriginOnly(new URLSearchParams(search).get("harness_origin"))
      if (fromQuery) return fromQuery
    }
  } catch {
    // Ignore an unreadable location.
  }
  // An iframe's `document.referrer` is the embedding page, which gives its origin without any configuration.
  try {
    if (typeof document !== "undefined") {
      const fromReferrer = parseOriginOnly(document.referrer)
      if (fromReferrer) return fromReferrer
    }
  } catch {
    // No document (Node tests, static bundle booting).
  }
  return null
}

/** Fresh one-shot token for `chrome.actions` → `chrome.action_trigger` (insecure-context safe via `randomUuid`). */
function createActionNonce(): string {
  return `n_${randomUuid()}`
}

/** Reconstruct a typed MeshCallError or PairingError from a bridge error code & message. */
export function createBridgeRpcError(errorCode?: string, errorMessage?: string): Error {
  const code = errorCode || "internal"
  const message = errorMessage || code
  if (PAIRING_ERROR_CODES.has(code as PairingErrorCode)) {
    return new PairingError(code as PairingErrorCode, message)
  }
  switch (code) {
    case ErrorCode.INVALID_ARGUMENT:
      return new InvalidArgumentError(message)
    case ErrorCode.METHOD_NOT_FOUND:
      return new MethodNotFoundError(message)
    case ErrorCode.PERMISSION_DENIED:
      return new PermissionDeniedError(message)
    case ErrorCode.UNAUTHENTICATED:
      return new UnauthenticatedError(message)
    case ErrorCode.UNAVAILABLE:
      return new UnavailableError(message, { retryable: true })
    case ErrorCode.DEADLINE_EXCEEDED:
      return new DeadlineExceededError(message)
    case ErrorCode.RESOURCE_EXHAUSTED:
      return new ResourceExhaustedError(message)
    case ErrorCode.CANCELLED:
      return new CallCancelledError(message)
    default:
      return new MeshCallError(code, message)
  }
}

export interface MobileHttpResponse {
  status: number
  headers: Record<string, string>
  bodyBase64: string
  bodyBlobUrl?: string
  error?: string
}

interface PendingRequest<T> {
  resolve: (value: T) => void
  reject: (reason: unknown) => void
  cleanup?: () => void
}

interface ActiveStream {
  push: (item: unknown) => void
  close: (err?: Error) => void
}

export interface MobileBridgeOptions {
  /** Override target window (for tests). Pass `null` to avoid binding globals. */
  window?: Window | null
  /** Custom outbound sender override (for tests or mock harness). */
  send?: (message: WebToNativeMessage) => void
  /** Override detected transport kind (for tests). */
  transport?: BridgeTransportKind
  /** Explicitly enable/disable the browser harness channel (default: build flag or `?harness=1`). */
  harness?: boolean
  /** Extra origins the browser harness channel accepts (`?harness_origin=` works too). */
  harnessOrigins?: readonly string[]
  /** Origin web → native messages are posted to on the browser harness channel. */
  parentOrigin?: string | null
  /**
   * Require a one-shot nonce for side-effecting chrome actions on the *native* channel as well. Off by default
   * because the shipped iOS/Android hosts do not send one yet; the harness channel always requires it.
   */
  requireActionNonce?: boolean
}

export class MobileBridge {
  private readonly win: MobileEmbedWindow | null
  private readonly customSend?: (message: WebToNativeMessage) => void
  private readonly overrideTransport?: BridgeTransportKind

  private readonly typedListeners = new Map<string, Set<(msg: NonBatchNativeMessage) => void>>()
  private readonly anyListeners = new Set<(msg: NonBatchNativeMessage) => void>()
  private readonly outboundListeners = new Set<(msg: WebToNativeMessage) => void>()

  private readonly pendingRpc = new Map<string, PendingRequest<unknown>>()
  private readonly pendingHttp = new Map<string, PendingRequest<MobileHttpResponse>>()
  private readonly pendingUi = new Map<string, PendingRequest<Record<string, unknown>>>()
  private readonly activeStreams = new Map<string, ActiveStream>()

  private seq = 0
  private readySent = false
  private disposed = false
  private lastScrollSent: { atBottom: boolean; distance: number } | null = null
  private chromeModalDepth = 0
  private lastInteractionAnchor: { rect: BridgeAnchorRect; ts: number } | null = null
  private windowMessageHandler: ((ev: MessageEvent) => void) | null = null
  private interactionCaptureHandler: ((ev: Event) => void) | null = null
  private androidWebMsgHandler: ((ev: { data: unknown }) => void) | null = null
  private readonly harnessEnabled: boolean

  /** Action ids this bridge declared through `chrome.actions` — the allowlist `chrome.action_trigger` is checked against. */
  private readonly declaredActionIds = new Set<string>()
  /** One-shot token attached to the latest `chrome.actions` declaration. */
  private actionNonce: string | null = null
  private readonly requireActionNonce: boolean
  private readonly harnessOrigins: ReadonlySet<string>
  private readonly parentTargetOrigin: string | null

  constructor(options: MobileBridgeOptions = {}) {
    this.win =
      options.window === undefined
        ? ((typeof window !== "undefined" ? window : null) as MobileEmbedWindow | null)
        : (options.window as MobileEmbedWindow | null)
    this.customSend = options.send
    this.overrideTransport = options.transport
    this.harnessEnabled =
      options.harness !== undefined
        ? options.harness
        : isBrowserHarnessChannelEnabled(this.win as Window | null)
    this.requireActionNonce =
      options.requireActionNonce === true || process.env.NEXT_PUBLIC_AA_REQUIRE_ACTION_NONCE === "1"
    this.harnessOrigins = harnessAllowedOrigins(
      this.win as (Window & { location?: { search?: string; origin?: string } }) | null,
      options.harnessOrigins ?? []
    )
    this.parentTargetOrigin = resolveHarnessTargetOrigin(
      this.win as (Window & { location?: { search?: string; origin?: string } }) | null,
      options.parentOrigin
    )

    if (this.win) {
      this.bindWindow(this.win)
    }
  }

  get transport(): BridgeTransportKind {
    return this.overrideTransport ?? detectBridgeTransport(this.win)
  }

  private nextId(prefix: string): string {
    this.seq += 1
    return `${prefix}_${this.seq}_${Math.random().toString(36).slice(2, 7)}`
  }

  private bindWindow(win: MobileEmbedWindow): void {
    win.aa = {
      receive: (raw: unknown) => this.receive(raw),
    }

    // Listen to Android WebMessageListener replies if the host posts via JavaScriptReplyProxy.
    const webMsg = win.AndroidAAWebMsg
    if (webMsg) {
      const handler = (ev: { data: unknown }) => {
        this.receive(ev?.data)
      }
      this.androidWebMsgHandler = handler
      if (typeof webMsg.addEventListener === "function") {
        webMsg.addEventListener("message", handler)
      } else {
        webMsg.onmessage = handler
      }
    }

    // Browser debug harness `window.postMessage` — opt-in only, and only from the embedding page itself. A sandboxed
    // HTML preview inside this document can post to us (`allow-scripts`), but it is a child window, not `parent`,
    // so it can never be mistaken for the native host.
    if (this.harnessEnabled) {
      const onWinMsg = (ev: MessageEvent) => {
        if (!ev || typeof ev !== "object") return
        if (!this.isHarnessEventTrusted(ev, win)) return
        const data = ev.data
        if (!data || typeof data !== "object") return
        this.receive(data, "harness")
      }
      this.windowMessageHandler = onWinMsg
      win.addEventListener("message", onWinMsg)
    }

    // Passively record the viewport bounding rect of the most recently interacted button/control so
    // `ui.menu` and `ui.confirm` popovers anchor directly on the tapped control instead of screen center.
    const onInteract = (ev: Event) => {
      const target = ev.target as HTMLElement | null
      const el =
        typeof target?.closest === "function"
          ? ((target.closest('button, a, [role="button"], [role="menuitem"], [role="tab"]') as HTMLElement | null) ??
            target)
          : target
      if (el && typeof el.getBoundingClientRect === "function") {
        const r = el.getBoundingClientRect()
        if (r.width > 0 && r.height > 0) {
          this.lastInteractionAnchor = {
            rect: {
              x: Math.round(r.left * 10) / 10,
              y: Math.round(r.top * 10) / 10,
              width: Math.round(r.width * 10) / 10,
              height: Math.round(r.height * 10) / 10,
            },
            ts: Date.now(),
          }
          return
        }
      }
      const mouseEv = ev as MouseEvent
      if (typeof mouseEv.clientX === "number" && typeof mouseEv.clientY === "number") {
        this.lastInteractionAnchor = {
          rect: { x: mouseEv.clientX - 12, y: mouseEv.clientY - 12, width: 24, height: 24 },
          ts: Date.now(),
        }
      }
    }
    this.interactionCaptureHandler = onInteract
    win.addEventListener("pointerdown", onInteract, true)
    win.addEventListener("click", onInteract, true)
    win.addEventListener("contextmenu", onInteract, true)

    // Drain any early messages buffered before hydration.
    if (Array.isArray(win.__aaPendingMessages) && win.__aaPendingMessages.length > 0) {
      const queued = win.__aaPendingMessages.splice(0)
      for (const item of queued) this.receive(item)
    }
  }

  dispose(): void {
    if (this.disposed) return
    this.disposed = true
    if (this.win) {
      if (this.windowMessageHandler) {
        this.win.removeEventListener("message", this.windowMessageHandler)
        this.windowMessageHandler = null
      }
      if (this.interactionCaptureHandler) {
        this.win.removeEventListener("pointerdown", this.interactionCaptureHandler, true)
        this.win.removeEventListener("click", this.interactionCaptureHandler, true)
        this.win.removeEventListener("contextmenu", this.interactionCaptureHandler, true)
        this.interactionCaptureHandler = null
      }
      const webMsg = this.win.AndroidAAWebMsg
      if (webMsg && this.androidWebMsgHandler) {
        if (typeof webMsg.removeEventListener === "function") {
          webMsg.removeEventListener("message", this.androidWebMsgHandler)
        } else if (webMsg.onmessage === this.androidWebMsgHandler) {
          webMsg.onmessage = null
        }
        this.androidWebMsgHandler = null
      }
    }
    const err = new CallCancelledError("Mobile bridge disposed")
    for (const pending of this.pendingRpc.values()) {
      pending.cleanup?.()
      pending.reject(err)
    }
    this.pendingRpc.clear()
    for (const pending of this.pendingHttp.values()) {
      pending.cleanup?.()
      pending.reject(err)
    }
    this.pendingHttp.clear()
    for (const pending of this.pendingUi.values()) {
      pending.cleanup?.()
      pending.reject(err)
    }
    this.pendingUi.clear()
    for (const stream of this.activeStreams.values()) {
      stream.close(err)
    }
    this.activeStreams.clear()
  }

  // ── Inbound & Outbound Dispatch ──────────────────────────────────────────────────────────────────────────────

  /**
   * `event.source` must be exactly this window's parent (a message from a sandboxed child preview, or from any
   * other frame, is not the host) and `event.origin` must be allow-listed. `window.parent === window` at the top
   * level, so a top-level embed page accepts only its own echoes — nothing else can reach it.
   */
  private isHarnessEventTrusted(ev: MessageEvent, win: MobileEmbedWindow): boolean {
    let parent: Window | null = null
    try {
      parent = win.parent ?? null
    } catch {
      parent = null
    }
    // No parent, or the event names no source: nothing to authenticate against, so refuse.
    if (!parent) return false
    const source = ev.source as Window | null | undefined
    if (!source) return false
    if (source !== parent) return false
    const origin = typeof ev.origin === "string" ? ev.origin : ""
    if (!origin || origin === "null") return false
    return this.harnessOrigins.has(origin)
  }

  /**
   * Drop a `chrome.action_trigger` the page never asked for, and require the one-shot nonce for actions that write
   * configuration. Returns `true` when the message may be dispatched to subscribers.
   */
  private acceptChromeActionTrigger(
    msg: Extract<NonBatchNativeMessage, { type: "chrome.action_trigger" }>,
    channel: BridgeInboundChannel
  ): boolean {
    // Allowlist = the ids this bridge declared in a `chrome.actions` message, i.e. buttons the user can actually see.
    if (!this.declaredActionIds.has(msg.action_id)) return false
    if (!SIDE_EFFECTING_CHROME_ACTION_IDS.has(msg.action_id)) return true
    const matchesIssuedNonce =
      typeof msg.nonce === "string" && typeof this.actionNonce === "string" && msg.nonce === this.actionNonce
    if (channel === "harness" || this.requireActionNonce) {
      if (!matchesIssuedNonce) return false
      // One-shot: a replay of the same tap (or a second forged trigger) is refused.
      this.actionNonce = null
      return true
    }
    // Native host (trusted binding): a nonce is optional, but a nonce that is present must be the issued one.
    return msg.nonce === undefined || matchesIssuedNonce
  }

  receive(raw: unknown, channel: BridgeInboundChannel = "native"): void {
    if (this.disposed) return
    const msg = parseNativeMessage(raw)
    if (!msg) return
    if (msg.type === "batch") {
      if (Array.isArray(msg.messages)) {
        for (const inner of msg.messages) {
          this.receive(inner, channel)
        }
      }
      return
    }

    if (msg.type === "chrome.action_trigger" && !this.acceptChromeActionTrigger(msg, channel)) return

    if (msg.type === "chrome.route") {
      // Native resets or re-evaluates its scroll-to-bottom button across route transitions;
      // clear the dedupe cache so the active view always re-emits its true `scroll_state`.
      this.lastScrollSent = null
    }

    // Correlate Channel 2 responses first.
    if (msg.type === "rpc.unary.result") {
      const entry = this.pendingRpc.get(msg.req_id)
      if (entry) {
        this.pendingRpc.delete(msg.req_id)
        entry.cleanup?.()
        if (msg.ok) {
          entry.resolve(msg.data)
        } else {
          entry.reject(createBridgeRpcError(msg.error_code, msg.error_message))
        }
      }
    } else if (msg.type === "rpc.stream.frame") {
      const stream = this.activeStreams.get(msg.stream_id)
      if (stream) stream.push(msg.item)
    } else if (msg.type === "rpc.stream.close") {
      const stream = this.activeStreams.get(msg.stream_id)
      if (stream) {
        this.activeStreams.delete(msg.stream_id)
        if (msg.error_code) {
          stream.close(createBridgeRpcError(msg.error_code, msg.error_message))
        } else {
          stream.close()
        }
      }
    } else if (msg.type === "http.response") {
      const entry = this.pendingHttp.get(msg.req_id)
      if (entry) {
        this.pendingHttp.delete(msg.req_id)
        entry.cleanup?.()
        entry.resolve({
          status: msg.status,
          headers: msg.headers ?? {},
          bodyBase64: msg.body_base64 ?? "",
          ...(msg.body_blob_url ? { bodyBlobUrl: msg.body_blob_url } : {}),
          ...(msg.error ? { error: msg.error } : {}),
        })
      }
    } else if (msg.type === "ui.result") {
      const entry = this.pendingUi.get(msg.req_id)
      if (entry) {
        this.pendingUi.delete(msg.req_id)
        entry.cleanup?.()
        entry.resolve(msg.result ?? {})
      }
    }

    const specific = this.typedListeners.get(msg.type)
    if (specific) {
      for (const listener of [...specific]) {
        try {
          listener(msg)
        } catch {
          // Isolate subscriber errors.
        }
      }
    }
    for (const listener of [...this.anyListeners]) {
      try {
        listener(msg)
      } catch {
        // Isolate subscriber errors.
      }
    }
  }

  post(payload: WebToNativePayload): WebToNativeMessage {
    const envelope = { ...payload, v: BRIDGE_PROTOCOL_VERSION } as WebToNativeMessage
    for (const spy of [...this.outboundListeners]) {
      try {
        spy(envelope)
      } catch {
        // Isolate spy failures.
      }
    }
    if (this.customSend) {
      this.customSend(envelope)
      return envelope
    }
    const win = this.win
    if (!win) return envelope
    const kind = this.transport
    try {
      if (kind === "ios") {
        win.webkit!.messageHandlers!.aa!.postMessage(envelope)
      } else if (kind === "android-webmsg") {
        win.AndroidAAWebMsg!.postMessage(JSON.stringify(envelope))
      } else if (kind === "android-jsi") {
        win.AndroidAA!.postMessage(JSON.stringify(envelope))
      } else if (kind === "iframe") {
        // Never `"*"`: the envelope carries RPC results, session snapshots and HTTP bodies, and `"*"` would deliver
        // them to whatever page embedded this one. Post only to the origin the harness was configured with (or
        // derived from `document.referrer`), and drop the message when that origin is unknown.
        const targetOrigin = this.parentTargetOrigin
        if (targetOrigin) win.parent.postMessage(envelope, targetOrigin)
      }
    } catch {
      // Never crash UI if host channel is temporarily detached during teardown.
    }
    return envelope
  }

  on<T extends NonBatchNativeMessage["type"]>(
    type: T,
    handler: (msg: Extract<NonBatchNativeMessage, { type: T }>) => void
  ): () => void {
    let set = this.typedListeners.get(type)
    if (!set) {
      set = new Set()
      this.typedListeners.set(type, set)
    }
    const wrapped = handler as (msg: NonBatchNativeMessage) => void
    set.add(wrapped)
    return () => {
      set.delete(wrapped)
      if (set.size === 0) this.typedListeners.delete(type)
    }
  }

  onAny(handler: (msg: NonBatchNativeMessage) => void): () => void {
    this.anyListeners.add(handler)
    return () => {
      this.anyListeners.delete(handler)
    }
  }

  onOutbound(handler: (msg: WebToNativeMessage) => void): () => void {
    this.outboundListeners.add(handler)
    return () => {
      this.outboundListeners.delete(handler)
    }
  }

  // ── Channel 1 Helpers ────────────────────────────────────────────────────────────────────────────────────────

  sendReady(capabilities: readonly string[] = DEFAULT_BRIDGE_CAPABILITIES, force = false): void {
    if (this.readySent && !force) return
    this.readySent = true
    this.post({
      type: "ready",
      version: MOBILE_EMBED_BUNDLE_VERSION,
      protocol: BRIDGE_PROTOCOL_ID,
      capabilities: [...capabilities],
    })
  }

  setChromeActions(opts: { title?: string; subtitle?: string; actions: NativeBarAction[] }): void {
    // Remember every action id this route offers: `chrome.action_trigger` accepts nothing else. Minting a fresh
    // one-shot nonce per declaration lets the host prove a side-effecting tap answers a button that was really shown.
    for (const action of opts.actions) {
      if (action && typeof action.id === "string" && action.id) this.declaredActionIds.add(action.id)
    }
    this.actionNonce = createActionNonce()
    this.post({
      type: "chrome.actions",
      ...(opts.title !== undefined ? { title: opts.title } : {}),
      ...(opts.subtitle !== undefined ? { subtitle: opts.subtitle } : {}),
      actions: opts.actions,
      action_nonce: this.actionNonce,
    })
  }

  setChromeModalOpen(open: boolean): void {
    this.chromeModalDepth = open ? Math.max(1, this.chromeModalDepth) : 0
    this.post({ type: "chrome.modal", open })
  }

  /** Ref-counted modal chrome lock so nested dialogs never restore native top bar early. */
  acquireChromeModal(): () => void {
    this.chromeModalDepth += 1
    if (this.chromeModalDepth === 1) {
      this.post({ type: "chrome.modal", open: true })
    }
    let released = false
    return () => {
      if (released) return
      released = true
      this.chromeModalDepth = Math.max(0, this.chromeModalDepth - 1)
      if (this.chromeModalDepth === 0) {
        this.post({ type: "chrome.modal", open: false })
      }
    }
  }

  haptic(kind: HapticKind = "light"): void {
    this.post({ type: "haptic", kind })
  }

  copy(text: string): void {
    this.post({ type: "copy", text })
  }

  reportScrollState(atBottom: boolean, distance: number): void {
    const rounded = Math.max(0, Math.round(distance))
    const prev = this.lastScrollSent
    // Native hosts read exact scroll offset via UIScrollView KVO; emitting only on `atBottom`
    // or >160px show-button boundary transitions eliminates per-frame 120Hz scroll IPC chatter.
    const prevFar = prev ? prev.distance > 160 : false
    const nextFar = rounded > 160
    if (prev && prev.atBottom === atBottom && prevFar === nextFar) {
      return
    }
    this.lastScrollSent = { atBottom, distance: rounded }
    this.post({ type: "scroll_state", at_bottom: atBottom, distance: rounded })
  }

  aapLoadOlder(params: {
    deviceId: string
    sessionId: string
    beforeTurnSeq?: number
    epoch?: string
  }): void {
    this.post({
      type: "aap.load_older",
      device_id: params.deviceId,
      session_id: params.sessionId,
      ...(params.beforeTurnSeq !== undefined ? { before_turn_seq: params.beforeTurnSeq } : {}),
      ...(params.epoch !== undefined ? { epoch: params.epoch } : {}),
    })
  }

  aapInteract(params: {
    deviceId: string
    sessionId: string
    interactionId: string
    actionId: string
    input?: unknown
  }): void {
    this.post({
      type: "aap.interact",
      device_id: params.deviceId,
      session_id: params.sessionId,
      interaction_id: params.interactionId,
      action_id: params.actionId,
      ...(params.input !== undefined ? { input: params.input } : {}),
    })
  }

  aapOpenSlot(params: { deviceId: string; sessionId: string; slotId: string }): void {
    this.post({
      type: "aap.open_slot",
      device_id: params.deviceId,
      session_id: params.sessionId,
      slot_id: params.slotId,
    })
  }

  navOpenFile(deviceId: string, path: string, line?: number): void {
    this.post({
      type: "nav.open_file",
      device_id: deviceId,
      path,
      ...(line !== undefined ? { line } : {}),
    })
  }

  navOpenPanel(opts: { tab: string; path?: string; slotId?: string; terminalId?: string }): void {
    this.post({
      type: "nav.open_panel",
      tab: opts.tab,
      ...(opts.path !== undefined ? { path: opts.path } : {}),
      ...(opts.slotId !== undefined ? { slot_id: opts.slotId } : {}),
      ...(opts.terminalId !== undefined ? { terminal_id: opts.terminalId } : {}),
    })
  }

  navOpenPreview(url: string): void {
    this.post({ type: "nav.open_preview", url })
  }

  navOpenLink(url: string): void {
    this.post({ type: "nav.open_link", url })
  }

  navOpenDrive(refOrPath: string): void {
    if (refOrPath.startsWith("drive:")) {
      this.post({ type: "nav.open_drive", ref: refOrPath })
    } else {
      this.post({ type: "nav.open_drive", path: refOrPath })
    }
  }

  navOpenSession(deviceId: string, sessionId: string): void {
    this.post({
      type: "nav.open_session",
      device_id: deviceId,
      session_id: sessionId,
    })
  }

  navOpenNewSession(opts: { deviceId?: string; agentId?: string; cwd?: string } = {}): void {
    this.post({
      type: "nav.open_new_session",
      ...(opts.deviceId !== undefined ? { device_id: opts.deviceId } : {}),
      ...(opts.agentId !== undefined ? { agent_id: opts.agentId } : {}),
      ...(opts.cwd !== undefined ? { cwd: opts.cwd } : {}),
    })
  }

  navOpenDeviceSettings(deviceId: string, section?: DeviceSettingsSection): void {
    this.post({
      type: "nav.open_device_settings",
      device_id: deviceId,
      ...(section !== undefined ? { section } : {}),
    })
  }

  navPairDevice(deviceId: string): void {
    this.post({
      type: "nav.pair_device",
      device_id: deviceId,
    })
  }

  // ── Channel 2: Whitelisted RPC Proxy ─────────────────────────────────────────────────────────────────────────

  rpcUnary<TRes = unknown>(
    deviceId: string,
    service: string,
    method: string,
    payload: Record<string, unknown> = {},
    options?: { signal?: AbortSignal; timeoutMs?: number }
  ): Promise<TRes> {
    if (!isAllowedBridgeService(service)) {
      return Promise.reject(
        new PermissionDeniedError(`Service ${service} is not permitted over the mobile bridge`)
      )
    }
    if (options?.signal?.aborted) {
      return Promise.reject(new CallCancelledError("RPC cancelled before dispatch"))
    }

    const reqId = this.nextId("rpc")
    return new Promise<TRes>((resolve, reject) => {
      let timer: ReturnType<typeof setTimeout> | null = null
      const onAbort = () => {
        if (!this.pendingRpc.delete(reqId)) return
        if (timer) clearTimeout(timer)
        reject(new CallCancelledError("RPC cancelled by caller"))
      }
      const cleanup = () => {
        if (timer) clearTimeout(timer)
        options?.signal?.removeEventListener("abort", onAbort)
      }
      if (options?.signal) {
        options.signal.addEventListener("abort", onAbort, { once: true })
      }
      if (options?.timeoutMs !== undefined && options.timeoutMs > 0) {
        const deadline = Date.now() + options.timeoutMs
        const scheduleTimeout = () => {
          const remaining = deadline - Date.now()
          if (remaining <= 0) {
            if (!this.pendingRpc.delete(reqId)) return
            cleanup()
            reject(new DeadlineExceededError(`Bridge RPC ${service}/${method} timed out`))
            return
          }
          timer = setTimeout(scheduleTimeout, remaining)
        }
        timer = setTimeout(scheduleTimeout, options.timeoutMs)
      }

      this.pendingRpc.set(reqId, {
        resolve: resolve as (v: unknown) => void,
        reject,
        cleanup,
      })

      this.post({
        type: "rpc.unary",
        req_id: reqId,
        device_id: deviceId,
        service,
        method,
        payload,
      })
    })
  }

  rpcServerStream<TItem = unknown>(
    deviceId: string,
    service: string,
    method: string,
    payload: Record<string, unknown> = {},
    options?: { signal?: AbortSignal }
  ): RpcStream<TItem> {
    const streamId = this.nextId("str")
    const queue: TItem[] = []
    const waiters: Array<{
      resolve: (res: IteratorResult<TItem>) => void
      reject: (err: unknown) => void
    }> = []
    let ended = false
    let terminalError: Error | null = null
    let cancelledOnWire = false
    const trailers: Record<string, string> = {}

    const sendCancelOnce = () => {
      if (cancelledOnWire || ended) return
      cancelledOnWire = true
      this.activeStreams.delete(streamId)
      this.post({ type: "rpc.stream.cancel", stream_id: streamId })
    }

    const finish = (err?: Error) => {
      if (ended) return
      ended = true
      options?.signal?.removeEventListener("abort", onAbort)
      this.activeStreams.delete(streamId)
      if (err) terminalError = err
      while (waiters.length > 0) {
        const waiter = waiters.shift()!
        if (terminalError) waiter.reject(terminalError)
        else waiter.resolve({ done: true, value: undefined })
      }
    }

    const push = (item: unknown) => {
      if (ended) return
      if (waiters.length > 0) {
        const waiter = waiters.shift()!
        waiter.resolve({ done: false, value: item as TItem })
      } else {
        queue.push(item as TItem)
      }
    }

    const onAbort = () => {
      sendCancelOnce()
      finish(new CallCancelledError("Stream cancelled by caller"))
    }

    if (!isAllowedBridgeService(service)) {
      finish(new PermissionDeniedError(`Service ${service} is not permitted over the mobile bridge`))
    } else if (options?.signal?.aborted) {
      finish(new CallCancelledError("Stream cancelled before opening"))
    } else {
      this.activeStreams.set(streamId, { push, close: finish })
      options?.signal?.addEventListener("abort", onAbort, { once: true })
      this.post({
        type: "rpc.stream.open",
        stream_id: streamId,
        device_id: deviceId,
        service,
        method,
        payload,
      })
    }

    const stream: RpcStream<TItem> = {
      get trailers() {
        return trailers
      },
      async next(): Promise<IteratorResult<TItem>> {
        if (queue.length > 0) {
          return { done: false, value: queue.shift()! }
        }
        if (ended) {
          if (terminalError) throw terminalError
          return { done: true, value: undefined }
        }
        return new Promise<IteratorResult<TItem>>((resolve, reject) => {
          waiters.push({ resolve, reject })
        })
      },
      async return(): Promise<IteratorResult<TItem>> {
        sendCancelOnce()
        finish()
        return { done: true, value: undefined }
      },
      async cancel(): Promise<void> {
        sendCancelOnce()
        finish()
      },
      [Symbol.asyncIterator]() {
        return stream
      },
    }
    return stream
  }

  // ── Channel 2: Relative-Path HTTP Proxy ──────────────────────────────────────────────────────────────────────

  httpRequest(params: {
    method: string
    path: string
    headers?: Record<string, string>
    bodyBase64?: string
    signal?: AbortSignal
  }): Promise<MobileHttpResponse> {
    const upperMethod = params.method.toUpperCase()
    if (!ALLOWED_HTTP_METHODS.has(upperMethod)) {
      return Promise.reject(new Error(`Unsupported bridge HTTP method: ${params.method}`))
    }
    let safePath: string
    try {
      safePath = validateBridgeRelativePath(params.path)
    } catch (err) {
      return Promise.reject(err)
    }
    if (params.signal?.aborted) {
      return Promise.reject(new DOMException("The operation was aborted.", "AbortError"))
    }

    const sanitizedHeaders: Record<string, string> = {}
    if (params.headers) {
      for (const [k, v] of Object.entries(params.headers)) {
        if (FORBIDDEN_HTTP_HEADERS.has(k.toLowerCase())) continue
        sanitizedHeaders[k] = v
      }
    }

    const reqId = this.nextId("http")
    return new Promise<MobileHttpResponse>((resolve, reject) => {
      const onAbort = () => {
        if (!this.pendingHttp.delete(reqId)) return
        reject(new DOMException("The operation was aborted.", "AbortError"))
      }
      const cleanup = () => {
        params.signal?.removeEventListener("abort", onAbort)
      }
      params.signal?.addEventListener("abort", onAbort, { once: true })

      this.pendingHttp.set(reqId, { resolve, reject, cleanup })
      this.post({
        type: "http.request",
        req_id: reqId,
        method: upperMethod,
        path: safePath,
        headers: sanitizedHeaders,
        ...(params.bodyBase64 !== undefined ? { body_base64: params.bodyBase64 } : {}),
      })
    })
  }

  // ── Channel 2: Native UI Overlays ────────────────────────────────────────────────────────────────────────────

  private resolveAnchor(explicit?: BridgeAnchorRect): BridgeAnchorRect | undefined {
    if (explicit && explicit.width > 0 && explicit.height > 0) {
      return explicit
    }
    if (this.lastInteractionAnchor && Date.now() - this.lastInteractionAnchor.ts < 2000) {
      return this.lastInteractionAnchor.rect
    }
    const active = this.win?.document?.activeElement as HTMLElement | null | undefined
    if (
      active &&
      active !== this.win?.document?.body &&
      active !== this.win?.document?.documentElement &&
      typeof active.getBoundingClientRect === "function"
    ) {
      const r = active.getBoundingClientRect()
      if (r.width > 0 && r.height > 0) {
        return {
          x: Math.round(r.left * 10) / 10,
          y: Math.round(r.top * 10) / 10,
          width: Math.round(r.width * 10) / 10,
          height: Math.round(r.height * 10) / 10,
        }
      }
    }
    return undefined
  }

  uiConfirm(params: {
    title: string
    message?: string
    confirmLabel: string
    cancelLabel?: string
    destructive?: boolean
    anchor?: BridgeAnchorRect
  }): Promise<boolean> {
    const reqId = this.nextId("ui")
    const anchor = this.resolveAnchor(params.anchor)
    return new Promise<boolean>((resolve, reject) => {
      this.pendingUi.set(reqId, {
        resolve: (result) => resolve(result.confirmed === true),
        reject,
      })
      this.post({
        type: "ui.confirm",
        req_id: reqId,
        title: params.title,
        ...(params.message ? { message: params.message } : {}),
        confirm_label: params.confirmLabel,
        ...(params.cancelLabel ? { cancel_label: params.cancelLabel } : {}),
        destructive: Boolean(params.destructive),
        ...(anchor ? { anchor } : {}),
      })
    })
  }

  uiMenu(params: {
    title?: string
    options: NativeMenuOption[]
    anchor?: BridgeAnchorRect
  }): Promise<string | null> {
    const reqId = this.nextId("ui")
    const anchor = this.resolveAnchor(params.anchor)
    return new Promise<string | null>((resolve, reject) => {
      this.pendingUi.set(reqId, {
        resolve: (result) =>
          resolve(typeof result.selected_id === "string" ? result.selected_id : null),
        reject,
      })
      this.post({
        type: "ui.menu",
        req_id: reqId,
        ...(params.title ? { title: params.title } : {}),
        options: params.options,
        ...(anchor ? { anchor } : {}),
      })
    })
  }

  uiPrompt(params: {
    title: string
    message?: string
    placeholder?: string
    initialValue?: string
    confirmLabel?: string
  }): Promise<string | null> {
    const reqId = this.nextId("ui")
    return new Promise<string | null>((resolve, reject) => {
      this.pendingUi.set(reqId, {
        resolve: (result) => {
          if (result.cancelled === true) {
            resolve(null)
          } else {
            resolve(typeof result.value === "string" ? result.value : "")
          }
        },
        reject,
      })
      this.post({
        type: "ui.prompt",
        req_id: reqId,
        title: params.title,
        ...(params.message ? { message: params.message } : {}),
        ...(params.placeholder ? { placeholder: params.placeholder } : {}),
        ...(params.initialValue !== undefined ? { initial_value: params.initialValue } : {}),
        ...(params.confirmLabel ? { confirm_label: params.confirmLabel } : {}),
      })
    })
  }

  uiToast(message: string, tone: ToastTone = "default"): void {
    this.post({ type: "ui.toast", message, tone })
  }

  uiImageViewer(params: {
    title?: string
    dataBase64?: string
    path?: string
    deviceId?: string
  }): void {
    this.post({
      type: "ui.image_viewer",
      ...(params.title ? { title: params.title } : {}),
      ...(params.dataBase64 ? { data_base64: params.dataBase64 } : {}),
      ...(params.path ? { path: params.path } : {}),
      ...(params.deviceId ? { device_id: params.deviceId } : {}),
    })
  }
}

let singletonBridge: MobileBridge | null = null

export function getMobileBridge(): MobileBridge {
  if (!singletonBridge) {
    singletonBridge = new MobileBridge()
  }
  return singletonBridge
}

/** Replace or clear the singleton bridge (for unit tests). */
export function setMobileBridgeForTests(bridge: MobileBridge | null): void {
  singletonBridge = bridge
}
