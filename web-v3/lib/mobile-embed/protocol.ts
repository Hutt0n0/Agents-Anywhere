// `aa.native/3` shared protocol types & security validators.
// Single source of truth on the Web side, 100% aligned with:
//   - `docs/v3/mobile-bridge-v3.md`
//   - `ios-v3/Packages/AAClientCore/Sources/AAClientCore/Bridge/NativeWebBridge.swift`
//   - `android-v3` `:core` `BridgeProtocol`

import type { AapSnapshot, AapWatchEvent, TimelineSlice } from "@/lib/aap/web-client"
import type { DeviceRecord } from "@/lib/types/v3"

export const BRIDGE_PROTOCOL_VERSION = 3 as const
export const BRIDGE_PROTOCOL_ID = "aa.native/3" as const
export const MOBILE_EMBED_BUNDLE_VERSION = "3.0.0"

export const ALLOWED_BRIDGE_SERVICES = new Set<string>([
  "aap.v1.Agents",
  "aap.v1.Sessions",
  "aa.v3.Agents",
  "aa.v3.Device",
  "aa.v3.Terminals",
  "aa.v3.Logs",
  "aa.v3.Previews",
])

export const ALLOWED_HTTP_METHODS = new Set<string>([
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "HEAD",
])

export const FORBIDDEN_HTTP_HEADERS = new Set<string>(["authorization", "host", "cookie"])

export function isAllowedBridgeService(service: string): boolean {
  return ALLOWED_BRIDGE_SERVICES.has(service)
}

/**
 * Validates that `rawPath` is strictly relative to the native host's `serverUrl`
 * (starts with single `/`, no scheme, no `//`, no `..` traversal, no control bytes).
 */
export function validateBridgeRelativePath(rawPath: string): string {
  const trimmed = rawPath.trim()
  for (let i = 0; i < rawPath.length; i++) {
    const code = rawPath.charCodeAt(i)
    if (code < 0x20 || code === 0x7f) {
      throw new Error(`Invalid control character in bridge HTTP path: ${rawPath}`)
    }
  }
  if (!trimmed.startsWith("/") || trimmed.startsWith("//") || trimmed.includes("://")) {
    throw new Error(`Bridge HTTP path must be strictly relative: ${rawPath}`)
  }
  const qIndex = trimmed.indexOf("?")
  const pathOnly = qIndex >= 0 ? trimmed.slice(0, qIndex) : trimmed
  const segments = pathOnly.split("/")
  if (segments.some((seg) => seg === "..")) {
    throw new Error(`Bridge HTTP path must not contain path traversal: ${rawPath}`)
  }
  return trimmed
}

// ── Shared Types ───────────────────────────────────────────────────────────────────────────────────────────────

export interface BridgeInsets {
  top: number
  bottom: number
  left: number
  right: number
}

export type BridgeColorScheme = "light" | "dark"

export interface BridgeTheme {
  scheme: BridgeColorScheme
  insets: BridgeInsets
  font_scale: number
  reduce_motion: boolean
  high_contrast: boolean
}

export type BridgeRouteKind = "chat" | "device" | "device_settings" | "drive" | "panel" | "providers"

export type DeviceSettingsSection = "general" | "permissions" | "encryption"

export interface BridgeRoute {
  kind: BridgeRouteKind
  device_id?: string
  session_id?: string
  tab?: string
  path?: string
  slot_id?: string
  terminal_id?: string
  readonly?: boolean
  encrypted?: boolean
  paired?: boolean
  me?: string
  user_id?: string
  devices?: DeviceRecord[]
}

export interface NativeBarAction {
  id: string
  label: string
  symbol: string
  destructive?: boolean
  disabled?: boolean
}

export interface NativeMenuOption {
  id: string
  label: string
  symbol?: string
  destructive?: boolean
  disabled?: boolean
}

export type HapticKind = "light" | "medium" | "selection" | "success" | "warning" | "error"
export type ToastTone = "default" | "success" | "info" | "warning" | "error"

// ── Native → Web Messages ──────────────────────────────────────────────────────────────────────────────────────

export interface BatchMessage {
  v: 3
  type: "batch"
  messages: NativeToWebMessage[]
}

export interface ChromeThemeMessage extends BridgeTheme {
  v: 3
  type: "chrome.theme"
}

export interface ChromeLocaleMessage {
  v: 3
  type: "chrome.locale"
  locale: string
}

export interface ChromePrefsMessage {
  v: 3
  type: "chrome.prefs"
  detail?: "minimal" | "compact" | "normal" | "verbose"
  send_while_running?: "queue" | "steer"
  auto_reorder_session_on_send?: boolean
  auto_reorder_project_on_send?: boolean
  notifications_enabled?: boolean
  notify_only_when_background?: boolean
  notify_sound?: boolean
  notify_on_approval?: boolean
  notify_on_complete?: boolean
  notify_on_error?: boolean
}

export interface ChromeRouteMessage extends BridgeRoute {
  v: 3
  type: "chrome.route"
}

export interface ChromeActionTriggerMessage {
  v: 3
  type: "chrome.action_trigger"
  action_id: string
  /**
   * One-shot token echoing the `action_nonce` of the `chrome.actions` declaration this tap belongs to. Required for
   * side-effecting actions on any channel whose sender cannot be authenticated by the platform (the browser
   * harness); the native hosts (iOS/Android) reach `window.aa.receive` from the app itself and are trusted by
   * construction, so older native builds that omit it keep working.
   */
  nonce?: string
}

export interface AapSnapshotMessage {
  v: 3
  type: "aap.snapshot"
  device_id: string
  session_id: string
  snapshot: AapSnapshot
}

export interface AapEventMessage {
  v: 3
  type: "aap.event"
  device_id: string
  session_id: string
  event: AapWatchEvent
}

export interface AapOlderMessage {
  v: 3
  type: "aap.older"
  device_id: string
  session_id: string
  slice: TimelineSlice
}

export interface AapCachedMessage {
  v: 3
  type: "aap.cached"
  device_id: string
  session_id: string
  snapshot: AapSnapshot
  stale?: boolean
}

export interface ScrollMessage {
  v: 3
  type: "scroll"
  to: "bottom" | "top"
}

export interface TermKeyMessage {
  v: 3
  type: "term.key"
  key: string
  ctrl?: boolean
  alt?: boolean
  shift?: boolean
}

export interface TermInboundFrameMessage {
  v: 3
  type: "term.snapshot" | "term.output" | "term.control" | "term.rejected" | "term.exit" | "term.closed"
  terminal_id?: string
  id?: string
  [key: string]: unknown
}

export interface RpcUnaryResultMessage {
  v: 3
  type: "rpc.unary.result"
  req_id: string
  ok: boolean
  data?: unknown
  error_code?: string
  error_message?: string
}

export interface RpcStreamFrameMessage {
  v: 3
  type: "rpc.stream.frame"
  stream_id: string
  item: unknown
}

export interface RpcStreamCloseMessage {
  v: 3
  type: "rpc.stream.close"
  stream_id: string
  error_code?: string
  error_message?: string
}

export interface HttpResponseMessage {
  v: 3
  type: "http.response"
  req_id: string
  status: number
  headers: Record<string, string>
  body_base64: string
  body_blob_url?: string
  error?: string
}

export interface UiResultMessage {
  v: 3
  type: "ui.result"
  req_id: string
  result: Record<string, unknown>
}

export type NativeToWebMessage =
  | BatchMessage
  | ChromeThemeMessage
  | ChromeLocaleMessage
  | ChromePrefsMessage
  | ChromeRouteMessage
  | ChromeActionTriggerMessage
  | AapSnapshotMessage
  | AapEventMessage
  | AapOlderMessage
  | AapCachedMessage
  | ScrollMessage
  | TermKeyMessage
  | TermInboundFrameMessage
  | RpcUnaryResultMessage
  | RpcStreamFrameMessage
  | RpcStreamCloseMessage
  | HttpResponseMessage
  | UiResultMessage

export type NonBatchNativeMessage = Exclude<NativeToWebMessage, BatchMessage>

// ── Web → Native Messages ──────────────────────────────────────────────────────────────────────────────────────

export interface ReadyMessage {
  v: 3
  type: "ready"
  version: string
  protocol: typeof BRIDGE_PROTOCOL_ID
  capabilities: string[]
}

export interface ScrollStateMessage {
  v: 3
  type: "scroll_state"
  at_bottom: boolean
  distance: number
}

export interface HapticMessage {
  v: 3
  type: "haptic"
  kind: HapticKind
}

export interface CopyMessage {
  v: 3
  type: "copy"
  text: string
}

export interface ChromeActionsMessage {
  v: 3
  type: "chrome.actions"
  title?: string
  subtitle?: string
  actions: NativeBarAction[]
  /** Fresh one-shot token for the `chrome.action_trigger` taps that answer this declaration. */
  action_nonce?: string
}

export interface ChromeModalMessage {
  v: 3
  type: "chrome.modal"
  open: boolean
}

export interface AapLoadOlderMessage {
  v: 3
  type: "aap.load_older"
  device_id: string
  session_id: string
  before_turn_seq?: number
  epoch?: string
}

export interface AapInteractMessage {
  v: 3
  type: "aap.interact"
  device_id: string
  session_id: string
  interaction_id: string
  action_id: string
  input?: unknown
}

export interface AapOpenSlotMessage {
  v: 3
  type: "aap.open_slot"
  device_id: string
  session_id: string
  slot_id: string
}

export interface NavOpenFileMessage {
  v: 3
  type: "nav.open_file"
  device_id: string
  path: string
  line?: number
}

export interface NavOpenPanelMessage {
  v: 3
  type: "nav.open_panel"
  tab: string
  path?: string
  slot_id?: string
  terminal_id?: string
}

export interface NavOpenPreviewMessage {
  v: 3
  type: "nav.open_preview"
  url: string
}

export interface NavOpenLinkMessage {
  v: 3
  type: "nav.open_link"
  url: string
}

export interface NavOpenDriveMessage {
  v: 3
  type: "nav.open_drive"
  ref?: string
  path?: string
}

export interface NavOpenSessionMessage {
  v: 3
  type: "nav.open_session"
  device_id: string
  session_id: string
}

export interface NavOpenNewSessionMessage {
  v: 3
  type: "nav.open_new_session"
  device_id?: string
  agent_id?: string
  cwd?: string
}

export interface NavOpenDeviceSettingsMessage {
  v: 3
  type: "nav.open_device_settings"
  device_id: string
  section?: DeviceSettingsSection
}

export interface NavPairDeviceMessage {
  v: 3
  type: "nav.pair_device"
  device_id: string
}

export interface BridgeAnchorRect {
  x: number
  y: number
  width: number
  height: number
}

export interface UiConfirmMessage {
  v: 3
  type: "ui.confirm"
  req_id: string
  title: string
  message?: string
  confirm_label: string
  cancel_label?: string
  destructive: boolean
  anchor?: BridgeAnchorRect
}

export interface UiMenuMessage {
  v: 3
  type: "ui.menu"
  req_id: string
  title?: string
  options: NativeMenuOption[]
  anchor?: BridgeAnchorRect
}

export interface UiPromptMessage {
  v: 3
  type: "ui.prompt"
  req_id: string
  title: string
  message?: string
  placeholder?: string
  initial_value?: string
  confirm_label?: string
}

export interface UiToastMessage {
  v: 3
  type: "ui.toast"
  message: string
  tone: ToastTone
}

export interface UiImageViewerMessage {
  v: 3
  type: "ui.image_viewer"
  title?: string
  data_base64?: string
  path?: string
  device_id?: string
}

export interface RpcUnaryMessage {
  v: 3
  type: "rpc.unary"
  req_id: string
  device_id: string
  service: string
  method: string
  payload: Record<string, unknown>
}

export interface RpcStreamOpenMessage {
  v: 3
  type: "rpc.stream.open"
  stream_id: string
  device_id: string
  service: string
  method: string
  payload: Record<string, unknown>
}

export interface RpcStreamCancelMessage {
  v: 3
  type: "rpc.stream.cancel"
  stream_id: string
}

export interface HttpRequestMessage {
  v: 3
  type: "http.request"
  req_id: string
  method: string
  path: string
  headers: Record<string, string>
  body_base64?: string
}

export interface TermOutboundMessage {
  v: 3
  type: "term.attach" | "term.detach" | "term.input" | "term.resize" | "term.claim" | "term.release"
  terminal_id: string
  device_id?: string
  [key: string]: unknown
}

export type WebToNativeMessage =
  | ReadyMessage
  | ScrollStateMessage
  | HapticMessage
  | CopyMessage
  | ChromeActionsMessage
  | ChromeModalMessage
  | AapLoadOlderMessage
  | AapInteractMessage
  | AapOpenSlotMessage
  | NavOpenFileMessage
  | NavOpenPanelMessage
  | NavOpenPreviewMessage
  | NavOpenLinkMessage
  | NavOpenDriveMessage
  | NavOpenSessionMessage
  | NavOpenNewSessionMessage
  | NavOpenDeviceSettingsMessage
  | NavPairDeviceMessage
  | UiConfirmMessage
  | UiMenuMessage
  | UiPromptMessage
  | UiToastMessage
  | UiImageViewerMessage
  | RpcUnaryMessage
  | RpcStreamOpenMessage
  | RpcStreamCancelMessage
  | HttpRequestMessage
  | TermOutboundMessage

export type WebToNativePayload = WebToNativeMessage extends infer M
  ? M extends { v: 3 }
    ? Omit<M, "v">
    : never
  : never

export const MAX_BATCH_MESSAGES = 256
const MAX_STRING_FIELD = 512
const MAX_NONCE_FIELD = 128

/** Every native→web message type of `aa.native/3`. Exhaustive by construction: the union below is checked against it. */
export const NATIVE_TO_WEB_MESSAGE_TYPES = [
  "batch",
  "chrome.theme",
  "chrome.locale",
  "chrome.prefs",
  "chrome.route",
  "chrome.action_trigger",
  "aap.snapshot",
  "aap.event",
  "aap.older",
  "aap.cached",
  "scroll",
  "term.key",
  "term.snapshot",
  "term.output",
  "term.control",
  "term.rejected",
  "term.exit",
  "term.closed",
  "rpc.unary.result",
  "rpc.stream.frame",
  "rpc.stream.close",
  "http.response",
  "ui.result",
] as const

export type NativeToWebMessageType = (typeof NATIVE_TO_WEB_MESSAGE_TYPES)[number]

/**
 * Compile-time coverage guard. Its constraint only accepts a `NativeToWebMessageType`, and `parseNativeMessage`
 * feeds it `NonBatchNativeMessage["type"]`: adding a native→web message type to the union without adding it to
 * `NATIVE_TO_WEB_MESSAGE_TYPES` (and therefore to the validator) fails typecheck instead of silently dropping the
 * message at runtime.
 */
type NativeTypeCoverage<T extends NativeToWebMessageType> = T

const NATIVE_TO_WEB_TYPE_SET: ReadonlySet<string> = new Set(NATIVE_TO_WEB_MESSAGE_TYPES)

/**
 * Shape of an action id: lowercase words joined by `.`, `_` or `-` (`profile.save`, `open`, `new-folder`), the form
 * every `chrome.actions` declaration in this app uses. It is not the allowlist itself — the bridge accepts only ids
 * it declared — but it rejects arbitrary attacker strings early, before they reach a subscriber.
 */
export const CHROME_ACTION_ID_PATTERN = /^[a-z][a-z0-9]*(?:[._:-][a-z0-9]+)*$/
const MAX_ACTION_ID_LENGTH = 64

/** Opaque one-shot token format (a UUID from `lib/crypto/webcrypto`, or any 8–128 char token). */
export const BRIDGE_NONCE_PATTERN = /^[A-Za-z0-9_-]{8,128}$/

/** Actions that write or apply model-gateway configuration: they change what every agent run is sent. */
export const SIDE_EFFECTING_CHROME_ACTION_IDS: ReadonlySet<string> = new Set([
  "profile.save",
  "profile.apply",
])

const TERM_FRAME_TYPES: ReadonlySet<string> = new Set([
  "term.snapshot",
  "term.output",
  "term.control",
  "term.rejected",
  "term.exit",
  "term.closed",
])

const BRIDGE_ROUTE_KINDS: ReadonlySet<string> = new Set([
  "chat",
  "device",
  "device_settings",
  "drive",
  "panel",
  "providers",
])

const BRIDGE_COLOR_SCHEMES: ReadonlySet<string> = new Set(["light", "dark"])
const CHROME_DETAILS: ReadonlySet<string> = new Set(["minimal", "compact", "normal", "verbose"])
const SEND_WHILE_RUNNING: ReadonlySet<string> = new Set(["queue", "steer"])
const SCROLL_TARGETS: ReadonlySet<string> = new Set(["bottom", "top"])

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

function isBoundedString(value: unknown, max = MAX_STRING_FIELD): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= max
}

function isOptionalBoundedString(value: unknown, max = MAX_STRING_FIELD): boolean {
  return value === undefined || isBoundedString(value, max)
}

function isOptionalBoolean(value: unknown): boolean {
  return value === undefined || typeof value === "boolean"
}

function isOptionalOneOf(value: unknown, allowed: ReadonlySet<string>): boolean {
  return value === undefined || (typeof value === "string" && allowed.has(value))
}

function isIdentity(value: unknown): value is string {
  return isBoundedString(value, 256)
}

/** Validate a `chrome.theme` payload (also used for the theme carried by other chrome messages). */
function isValidTheme(rec: Record<string, unknown>): boolean {
  if (typeof rec.scheme !== "string" || !BRIDGE_COLOR_SCHEMES.has(rec.scheme)) return false
  if (typeof rec.font_scale !== "number" || !Number.isFinite(rec.font_scale)) return false
  if (typeof rec.reduce_motion !== "boolean" || typeof rec.high_contrast !== "boolean") return false
  const insets = rec.insets
  if (!isRecord(insets)) return false
  for (const key of ["top", "bottom", "left", "right"] as const) {
    if (typeof insets[key] !== "number" || !Number.isFinite(insets[key])) return false
  }
  return true
}

function isValidRoute(rec: Record<string, unknown>): boolean {
  if (typeof rec.kind !== "string" || !BRIDGE_ROUTE_KINDS.has(rec.kind)) return false
  for (const key of [
    "device_id",
    "session_id",
    "tab",
    "path",
    "slot_id",
    "terminal_id",
    "me",
    "user_id",
  ] as const) {
    if (!isOptionalBoundedString(rec[key], 2048)) return false
  }
  for (const key of ["readonly", "encrypted", "paired"] as const) {
    if (!isOptionalBoolean(rec[key])) return false
  }
  if (rec.devices !== undefined && !Array.isArray(rec.devices)) return false
  return true
}

function isValidChromePrefs(rec: Record<string, unknown>): boolean {
  if (!isOptionalOneOf(rec.detail, CHROME_DETAILS)) return false
  if (!isOptionalOneOf(rec.send_while_running, SEND_WHILE_RUNNING)) return false
  for (const key of [
    "auto_reorder_session_on_send",
    "auto_reorder_project_on_send",
    "notifications_enabled",
    "notify_only_when_background",
    "notify_sound",
    "notify_on_approval",
    "notify_on_complete",
    "notify_on_error",
  ] as const) {
    if (!isOptionalBoolean(rec[key])) return false
  }
  return true
}

/** `chrome.action_trigger`: the one message that can make the web app act, so its fields are checked tightly. */
function isValidChromeActionTrigger(rec: Record<string, unknown>): boolean {
  const actionId = rec.action_id
  if (
    typeof actionId !== "string" ||
    actionId.length === 0 ||
    actionId.length > MAX_ACTION_ID_LENGTH ||
    !CHROME_ACTION_ID_PATTERN.test(actionId)
  ) {
    return false
  }
  if (rec.nonce === undefined) return true
  return (
    typeof rec.nonce === "string" &&
    rec.nonce.length <= MAX_NONCE_FIELD &&
    BRIDGE_NONCE_PATTERN.test(rec.nonce)
  )
}

function isValidSessionEnvelope(rec: Record<string, unknown>, payloadKey: string): boolean {
  if (!isIdentity(rec.device_id) || !isIdentity(rec.session_id)) return false
  if (rec[payloadKey] === undefined) return false
  return isRecord(rec[payloadKey])
}

function validateNonBatchMessage(rec: Record<string, unknown>, type: NativeTypeCoverage<NonBatchNativeMessage["type"]>): boolean {
  if (type === "chrome.theme") return isValidTheme(rec)
  if (type === "chrome.locale") return isBoundedString(rec.locale, 64)
  if (type === "chrome.prefs") return isValidChromePrefs(rec)
  if (type === "chrome.route") return isValidRoute(rec)
  if (type === "chrome.action_trigger") return isValidChromeActionTrigger(rec)
  if (type === "aap.snapshot" || type === "aap.cached") {
    if (!isValidSessionEnvelope(rec, "snapshot")) return false
    return type === "aap.cached" ? isOptionalBoolean(rec.stale) : true
  }
  if (type === "aap.event") return isValidSessionEnvelope(rec, "event")
  if (type === "aap.older") return isValidSessionEnvelope(rec, "slice")
  if (type === "scroll") return typeof rec.to === "string" && SCROLL_TARGETS.has(rec.to)
  if (type === "term.key") {
    if (!isBoundedString(rec.key, 64)) return false
    return isOptionalBoolean(rec.ctrl) && isOptionalBoolean(rec.alt) && isOptionalBoolean(rec.shift)
  }
  if (TERM_FRAME_TYPES.has(type)) {
    return isOptionalBoundedString(rec.terminal_id, 256) && isOptionalBoundedString(rec.id, 256)
  }
  if (type === "rpc.unary.result") {
    if (!isBoundedString(rec.req_id, 256) || typeof rec.ok !== "boolean") return false
    return isOptionalBoundedString(rec.error_code, 256) && isOptionalBoundedString(rec.error_message, 2048)
  }
  if (type === "rpc.stream.frame") {
    return isBoundedString(rec.stream_id, 256) && rec.item !== undefined
  }
  if (type === "rpc.stream.close") {
    if (!isBoundedString(rec.stream_id, 256)) return false
    return isOptionalBoundedString(rec.error_code, 256) && isOptionalBoundedString(rec.error_message, 2048)
  }
  if (type === "http.response") {
    if (!isBoundedString(rec.req_id, 256)) return false
    if (typeof rec.status !== "number" || !Number.isFinite(rec.status)) return false
    if (rec.headers !== undefined && !isRecord(rec.headers)) return false
    if (rec.body_base64 !== undefined && typeof rec.body_base64 !== "string") return false
    return isOptionalBoundedString(rec.body_blob_url, 4096) && isOptionalBoundedString(rec.error, 2048)
  }
  if (type === "ui.result") {
    return isBoundedString(rec.req_id, 256) && (rec.result === undefined || isRecord(rec.result))
  }
  // Unknown types are rejected: the switch above must stay exhaustive with NATIVE_TO_WEB_MESSAGE_TYPES.
  return false
}

/**
 * Parse and validate a native→web message. Returns `null` for anything that is not a well-formed message of a
 * known type; callers must treat `null` as "drop silently".
 */
export function parseNativeMessage(raw: unknown): NativeToWebMessage | null {
  let obj: unknown = raw
  if (typeof raw === "string") {
    try {
      obj = JSON.parse(raw)
    } catch {
      return null
    }
  }
  if (!isRecord(obj)) return null
  const rec = obj as Record<string, unknown>
  if (rec.v !== BRIDGE_PROTOCOL_VERSION || typeof rec.type !== "string" || !rec.type) {
    return null
  }
  if (!NATIVE_TO_WEB_TYPE_SET.has(rec.type)) return null
  if (rec.type === "batch") {
    const messages = rec.messages
    if (!Array.isArray(messages) || messages.length > MAX_BATCH_MESSAGES) return null
    // Nested batches are not part of the protocol (the native host coalesces one frame into one batch).
    for (const inner of messages) {
      if (!isRecord(inner) || inner.type === "batch") return null
    }
    return rec as unknown as NativeToWebMessage
  }
  if (!validateNonBatchMessage(rec, rec.type as NativeTypeCoverage<NonBatchNativeMessage["type"]>)) return null
  return rec as unknown as NativeToWebMessage
}
