// Regression tests for `aa.native/3` message authentication.
//
// The bridge used to accept any object with `v: 3` from `window.postMessage`, with no `origin`/`source` check. A
// sandboxed HTML preview (`allow-scripts`, opaque origin) in the workbench could `parent.postMessage(...)` a forged
// `chrome.action_trigger` and make the app run `profile.save`/`profile.apply` — which push model-gateway
// configuration. These tests pin the three rules that close it: the browser channel is opt-in, only `window.parent`
// on an allow-listed origin may speak on it, and a side-effecting action needs a declared action id plus the
// one-shot nonce the web itself issued.
import { describe, expect, it } from "vitest"

import {
  harnessAllowedOrigins,
  isBrowserHarnessChannelEnabled,
  MobileBridge,
  resolveHarnessTargetOrigin,
  type BridgeTransportKind,
} from "@/lib/mobile-embed/bridge"
import {
  BRIDGE_PROTOCOL_VERSION,
  CHROME_ACTION_ID_PATTERN,
  MAX_BATCH_MESSAGES,
  NATIVE_TO_WEB_MESSAGE_TYPES,
  parseNativeMessage,
  type WebToNativeMessage,
} from "@/lib/mobile-embed/protocol"

const OWN_ORIGIN = "https://app.example.test"

interface FakeWindow {
  location: { origin: string; search: string }
  parent: unknown
  postMessage: (message: unknown, targetOrigin: string) => void
  addEventListener: (type: string, listener: (ev: unknown) => void) => void
  removeEventListener: (type: string, listener: (ev: unknown) => void) => void
}

function fakeWindow(options: { origin?: string; search?: string } = {}) {
  const listeners = new Map<string, Set<(ev: unknown) => void>>()
  const win: FakeWindow = {
    location: { origin: options.origin ?? OWN_ORIGIN, search: options.search ?? "" },
    parent: null,
    postMessage: () => {},
    addEventListener: (type, listener) => {
      let set = listeners.get(type)
      if (!set) listeners.set(type, (set = new Set()))
      set.add(listener)
    },
    removeEventListener: (type, listener) => void listeners.get(type)?.delete(listener),
  }
  win.parent = win
  return { win, listeners }
}

/** Deliver a `window.postMessage` event as the browser would. */
function post(win: FakeWindow, listeners: Map<string, Set<(ev: unknown) => void>>, event: {
  data: unknown
  source?: unknown
  origin?: string
}) {
  for (const listener of listeners.get("message") ?? []) {
    listener(event)
  }
}

function opsBridge(win: FakeWindow, extra: { harness?: boolean } = {}) {
  const sent: WebToNativeMessage[] = []
  const bridge = new MobileBridge({
    window: win as unknown as Window,
    transport: "ios" as BridgeTransportKind,
    harness: extra.harness ?? true,
    send: (message) => sent.push(message),
  })
  const triggers: string[] = []
  bridge.on("chrome.action_trigger", (msg) => triggers.push(msg.action_id))
  // The nonce the web itself issued with the latest `chrome.actions` declaration.
  const nonce = () => {
    for (let i = sent.length - 1; i >= 0; i--) {
      const message = sent[i]
      if (message.type === "chrome.actions") return message.action_nonce
    }
    return undefined
  }
  return { bridge, triggers, sent, nonce }
}

describe("browser harness channel is opt-in and authenticated", () => {
  it("binds no window message listener by default (mobile WebView uses window.aa.receive)", () => {
    const { win, listeners } = fakeWindow()
    new MobileBridge({ window: win as unknown as Window, transport: "ios", send: () => {} })
    expect(listeners.get("message")).toBeUndefined()
    expect(isBrowserHarnessChannelEnabled(win as unknown as Window)).toBe(false)
  })

  it("enables the channel for ?harness=1 or the explicit build flag", () => {
    const { win } = fakeWindow({ search: "?harness=1" })
    expect(isBrowserHarnessChannelEnabled(win as unknown as Window)).toBe(true)
    const other = fakeWindow({ search: "?harness=0" })
    expect(isBrowserHarnessChannelEnabled(other.win as unknown as Window)).toBe(false)
  })

  it("ignores a forged message from a sandboxed child frame (source is not window.parent)", () => {
    const { win, listeners } = fakeWindow({ search: "?harness=1" })
    const { bridge, triggers, nonce } = opsBridge(win)
    bridge.setChromeActions({ actions: [{ id: "profile.save", label: "Save", symbol: "checkmark" }] })
    const issued = nonce()

    // The HTML preview iframe: opaque origin, and `source` is the iframe window, not the parent.
    post(win, listeners, {
      data: { v: BRIDGE_PROTOCOL_VERSION, type: "chrome.action_trigger", action_id: "profile.save", nonce: issued },
      source: { fake: "sandboxed-iframe" },
      origin: "null",
    })
    expect(triggers).toEqual([])
  })

  it("ignores a message from the right window but a foreign origin", () => {
    const { win, listeners } = fakeWindow({ search: "?harness=1" })
    const { bridge, triggers, sent } = opsBridge(win)
    bridge.setChromeActions({ actions: [{ id: "profile.save", label: "Save", symbol: "checkmark" }] })
    post(win, listeners, {
      data: { v: BRIDGE_PROTOCOL_VERSION, type: "chrome.action_trigger", action_id: "profile.save" },
      source: win.parent,
      origin: "https://evil.example",
    })
    expect(triggers).toEqual([])
    expect(sent.some((m) => m.type === "chrome.actions")).toBe(true)
  })

  it("ignores a message that names no source or no origin at all", () => {
    const { win, listeners } = fakeWindow({ search: "?harness=1" })
    const { bridge, triggers } = opsBridge(win)
    bridge.setChromeActions({ actions: [{ id: "profile.save", label: "Save", symbol: "checkmark" }] })
    const data = { v: BRIDGE_PROTOCOL_VERSION, type: "chrome.action_trigger", action_id: "profile.save" }
    post(win, listeners, { data })
    post(win, listeners, { data, source: win.parent })
    post(win, listeners, { data, origin: OWN_ORIGIN })
    post(win, listeners, { data, source: win.parent, origin: "null" })
    expect(triggers).toEqual([])
  })

  it("accepts the embedding page on an allow-listed origin", () => {
    const { win, listeners } = fakeWindow({ search: "?harness=1" })
    const { bridge } = opsBridge(win)
    const routes: string[] = []
    bridge.on("chrome.route", (msg) => routes.push(msg.kind))
    post(win, listeners, {
      data: { v: BRIDGE_PROTOCOL_VERSION, type: "chrome.route", kind: "chat", device_id: "dev_1" },
      source: win.parent,
      origin: OWN_ORIGIN,
    })
    expect(routes).toEqual(["chat"])
  })
})

describe("side-effecting chrome actions need a declared id and a one-shot nonce", () => {
  it("drops an action id this bridge never declared", () => {
    const { win, listeners } = fakeWindow({ search: "?harness=1" })
    const { triggers } = opsBridge(win)
    post(win, listeners, {
      data: { v: BRIDGE_PROTOCOL_VERSION, type: "chrome.action_trigger", action_id: "profile.save" },
      source: win.parent,
      origin: OWN_ORIGIN,
    })
    expect(triggers).toEqual([])
  })

  it("accepts a declared action only with the issued nonce, and consumes it", () => {
    const { win, listeners } = fakeWindow({ search: "?harness=1" })
    const { bridge, triggers, nonce } = opsBridge(win)
    bridge.setChromeActions({
      title: "Providers",
      actions: [{ id: "profile.save", label: "Save", symbol: "checkmark" }],
    })
    const issued = nonce()
    expect(issued).toBeTruthy()

    const send = (value?: string) =>
      post(win, listeners, {
        data: {
          v: BRIDGE_PROTOCOL_VERSION,
          type: "chrome.action_trigger",
          action_id: "profile.save",
          ...(value ? { nonce: value } : {}),
        },
        source: win.parent,
        origin: OWN_ORIGIN,
      })

    send("not-the-nonce") // wrong nonce → ignored
    send() // missing nonce → ignored on the harness channel
    expect(triggers).toEqual([])

    send(issued) // correct nonce → accepted
    expect(triggers).toEqual(["profile.save"])

    send(issued) // replay of the same one-shot token → ignored
    expect(triggers).toEqual(["profile.save"])
  })

  it("re-issues a nonce on every declaration", () => {
    const { win } = fakeWindow({ search: "?harness=1" })
    const { bridge, nonce } = opsBridge(win)
    bridge.setChromeActions({ actions: [{ id: "profile.save", label: "Save", symbol: "checkmark" }] })
    const first = nonce()
    bridge.setChromeActions({ actions: [{ id: "profile.save", label: "Save", symbol: "checkmark" }] })
    const second = nonce()
    expect(first).not.toBe(second)
  })

  it("keeps the native host working without a nonce (shipped iOS/Android builds)", () => {
    const { bridge, triggers, nonce } = opsBridge(fakeWindow().win, { harness: false })
    bridge.setChromeActions({ actions: [{ id: "profile.save", label: "Save", symbol: "checkmark" }] })
    const issued = nonce()
    // `window.aa.receive` is reachable only by the native host.
    bridge.receive({
      v: BRIDGE_PROTOCOL_VERSION,
      type: "chrome.action_trigger",
      action_id: "profile.save",
    })
    expect(triggers).toEqual(["profile.save"])
    // A nonce that is present must still be the issued one.
    bridge.receive({
      v: BRIDGE_PROTOCOL_VERSION,
      type: "chrome.action_trigger",
      action_id: "profile.save",
      nonce: "bogus-nonce-value",
    })
    expect(triggers).toEqual(["profile.save"])
    bridge.receive({
      v: BRIDGE_PROTOCOL_VERSION,
      type: "chrome.action_trigger",
      action_id: "profile.save",
      nonce: issued,
    })
    expect(triggers).toEqual(["profile.save", "profile.save"])
  })

  it("can require a nonce on the native channel too (forward-compatible switch)", () => {
    const { win } = fakeWindow()
    const sent: WebToNativeMessage[] = []
    const bridge = new MobileBridge({
      window: win as unknown as Window,
      transport: "ios",
      harness: false,
      requireActionNonce: true,
      send: (message) => sent.push(message),
    })
    const triggers: string[] = []
    bridge.on("chrome.action_trigger", (msg) => triggers.push(msg.action_id))
    bridge.setChromeActions({ actions: [{ id: "profile.apply", label: "Apply", symbol: "checkmark" }] })
    const issued = sent.find((m) => m.type === "chrome.actions")?.action_nonce
    bridge.receive({ v: BRIDGE_PROTOCOL_VERSION, type: "chrome.action_trigger", action_id: "profile.apply" })
    expect(triggers).toEqual([])
    bridge.receive({
      v: BRIDGE_PROTOCOL_VERSION,
      type: "chrome.action_trigger",
      action_id: "profile.apply",
      nonce: issued,
    })
    expect(triggers).toEqual(["profile.apply"])
  })
})

describe("outbound messages are addressed, not broadcast", () => {
  it("never posts to '*' on the browser harness channel", () => {
    const posted: [unknown, string][] = []
    const { win } = fakeWindow({ search: "?harness=1&harness_origin=https://harness.example.test" })
    win.postMessage = (message, targetOrigin) => posted.push([message, targetOrigin])
    const bridge = new MobileBridge({ window: win as unknown as Window, transport: "iframe" })
    bridge.setChromeActions({ actions: [] })
    expect(posted.length).toBeGreaterThan(0)
    for (const [, targetOrigin] of posted) {
      expect(targetOrigin).toBe("https://harness.example.test")
    }
  })

  it("drops the message when the embedding origin cannot be known", () => {
    const posted: [unknown, string][] = []
    const { win } = fakeWindow() // no harness_origin, no document.referrer
    win.postMessage = (message, targetOrigin) => posted.push([message, targetOrigin])
    const bridge = new MobileBridge({ window: win as unknown as Window, transport: "iframe" })
    bridge.setChromeActions({ actions: [] })
    expect(posted).toEqual([])
  })

  it("resolves origins from explicit options and the query", () => {
    expect(resolveHarnessTargetOrigin(null, "https://one.example.test")).toBe("https://one.example.test")
    const { win } = fakeWindow({ search: "?harness_origin=https://two.example.test" })
    expect(resolveHarnessTargetOrigin(win as unknown as Window)).toBe("https://two.example.test")
    expect(resolveHarnessTargetOrigin(null, "not a url")).toBeNull()
    expect([...(harnessAllowedOrigins(win as unknown as Window))]).toEqual([
      OWN_ORIGIN,
      "https://two.example.test",
    ])
  })
})

describe("parseNativeMessage validates fields, not just the version", () => {
  const actionIds = (raw: unknown) => parseNativeMessage(raw)

  it("rejects a type outside the known enum", () => {
    expect(actionIds({ v: 3, type: "profile.save" })).toBeNull()
    expect(actionIds({ v: 3, type: "chrome.action_trigger; DROP" })).toBeNull()
    expect(actionIds({ v: 3, type: "__proto__" })).toBeNull()
  })

  it("rejects a chrome.action_trigger whose action id is not an action id", () => {
    expect(parseNativeMessage({ v: 3, type: "chrome.action_trigger", action_id: "../../etc/passwd" })).toBeNull()
    expect(parseNativeMessage({ v: 3, type: "chrome.action_trigger", action_id: "" })).toBeNull()
    expect(parseNativeMessage({ v: 3, type: "chrome.action_trigger", action_id: "A".repeat(200) })).toBeNull()
    expect(
      parseNativeMessage({ v: 3, type: "chrome.action_trigger", action_id: "profile.save", nonce: "x" })
    ).toBeNull()
    expect(parseNativeMessage({ v: 3, type: "chrome.action_trigger", action_id: "profile.save" })).toMatchObject({
      action_id: "profile.save",
    })
  })

  it("rejects malformed payloads of known types", () => {
    expect(parseNativeMessage({ v: 3, type: "scroll", to: "sideways" })).toBeNull()
    expect(parseNativeMessage({ v: 3, type: "chrome.locale" })).toBeNull()
    expect(parseNativeMessage({ v: 3, type: "http.response", req_id: "r1" })).toBeNull()
    expect(parseNativeMessage({ v: 3, type: "aap.snapshot", device_id: "d", session_id: "s" })).toBeNull()
    expect(parseNativeMessage({ v: 3, type: "rpc.unary.result", req_id: "r1", ok: "yes" })).toBeNull()
    expect(parseNativeMessage({ v: 3, type: "chrome.theme", scheme: "neon" })).toBeNull()
    expect(parseNativeMessage({ v: 3, type: "chrome.route", kind: "admin" })).toBeNull()
  })

  it("still accepts the messages the app really sends", () => {
    const valid = [
      { v: 3, type: "chrome.theme", scheme: "dark", insets: { top: 1, bottom: 2, left: 0, right: 0 }, font_scale: 1, reduce_motion: false, high_contrast: false },
      { v: 3, type: "chrome.locale", locale: "zh-CN" },
      { v: 3, type: "chrome.prefs", detail: "compact", notify_sound: true },
      { v: 3, type: "chrome.route", kind: "chat", device_id: "dev_1", session_id: "s1", paired: true },
      { v: 3, type: "chrome.action_trigger", action_id: "profile.save" },
      { v: 3, type: "scroll", to: "bottom" },
      { v: 3, type: "term.key", key: "Escape" },
      { v: 3, type: "term.output", terminal_id: "t1", data: "ls" },
      { v: 3, type: "rpc.unary.result", req_id: "r1", ok: true, data: { any: "shape" } },
      { v: 3, type: "rpc.stream.frame", stream_id: "s1", item: { seq: 1 } },
      { v: 3, type: "rpc.stream.close", stream_id: "s1" },
      { v: 3, type: "http.response", req_id: "r1", status: 200, headers: {}, body_base64: "" },
      { v: 3, type: "ui.result", req_id: "r1", result: { selected_id: "open" } },
      { v: 3, type: "aap.snapshot", device_id: "d", session_id: "s", snapshot: {} },
    ]
    for (const message of valid) expect(parseNativeMessage(message)).not.toBeNull()
    // Batches unpack, but a nested batch is not part of the protocol.
    expect(parseNativeMessage({ v: 3, type: "batch", messages: [{ v: 3, type: "scroll", to: "top" }] })).not.toBeNull()
    expect(
      parseNativeMessage({ v: 3, type: "batch", messages: [{ v: 3, type: "batch", messages: [] }] })
    ).toBeNull()
    expect(
      parseNativeMessage({ v: 3, type: "batch", messages: new Array(MAX_BATCH_MESSAGES + 1).fill({ v: 3, type: "scroll", to: "top" }) })
    ).toBeNull()
  })

  it("keeps the exported type list and the action-id shape in sync with what the app declares", () => {
    expect(NATIVE_TO_WEB_MESSAGE_TYPES).toContain("chrome.action_trigger")
    expect(CHROME_ACTION_ID_PATTERN.test("profile.save")).toBe(true)
    expect(CHROME_ACTION_ID_PATTERN.test("profile.apply")).toBe(true)
    expect(CHROME_ACTION_ID_PATTERN.test("new-folder")).toBe(true)
    expect(CHROME_ACTION_ID_PATTERN.test("profile save")).toBe(false)
  })
})

describe("receive() drops forged batches too", () => {
  it("does not dispatch a forged action carried inside a batch", () => {
    const { win, listeners } = fakeWindow({ search: "?harness=1" })
    const { bridge, triggers } = opsBridge(win)
    bridge.setChromeActions({ actions: [{ id: "profile.save", label: "Save", symbol: "checkmark" }] })
    post(win, listeners, {
      data: {
        v: BRIDGE_PROTOCOL_VERSION,
        type: "batch",
        messages: [{ v: BRIDGE_PROTOCOL_VERSION, type: "chrome.action_trigger", action_id: "profile.save" }],
      },
      source: { fake: "sandboxed-iframe" },
      origin: "null",
    })
    expect(triggers).toEqual([])
  })
})
