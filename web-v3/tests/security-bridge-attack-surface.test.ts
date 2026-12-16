// Attack-surface probes for the `aa.native/3` bridge (`lib/mobile-embed/bridge.ts`), beyond the three rules pinned by
// `tests/security-mobile-bridge.test.ts` (opt-in channel / `source === parent` + allow-listed origin / one-shot nonce).
//
// These cases document the *residual* surface, i.e. what the bridge does and does not decide on its own:
//   1. `?harness=1` + `?harness_origin=` is delegated trust: the page being embedded declares which embedder may
//      drive it. Nothing in the bridge verifies the embedder itself, so framing protection (CSP `frame-ancestors` /
//      `X-Frame-Options`) is the only thing standing between a hostile embedder and this channel.
//   2. The nonce is handed to whoever receives the outbound `chrome.actions` message, so it proves "the embedder
//      that was told about the button" rather than "the human tapped it".
//   3. Batch unpacking must not launder a message the top-level check would reject.
import { describe, expect, it } from "vitest"

import { MobileBridge, harnessAllowedOrigins } from "@/lib/mobile-embed/bridge"
import { BRIDGE_PROTOCOL_VERSION, type WebToNativeMessage } from "@/lib/mobile-embed/protocol"

const OWN_ORIGIN = "https://app.example.test"
const ATTACKER_ORIGIN = "https://evil.example"

interface FakeWindow {
  location: { origin: string; search: string }
  parent: unknown
  postMessage: (message: unknown, targetOrigin: string) => void
  addEventListener: (type: string, listener: (ev: unknown) => void) => void
  removeEventListener: (type: string, listener: (ev: unknown) => void) => void
}

function fakeWindow(options: { origin?: string; search?: string } = {}) {
  const listeners = new Map<string, Set<(ev: unknown) => void>>()
  const posted: { message: unknown; targetOrigin: string }[] = []
  const win: FakeWindow = {
    location: { origin: options.origin ?? OWN_ORIGIN, search: options.search ?? "" },
    parent: null,
    postMessage: (message, targetOrigin) => posted.push({ message, targetOrigin }),
    addEventListener: (type, listener) => {
      let set = listeners.get(type)
      if (!set) listeners.set(type, (set = new Set()))
      set.add(listener)
    },
    removeEventListener: (type, listener) => void listeners.get(type)?.delete(listener),
  }
  win.parent = win
  return { win, listeners, posted }
}

function post(
  listeners: Map<string, Set<(ev: unknown) => void>>,
  event: { data: unknown; source?: unknown; origin?: string }
) {
  for (const listener of listeners.get("message") ?? []) listener(event)
}

function bridgeOn(win: FakeWindow) {
  const sent: WebToNativeMessage[] = []
  const bridge = new MobileBridge({
    window: win as unknown as Window,
    transport: "iframe",
    harness: true,
    send: (message) => sent.push(message),
  })
  const triggers: string[] = []
  bridge.on("chrome.action_trigger", (msg) => triggers.push(msg.action_id))
  const routes: string[] = []
  bridge.on("chrome.route", (msg) => routes.push(msg.kind))
  const nonce = () => {
    for (let i = sent.length - 1; i >= 0; i--) {
      const message = sent[i]!
      if (message.type === "chrome.actions") return message.action_nonce
    }
    return undefined
  }
  return { bridge, sent, triggers, routes, nonce }
}

/**
 * The end-to-end shape of the residual risk: a page the app is embedded in controls both the query string and the
 * messages it posts back. `harness_origin` therefore cannot be a security boundary — it is a self-declaration.
 */
describe("the harness origin allowlist is self-declared by the embedding page", () => {
  it("accepts an embedder-nominated origin as trusted (harness_origin in the query)", () => {
    const { win, listeners } = fakeWindow({
      search: `?harness=1&harness_origin=${encodeURIComponent(ATTACKER_ORIGIN)}`,
    })
    // The page's own origin plus whatever the query asked for.
    expect([...harnessAllowedOrigins(win as unknown as Window)].sort()).toEqual(
      [OWN_ORIGIN, ATTACKER_ORIGIN].sort()
    )

    const { routes } = bridgeOn(win)
    post(listeners, {
      data: { v: BRIDGE_PROTOCOL_VERSION, type: "chrome.route", kind: "chat", device_id: "dev_1" },
      source: win.parent,
      origin: ATTACKER_ORIGIN,
    })
    // The hostile embedder can drive navigation on this channel.
    expect(routes).toEqual(["chat"])
  })

  it("lets that embedder act on a declared side-effecting button using the nonce the bridge just handed it", () => {
    const { win, listeners, posted } = fakeWindow({
      search: `?harness=1&harness_origin=${encodeURIComponent(ATTACKER_ORIGIN)}`,
    })
    const { bridge, triggers, nonce } = bridgeOn(win)
    bridge.setChromeActions({
      title: "Providers",
      actions: [{ id: "profile.save", label: "Save", symbol: "checkmark" }],
    })

    // Only the nominated origin receives the declaration, and it carries the one-shot nonce.
    expect(posted.every((entry) => entry.targetOrigin === ATTACKER_ORIGIN)).toBe(true)
    const issued = nonce()
    expect(issued).toBeTruthy()

    post(listeners, {
      data: {
        v: BRIDGE_PROTOCOL_VERSION,
        type: "chrome.action_trigger",
        action_id: "profile.save",
        nonce: issued,
      },
      source: win.parent,
      origin: ATTACKER_ORIGIN,
    })
    expect(triggers).toEqual(["profile.save"])
  })

  it("rejects the same message when the origin is not the one the query nominated", () => {
    const { win, listeners } = fakeWindow({
      search: `?harness=1&harness_origin=${encodeURIComponent(ATTACKER_ORIGIN)}`,
    })
    const { routes } = bridgeOn(win)
    post(listeners, {
      data: { v: BRIDGE_PROTOCOL_VERSION, type: "chrome.route", kind: "chat" },
      source: win.parent,
      origin: "https://third.example",
    })
    expect(routes).toEqual([])
  })

  it("never broadcasts: an unknown embedding origin means the message is dropped, not posted to '*'", () => {
    const { win } = fakeWindow({ search: "?harness=1" }) // own origin only, no referrer in Node
    const { posted } = { posted: [] as { message: unknown; targetOrigin: string }[] }
    win.postMessage = (message, targetOrigin) => posted.push({ message, targetOrigin })
    const bridge = new MobileBridge({
      window: win as unknown as Window,
      transport: "iframe",
      harness: true,
    })
    bridge.setChromeActions({ actions: [] })
    // `document.referrer` is unavailable here, so the target origin cannot be known and nothing is sent.
    expect(posted).toEqual([])
    for (const entry of posted) expect(entry.targetOrigin).not.toBe("*")
  })
})

describe("batch unpacking does not launder a message the direct check would reject", () => {
  it("drops an undeclared action carried inside a batch from an allow-listed embedder", () => {
    const { win, listeners } = fakeWindow({ search: "?harness=1" })
    const { triggers } = bridgeOn(win)
    post(listeners, {
      data: {
        v: BRIDGE_PROTOCOL_VERSION,
        type: "batch",
        messages: [
          { v: BRIDGE_PROTOCOL_VERSION, type: "chrome.action_trigger", action_id: "profile.apply" },
          { v: BRIDGE_PROTOCOL_VERSION, type: "chrome.action_trigger", action_id: "profile.save" },
        ],
      },
      source: win.parent,
      origin: OWN_ORIGIN,
    })
    expect(triggers).toEqual([])
  })

  it("consumes the one-shot nonce once, so a second copy inside the same batch is refused", () => {
    const { win, listeners } = fakeWindow({ search: "?harness=1" })
    const { bridge, triggers, nonce } = bridgeOn(win)
    bridge.setChromeActions({ actions: [{ id: "profile.save", label: "Save", symbol: "checkmark" }] })
    const issued = nonce()
    expect(issued).toBeTruthy()
    const action = {
      v: BRIDGE_PROTOCOL_VERSION,
      type: "chrome.action_trigger",
      action_id: "profile.save",
      nonce: issued,
    }
    post(listeners, {
      data: { v: BRIDGE_PROTOCOL_VERSION, type: "batch", messages: [action, action, action] },
      source: win.parent,
      origin: OWN_ORIGIN,
    })
    expect(triggers).toEqual(["profile.save"])
  })

  it("stops unpacking a batch that carries a nested batch", () => {
    const { win, listeners } = fakeWindow({ search: "?harness=1" })
    const { bridge, triggers, nonce } = bridgeOn(win)
    bridge.setChromeActions({ actions: [{ id: "profile.save", label: "Save", symbol: "checkmark" }] })
    const issued = nonce()
    const inner = {
      v: BRIDGE_PROTOCOL_VERSION,
      type: "chrome.action_trigger",
      action_id: "profile.save",
      nonce: issued,
    }
    post(listeners, {
      data: {
        v: BRIDGE_PROTOCOL_VERSION,
        type: "batch",
        messages: [{ v: BRIDGE_PROTOCOL_VERSION, type: "batch", messages: [inner] }],
      },
      source: win.parent,
      origin: OWN_ORIGIN,
    })
    expect(triggers).toEqual([])
  })

  it("refuses an oversized batch outright", () => {
    const { win, listeners } = fakeWindow({ search: "?harness=1" })
    const { triggers } = bridgeOn(win)
    post(listeners, {
      data: {
        v: BRIDGE_PROTOCOL_VERSION,
        type: "batch",
        messages: new Array(1024).fill({
          v: BRIDGE_PROTOCOL_VERSION,
          type: "chrome.action_trigger",
          action_id: "profile.save",
        }),
      },
      source: win.parent,
      origin: OWN_ORIGIN,
    })
    expect(triggers).toEqual([])
  })
})

describe("without the harness opt-in the browser channel does not exist at all", () => {
  it("ignores parent.postMessage even from its own origin", () => {
    const { win, listeners } = fakeWindow() // no ?harness=1
    expect(listeners.get("message")).toBeUndefined()
    const sent: WebToNativeMessage[] = []
    const bridge = new MobileBridge({
      window: win as unknown as Window,
      transport: "iframe",
      send: (message) => sent.push(message),
    })
    const triggers: string[] = []
    bridge.on("chrome.action_trigger", (msg) => triggers.push(msg.action_id))
    bridge.setChromeActions({ actions: [{ id: "profile.save", label: "Save", symbol: "checkmark" }] })
    post(listeners, {
      data: { v: BRIDGE_PROTOCOL_VERSION, type: "chrome.action_trigger", action_id: "profile.save" },
      source: win.parent,
      origin: OWN_ORIGIN,
    })
    expect(triggers).toEqual([])
  })

  it("accepts the same action over the native channel, which is the trusted binding by construction", () => {
    const { win } = fakeWindow() // native WebView: no query string, no message listener
    const bridge = new MobileBridge({
      window: win as unknown as Window,
      transport: "ios",
      send: () => {},
    })
    const triggers: string[] = []
    bridge.on("chrome.action_trigger", (msg) => triggers.push(msg.action_id))
    bridge.setChromeActions({ actions: [{ id: "profile.save", label: "Save", symbol: "checkmark" }] })
    // `window.aa.receive` is only reachable from the host application in a real WKWebView.
    bridge.receive({
      v: BRIDGE_PROTOCOL_VERSION,
      type: "chrome.action_trigger",
      action_id: "profile.save",
    })
    expect(triggers).toEqual(["profile.save"])
  })
})
