// Regression tests for reply Markdown images.
//
// `components/conversation/markdown.tsx` overrode `a` and `code` but not `img`, so an Agent reply containing
// `![](https://attacker.example/pixel.png)` fired that request as soon as the message rendered (a read receipt the
// reader never agreed to), and `![](http://127.0.0.1:8080/…)` made the browser poke services on this machine.
// The default `img` renderer now keeps same-origin/inline sources, asks before loading an ordinary remote image,
// and refuses loopback/link-local/private targets outright.
import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, it } from "vitest"

import { Markdown } from "@/components/conversation/markdown"
import { SafeMarkdownImage } from "@/components/conversation/markdown-image"
import { classifyMarkdownImage, isLocalOrPrivateHost } from "@/lib/markdown/remote-image"

const BASE = "https://app.example.test"

describe("remote image policy", () => {
  it("auto-loads same-origin, inline and drive sources", () => {
    expect(classifyMarkdownImage("/assets/shot.png", BASE)).toBe("inline")
    expect(classifyMarkdownImage("https://app.example.test/assets/shot.png", BASE)).toBe("inline")
    expect(classifyMarkdownImage("data:image/png;base64,AAAA", BASE)).toBe("inline")
    expect(classifyMarkdownImage("blob:https://app.example.test/1234", BASE)).toBe("inline")
    expect(classifyMarkdownImage("drive:/Transfers/a.png", BASE)).toBe("inline")
    expect(classifyMarkdownImage("./shot.png", BASE)).toBe("inline")
  })

  it("requires consent for an ordinary remote image", () => {
    expect(classifyMarkdownImage("https://attacker.example/pixel.png", BASE)).toBe("needs-consent")
    expect(classifyMarkdownImage("http://cdn.example.com/a.png", BASE)).toBe("needs-consent")
  })

  it("refuses loopback, link-local and private targets", () => {
    for (const host of [
      "127.0.0.1",
      "127.1.2.3",
      "localhost",
      "app.localhost",
      "[::1]",
      "0.0.0.0",
      "10.0.0.5",
      "172.16.4.2",
      "192.168.1.10",
      "169.254.169.254",
      "[fd00::1]",
      "[fe80::1]",
    ]) {
      expect(classifyMarkdownImage(`http://${host}/pixel.png`, BASE)).toBe("blocked-local")
      expect(classifyMarkdownImage(`https://${host}/pixel.png`, BASE)).toBe("blocked-local")
    }
    expect(isLocalOrPrivateHost("example.com")).toBe(false)
    expect(isLocalOrPrivateHost("172.32.0.1")).toBe(false)
  })

  it("refuses non-image schemes", () => {
    expect(classifyMarkdownImage("javascript:alert(1)", BASE)).toBe("blocked")
    expect(classifyMarkdownImage("file:///etc/passwd", BASE)).toBe("blocked")
    expect(classifyMarkdownImage("", BASE)).toBe("blocked")
    expect(classifyMarkdownImage(undefined, BASE)).toBe("blocked")
  })
})

describe("the thread Markdown never auto-requests a hostile image", () => {
  it("renders a remote image as a placeholder instead of an <img>", () => {
    const html = renderToStaticMarkup(
      <Markdown>{"Look: ![secret-pixel](https://attacker.example/pixel.png)"}</Markdown>
    )
    // No request goes out: no `<img src>` and no `<link rel="preload">` for the attacker origin.
    expect(html).not.toContain("attacker.example/pixel.png")
    expect(html).not.toContain('rel="preload"')
    expect(html).toContain('data-aa-image="needs-consent"')
    expect(html).toContain('data-aa-image-load="1"')
  })

  it("renders a loopback image as refused, with no load button", () => {
    const html = renderToStaticMarkup(
      <Markdown>{"![probe](http://127.0.0.1:8080/secret)"}</Markdown>
    )
    expect(html).not.toContain("127.0.0.1:8080")
    expect(html).toContain('data-aa-image="blocked"')
    expect(html).not.toContain('data-aa-image-load="1"')
  })

  it("still renders a same-origin image inline, with hardening attributes", () => {
    const html = renderToStaticMarkup(<Markdown>{"![shot](/assets/shot.png)"}</Markdown>)
    expect(html).toContain('src="/assets/shot.png"')
    expect(html).toContain('referrerPolicy="no-referrer"')
    expect(html).toContain('loading="lazy"')
    expect(html).not.toContain("data-aa-image")
  })

  it("blocks a data: image at the Markdown layer (Streamdown's own URL transform)", () => {
    // Even inline `data:` is refused before it reaches the renderer: nothing is requested either way.
    const html = renderToStaticMarkup(<Markdown>{"![inline](data:image/png;base64,iVBORw0KGgo=)"}</Markdown>)
    expect(html).not.toContain("<img")
    expect(html).not.toContain("data:image/png")
  })

  it("trusted callers can still supply their own image renderer", () => {
    // `media-file-viewers.tsx` renders file content it already fetched, and keeps its own `ImageRenderer`.
    const html = renderToStaticMarkup(
      <Markdown imageComponent={({ src, alt }) => <span data-trusted="1" data-src={src} data-alt={alt ?? ""} />}>
        {"![preview](http://127.0.0.1:3000/a.png)"}
      </Markdown>
    )
    expect(html).toContain('data-trusted="1"')
  })
})

describe("SafeMarkdownImage", () => {
  it("renders a same-origin image with hardening attributes", () => {
    const html = renderToStaticMarkup(<SafeMarkdownImage src="/logo.png" alt="logo" />)
    expect(html).toContain('src="/logo.png"')
    expect(html).toContain('referrerPolicy="no-referrer"')
    expect(html).toContain('loading="lazy"')
  })

  it("renders an inline data: image when a trusted caller reaches this component", () => {
    const dataUri = "data:image/png;base64,iVBORw0KGgo="
    const html = renderToStaticMarkup(<SafeMarkdownImage src={dataUri} alt="inline" />)
    expect(html).toContain(`src="${dataUri}"`)
  })

  it("labels a blocked image without offering to load it", () => {
    const html = renderToStaticMarkup(<SafeMarkdownImage src="http://169.254.169.254/latest/meta-data" alt="meta" />)
    expect(html).toContain('data-aa-image="blocked"')
    expect(html).not.toContain("169.254.169.254")
  })
})
