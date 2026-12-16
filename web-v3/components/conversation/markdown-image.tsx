"use client"

// The `img` renderer for reply Markdown (see `lib/markdown/remote-image.ts` for the policy).
//
// A reply is model output, so an image URL in it is a request the reader did not ask for: it fires as soon as the
// message renders (leaking that it was read), and when it points at `http://127.0.0.1:<port>` it pokes services on
// this machine that are only reachable from localhost. Same-origin/`data:`/`blob:`/`drive:` sources still render
// directly; an ordinary remote image shows a placeholder with a "Load image" button; a loopback/link-local/private
// target is refused outright and never gets a button.

import { useState } from "react"

import { useI18n } from "@/components/i18n-provider"
import { classifyMarkdownImage } from "@/lib/markdown/remote-image"
import { cn } from "@/lib/utils"

type ImageProps = React.ComponentProps<"img"> & { node?: unknown }

function ImageAlt({ alt }: { alt?: string }) {
  if (!alt) return null
  return <span className="max-w-full truncate text-muted-foreground">{alt}</span>
}

export function SafeMarkdownImage(props: ImageProps) {
  const { src, alt, title, className, ...rest } = props
  // `node` is Streamdown's `ExtraProps` (the hast node), not a DOM attribute: never spread it onto `<img>`.
  delete (rest as { node?: unknown }).node
  const { t } = useI18n()
  const [revealed, setRevealed] = useState(false)
  const state = classifyMarkdownImage(typeof src === "string" ? src : undefined)

  if (state === "blocked-local" || state === "blocked") {
    return (
      <span
        data-aa-image="blocked"
        className={cn(
          "my-2 flex max-w-full items-center gap-2 rounded-xl border border-border/70 bg-muted/40 px-3 py-2 text-xs text-muted-foreground",
          className
        )}
      >
        <ImageAlt alt={alt} />
        <span>{state === "blocked-local" ? t("markdown.imageLocalBlocked") : t("markdown.imageBlocked")}</span>
      </span>
    )
  }

  if (state === "needs-consent" && !revealed) {
    return (
      <span
        data-aa-image="needs-consent"
        className={cn(
          "my-2 flex max-w-full flex-wrap items-center gap-2 rounded-xl border border-border/70 bg-muted/40 px-3 py-2 text-xs text-muted-foreground",
          className
        )}
      >
        <ImageAlt alt={alt} />
        <button
          type="button"
          data-aa-image-load="1"
          onClick={() => setRevealed(true)}
          className="rounded-full border border-border/70 bg-card px-2 py-0.5 font-medium text-foreground transition-colors hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring/40 focus-visible:outline-none"
        >
          {t("markdown.imageLoad")}
        </button>
      </span>
    )
  }

  return (
    <img
      {...rest}
      src={src}
      alt={alt ?? ""}
      title={title}
      // Never send the reader's page URL to an image host, and never let a remote image slow the thread down.
      referrerPolicy="no-referrer"
      loading="lazy"
      decoding="async"
      className={cn("max-w-full rounded-lg", className)}
    />
  )
}
