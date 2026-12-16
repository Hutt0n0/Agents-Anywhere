/**
 * Resolves the navigable URL for a port preview.
 *
 * - `public` previews open directly at `preview.url`.
 * - `private` previews exchange a single-use 60s auth code via `POST /previews/{id}/auth-code`
 *   so the preview gateway (`/__aa/auth?code=...`) sets the host-only `__Host-aa_preview` cookie
 *   and redirects seamlessly to `nextPath`, avoiding a 401 gate in both external tabs and iframes.
 */

import { createPreviewAuthCode, type PreviewAuthCodeResponse } from "@/lib/api/control-http"
import type { PreviewInfo } from "@/lib/mesh/device-tunnel"
import { isSafePreviewUrl } from "@/lib/platform/safe-url"

export interface ResolvePreviewOpenUrlOptions {
  preview: Pick<PreviewInfo, "preview_id" | "url" | "visibility">
  serverUrl?: string | null
  getFreshAccessToken?: () => Promise<string>
  nextPath?: string
  issueAuthCode?: (
    serverUrl: string,
    token: string,
    previewId: string,
    nextPath: string
  ) => Promise<PreviewAuthCodeResponse>
}

export async function resolvePreviewOpenUrl({
  preview,
  serverUrl,
  getFreshAccessToken,
  nextPath = "/",
  issueAuthCode = createPreviewAuthCode,
}: ResolvePreviewOpenUrlOptions): Promise<string> {
  const resolved =
    preview.visibility !== "private" || !serverUrl || !getFreshAccessToken
      ? preview.url
      : await (async () => {
          const token = await getFreshAccessToken()
          const auth = await issueAuthCode(serverUrl, token, preview.preview_id, nextPath)
          return auth.redirect_url || preview.url
        })()
  // `preview.url` and the gateway's `redirect_url` both come from a paired device, i.e. from outside this app:
  // only a web page may be opened, never a `javascript:`/`file:`/custom-scheme string (the Desktop shell would hand
  // that to the OS URL handler and the browser would navigate to it).
  if (!isSafePreviewUrl(resolved)) {
    throw new Error("Refusing to open an unsafe preview URL")
  }
  return resolved
}
