import type { NextConfig } from "next"

const controlUrl = (process.env.AA_CONTROL_SERVER_URL ?? "").replace(/\/+$/, "")

// `AA_DESKTOP_EXPORT=1` builds the static bundle that `desktop-v3/` ships inside the app and serves from its
// `app://` protocol (see `lib/platform/desktop.ts`). The desktop shell answers `/api/control/*` itself, so
// rewrites and response headers (server-only features) are left out of that build.
const desktopExport = process.env.AA_DESKTOP_EXPORT === "1"

// `AA_MOBILE_EMBED=1` builds the pure Next.js static export consumed by `ios-v3` (`aa-app://app/`) and
// `android-v3` (`WebViewAssetLoader`). `scripts/export-mobile-embed.mjs` then extracts only `/embed` and
// its referenced `_next/static/` assets into `out-mobile/`.
const mobileEmbed = process.env.AA_MOBILE_EMBED === "1"

/**
 * Conservative Content-Security-Policy for the server-rendered deployment (`yarn start` / self-hosted `web-v3`).
 *
 * Directives that close a whole class of attack and cannot break this app are strict:
 * `object-src 'none'` (no plugin/PDF object), `base-uri 'none'` (a injected `<base>` cannot re-point relative
 * URLs), `form-action 'self'` (no form can post credentials to another origin), `frame-ancestors 'none'`
 * (clickjacking; same rule the separate `X-Frame-Options: DENY` header enforces for older browsers).
 *
 * The rest stays deliberately permissive, because this app legitimately loads things from wherever the user's
 * control plane and devices are: `script-src` keeps `'unsafe-inline'`/`'unsafe-eval'` for Next.js's inline
 * bootstrap and `'wasm-unsafe-eval'` for the QuickJS `js_run` sandbox, `connect-src`/`img-src`/`frame-src` allow
 * remote control planes, preview origins and Markdown images. Tightening those needs per-deployment origins
 * (an `AA_CSP_*` setting), so they are intentionally not narrowed by guesswork here.
 */
export const CONTENT_SECURITY_POLICY = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval' blob:",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob: http: https:",
  "font-src 'self' data:",
  "media-src 'self' data: blob: http: https:",
  "connect-src 'self' http: https: ws: wss:",
  "frame-src 'self' http: https: blob:",
  "worker-src 'self' blob:",
  "manifest-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join("; ")

/** Response headers applied to every route of the server-rendered deployment. */
export const SECURITY_RESPONSE_HEADERS = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Content-Security-Policy", value: CONTENT_SECURITY_POLICY },
] as const

const nextConfig: NextConfig = mobileEmbed
  ? {
      output: "export",
      // Separate from `.next` and `.next-desktop` so dev and desktop builds are never disturbed.
      distDir: ".next-mobile",
      poweredByHeader: false,
      transpilePackages: ["meshcall"],
      images: { unoptimized: true },
      env: { NEXT_PUBLIC_AA_MOBILE_EMBED: "1" },
      // Guarantee compile-time elimination of desktop/Orches providers, IDB vault, Ajv/WebSocket meshcall, and unused web fonts.
      turbopack: {
        resolveAlias: {
          "@/components/web-providers": "./components/mobile-embed/web-providers-stub.tsx",
          "@/lib/state/assistant-context": "./components/mobile-embed/assistant-context-stub.ts",
          "@/lib/storage/idb": "./components/mobile-embed/vault-stub.ts",
          "meshcall/web": "./components/mobile-embed/meshcall-web-stub.ts",
          "@fontsource/caveat/500.css": "./components/mobile-embed/empty-fonts.css",
          "./harmonyos-sans-sc.css": "./components/mobile-embed/empty-fonts.css",
        },
      },
    }
  : desktopExport
    ? {
        output: "export",
        // Separate from `.next` so a running `next dev` is not disturbed; the export itself goes to `out/`.
        distDir: ".next-desktop",
        poweredByHeader: false,
        transpilePackages: ["meshcall"],
        images: { unoptimized: true },
        env: { NEXT_PUBLIC_AA_DESKTOP_EXPORT: "1" },
      }
    : {
        output: "standalone",
        poweredByHeader: false,
        transpilePackages: ["meshcall"],
        async rewrites() {
          if (!controlUrl) return []
          return [
            {
              source: "/api/control/:path*",
              destination: `${controlUrl}/:path*`,
            },
          ]
        },
        async headers() {
          return [
            {
              source: "/:path*",
              headers: [...SECURITY_RESPONSE_HEADERS],
            },
          ]
        },
      }

export default nextConfig
