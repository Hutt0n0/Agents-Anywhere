import type { NextConfig } from "next";
import path from "node:path";
import desktopConfig from "../config.json";

// No backend address ships with the app: the environment names one, then the
// deployment's config.json, and a local build falls back to the loopback server
// the rest of the repo uses rather than a vendor host.
const apiTarget = process.env.AGENTS_ANYWHERE_API?.trim() || desktopConfig.cloud.serverUrl?.trim() ||
  "http://127.0.0.1:8000";
const apiNamespace = process.env.AGENTS_ANYWHERE_API_NAMESPACE ?? desktopConfig.apiNamespace;
const proxyClientMaxBodySize = 100 * 1024 * 1024;
const staticExport = process.env.NEXT_OUTPUT === "export";
const browserApiTarget = staticExport ? "" : apiTarget;
const apiRoutePrefixes = [
  "/admin",
  "/agents",
  "/auth",
  "/connector",
  "/connectors",
  "/health",
  "/oauth",
  "/pairing",
  "/sessions",
  "/.well-known",
];

const nextConfig: NextConfig = {
  devIndicators: false,
  allowedDevOrigins: ["**.*", "localhost", "*.localhost"],
  output: staticExport ? "export" : undefined,
  trailingSlash: staticExport,
  turbopack: {
    root: path.resolve(__dirname, ".."),
  },
  env: {
    NEXT_PUBLIC_AGENTS_ANYWHERE_API: browserApiTarget,
    NEXT_PUBLIC_AGENTS_ANYWHERE_API_NAMESPACE: apiNamespace,
    // Download / help addresses come from the deployment; empty hides the entry
    // instead of linking to a vendor site.
    NEXT_PUBLIC_AGENTS_ANYWHERE_DOWNLOAD_PAGE_URL: process.env.NEXT_PUBLIC_AGENTS_ANYWHERE_DOWNLOAD_PAGE_URL ?? "",
    NEXT_PUBLIC_AGENTS_ANYWHERE_ANDROID_DOWNLOAD_URL: process.env.NEXT_PUBLIC_AGENTS_ANYWHERE_ANDROID_DOWNLOAD_URL ?? "",
    NEXT_PUBLIC_AGENTS_ANYWHERE_DESKTOP_DOWNLOAD_URL: process.env.NEXT_PUBLIC_AGENTS_ANYWHERE_DESKTOP_DOWNLOAD_URL ?? "",
    NEXT_PUBLIC_AGENTS_ANYWHERE_LEARN_MORE_URL: process.env.NEXT_PUBLIC_AGENTS_ANYWHERE_LEARN_MORE_URL ?? "",
  },
  experimental: {
    // Full timeline sync uses HTTP ingest through this same-origin proxy.
    proxyClientMaxBodySize,
  },
  ...(staticExport
    ? {}
    : {
        async rewrites() {
          const namespace = normalizeApiNamespace(apiNamespace);
          if (namespace) {
            const source = `${namespace}/:path*`;
            return [{ source, destination: `${apiTarget}${source}` }];
          }
          return apiRoutePrefixes.map((prefix) => ({
            source: `${prefix}/:path*`,
            destination: `${apiTarget}${prefix}/:path*`
          }));
        }
      })
};

function normalizeApiNamespace(value: string): string {
  const trimmed = value.trim();
  if (!trimmed || trimmed === "/") return "";
  return `/${trimmed.replace(/^\/+|\/+$/g, "")}`;
}

export default nextConfig;
