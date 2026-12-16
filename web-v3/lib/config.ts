function cleanLegalUrl(raw: string | undefined, fallback: string): string {
  const value = (raw ?? "").trim()
  if (!value) return fallback
  if (value.startsWith("/") && !value.startsWith("//")) return value
  if (/^https?:\/\//i.test(value)) return value
  return fallback
}

export const APP_CONFIG = {
  brandName: "Agents Anywhere",
  description: "Local-first cross-device Agent Workbench with Orches (v3).",
  defaultLocale: "zh-CN" as "en" | "zh-CN",
  enableAdminConsole: true,
  // No cloud server is baked in: self-hosted deployments set NEXT_PUBLIC_AA_CLOUD_URL.
  // An empty value makes the sign-in screen ask for the server address instead of
  // offering a one-click "cloud" option that would point at someone else's server.
  cloudServerUrl:
    (process.env.NEXT_PUBLIC_AA_CLOUD_URL ?? "").trim().replace(/\/+$/, ""),
  termsUrl: cleanLegalUrl(process.env.NEXT_PUBLIC_AA_TERMS_URL, "/terms"),
  privacyUrl: cleanLegalUrl(process.env.NEXT_PUBLIC_AA_PRIVACY_URL, "/privacy"),
} as const
