"use client"

// Single render gate for every Device Sharing entry point (settings tab, share panel, invite links).
//
// The product ships as a single-owner deployment: sharing is off unless the server's
// `/auth/config` says `device_sharing_enabled: true`. The gate renders NOTHING when it is off —
// the panel is not disabled or hidden with CSS, its component is simply never mounted — while all
// `sharing.*` copy, the share panel and the share API client stay in the bundle untouched.

import type { ReactNode } from "react"

export function DeviceSharingGate({
  enabled,
  children,
}: {
  enabled: boolean
  children: ReactNode
}) {
  if (!enabled) return null
  return <>{children}</>
}
