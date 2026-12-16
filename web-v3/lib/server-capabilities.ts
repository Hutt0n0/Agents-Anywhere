// Server capability flags the UI turns on or off from a single place.
//
// `GET /auth/config` is the ONLY source of truth for these switches (no `NEXT_PUBLIC_*` build-time
// flags): a self-hosted deployment decides at runtime whether a feature exists. Every helper here is
// pure so the entry-point decisions can be unit-tested without a server or a React tree.

import type { AuthConfigResponse } from "@/lib/types/v3"

/** The subset of `/auth/config` the client gates UI on. */
export interface ServerCapabilityFlags {
  /**
   * Device Sharing (collaborators + invite links). Optional for compatibility with older servers,
   * where it is absent — and absent means OFF, because the product ships sharing disabled.
   */
  device_sharing_enabled?: boolean | null
  /** Self-service registration. When off, only an admin can create accounts. */
  registration_open?: boolean | null
  /** First-run bootstrap: the very first account is always created through the register form. */
  needs_bootstrap?: boolean | null
}

/** Narrow an `/auth/config` response to the flags the client needs. */
export function readServerCapabilityFlags(
  config?: Partial<AuthConfigResponse> | null
): ServerCapabilityFlags {
  return {
    device_sharing_enabled: config?.device_sharing_enabled,
    registration_open: config?.registration_open,
    needs_bootstrap: config?.needs_bootstrap,
  }
}

/**
 * Device Sharing (share this computer / invite links / collaborator view) is opt-in.
 *
 * Only an explicit `true` enables it; `false`, `undefined` (older server) and `null` all hide it.
 */
export function isDeviceSharingEnabled(flags?: ServerCapabilityFlags | null): boolean {
  return flags?.device_sharing_enabled === true
}

/**
 * Whether the sign-in screen offers a "create account" entry.
 *
 * Unchanged from the original inline condition: bootstrap drives the register form by itself, so the
 * switch is not offered there; otherwise it follows `registration_open`.
 */
export function shouldOfferRegistration(flags?: ServerCapabilityFlags | null): boolean {
  if (!flags) return false
  if (flags.needs_bootstrap) return false
  return Boolean(flags.registration_open)
}
