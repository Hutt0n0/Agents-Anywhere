"use client"

// Reads the deployment's runtime switches from `GET /auth/config` once per server URL and shares
// the answer across every component that gates UI on it (Device Sharing, self-service registration).
//
// The request is unauthenticated (the same call `sign-in` makes) and kept in a small module store so
// several entry points on one screen never fetch twice. The store is external to React and read via
// `useSyncExternalStore`, which keeps the read in step with the server without cascading renders.

import { useCallback, useEffect, useSyncExternalStore } from "react"

import { fetchAuthConfig } from "@/lib/api/control-http"
import {
  isDeviceSharingEnabled,
  readServerCapabilityFlags,
  type ServerCapabilityFlags,
} from "@/lib/server-capabilities"
import { useOptionalWorkbench } from "@/lib/state/workbench-context"

const FLAGS_TTL_MS = 5 * 60 * 1000
const RETRY_AFTER_FAILURE_MS = 30 * 1000

const flagsByServer = new Map<string, { flags: ServerCapabilityFlags; at: number }>()
const pendingByServer = new Map<string, Promise<unknown>>()
const failedAtByServer = new Map<string, number>()
const listeners = new Set<() => void>()

function emit(): void {
  listeners.forEach((listener) => listener())
}

function freshFlags(serverUrl: string): ServerCapabilityFlags | null {
  const hit = flagsByServer.get(serverUrl)
  if (!hit) return null
  if (Date.now() - hit.at > FLAGS_TTL_MS) return null
  return hit.flags
}

function ensureLoaded(serverUrl: string): void {
  if (freshFlags(serverUrl)) return
  if (pendingByServer.has(serverUrl)) return
  const failedAt = failedAtByServer.get(serverUrl)
  if (failedAt !== undefined && Date.now() - failedAt < RETRY_AFTER_FAILURE_MS) return

  const request = fetchAuthConfig(serverUrl)
    .then((config) => {
      flagsByServer.set(serverUrl, { flags: readServerCapabilityFlags(config), at: Date.now() })
      failedAtByServer.delete(serverUrl)
      emit()
    })
    .catch(() => {
      // Keep whatever was cached; a failed read must not claim a feature is enabled.
      failedAtByServer.set(serverUrl, Date.now())
    })
    .finally(() => {
      pendingByServer.delete(serverUrl)
    })
  pendingByServer.set(serverUrl, request)
}

/** Test seam: forget every cached answer. */
export function resetServerCapabilitiesCache(): void {
  flagsByServer.clear()
  pendingByServer.clear()
  failedAtByServer.clear()
  emit()
}

export interface ServerCapabilities {
  /** Device Sharing (share panel, invite acceptance) is enabled for this deployment. */
  deviceSharingEnabled: boolean
  /** Self-service registration is open (`registration_open`), read straight from the server. */
  registrationOpen: boolean
  /** False until `/auth/config` answered for the active server. */
  loaded: boolean
}

const UNKNOWN: ServerCapabilities = {
  deviceSharingEnabled: false,
  registrationOpen: false,
  loaded: false,
}

/**
 * Runtime capability flags for the active account's server.
 *
 * Fails closed: before the config arrives (or when it cannot be read) sharing is off and
 * registration is treated as closed, which is the quieter failure for a single-owner deployment.
 */
export function useServerCapabilities(): ServerCapabilities {
  const ctx = useOptionalWorkbench()
  const serverUrl = ctx?.activeAccount?.serverUrl ?? null

  const subscribe = useCallback((listener: () => void) => {
    listeners.add(listener)
    return () => {
      listeners.delete(listener)
    }
  }, [])

  const flags = useSyncExternalStore(
    subscribe,
    () => (serverUrl ? freshFlags(serverUrl) : null),
    () => null
  )

  useEffect(() => {
    if (serverUrl) ensureLoaded(serverUrl)
  }, [serverUrl])

  if (!serverUrl || !flags) return UNKNOWN
  return {
    deviceSharingEnabled: isDeviceSharingEnabled(flags),
    registrationOpen: Boolean(flags.registration_open),
    loaded: true,
  }
}
