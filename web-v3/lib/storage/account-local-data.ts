// Browser-local UI conveniences that survive a reload: the composer's unsent drafts, the "recent files" list a
// conversation shows, and the per-session side panel layout. They hold whatever the user typed (possibly a pasted
// secret or a file path) and are not account-scoped, so signing out must not leave them behind on a shared machine.
//
// `clearDeviceLocalUiData` is the single place that knows the key formats; it takes the storage object so tests can
// pass a fake and Node has no `window` to reach for.

/** Key prefixes of the device-local UI data cleared on sign-out. */
export const DEVICE_LOCAL_UI_STORAGE_PREFIXES = [
  "aa-v3.draft.", // `components/conversation/composer.tsx` — unsent composer drafts
  "aa-v3.recent-files.", // `lib/workbench/recent-files.ts` — recently opened files per conversation
  "aa.conversation.panel.tabs:", // `lib/workbench/panel-tabs.ts` — remembered side panel layout
] as const

/** The part of the `Storage` interface used here (so a fake storage is trivially passable in tests). */
export interface RemovableStorage {
  readonly length: number
  key(index: number): string | null
  removeItem(key: string): void
}

function defaultStorage(): RemovableStorage | null {
  try {
    if (typeof window === "undefined") return null
    return window.localStorage ?? null
  } catch {
    // A blocked/partitioned storage throws on access.
    return null
  }
}

/**
 * Remove every device-local UI key and return the keys that were removed (empty when storage is unavailable).
 * `storage` defaults to `window.localStorage`.
 */
export function clearDeviceLocalUiData(storage: RemovableStorage | null = defaultStorage()): string[] {
  if (!storage) return []
  const doomed: string[] = []
  try {
    for (let index = 0; index < storage.length; index++) {
      const key = storage.key(index)
      if (!key) continue
      if (DEVICE_LOCAL_UI_STORAGE_PREFIXES.some((prefix) => key.startsWith(prefix))) doomed.push(key)
    }
  } catch {
    return []
  }
  const removed: string[] = []
  for (const key of doomed) {
    try {
      storage.removeItem(key)
      removed.push(key)
    } catch {
      // Quota/denial: nothing else to do; the caller still clears the account's server-side session.
    }
  }
  return removed
}
