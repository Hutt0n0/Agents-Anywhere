/**
 * Formats `aa-connector login` or `orches login` cleanly for human copy/paste:
 * - With no configured server the plain command is shown (the CLI then requires
 *   an explicit `--server`, since no cloud default is baked in).
 * - With a server the `/api/control` suffix is stripped so humans copy
 *   `--server https://my.host`, which works for reverse-proxied self-hosting.
 */
export function formatCliLoginCommand(
  binary: "aa-connector" | "orches",
  serverUrl?: string | null
): string {
  const trimmed = (serverUrl ?? "").trim()
  if (!trimmed) return `${binary} login`
  return `${binary} login --server ${trimmed.replace(/\/api\/control\/?$/i, "").replace(/\/+$/, "")}`
}

/**
 * Resolves whatever this deployment stored for the control server into an absolute origin that a
 * CLI on another machine can actually reach.
 *
 * Deployments that put the control plane behind the same origin (`NEXT_PUBLIC_AA_CONTROL_URL=
 * /api/control`, the Docker default) only ever see a path, and a path carries no host — copying
 * `--server ` with an empty value would make the CLI fail with a usage error. Complete those with
 * the page origin instead; when even that is unavailable (no `window`, or a non-http app shell
 * such as `aa-workbench://web`) return "" so callers print the bare `login` command and the CLI
 * asks for `--server` itself.
 */
export function resolveCliServerOrigin(serverUrl?: string | null): string {
  const trimmed = (serverUrl ?? "").trim()
  if (/^https?:\/\//i.test(trimmed)) {
    return trimmed.replace(/\/api\/control\/?$/i, "").replace(/\/+$/, "")
  }
  if (typeof window !== "undefined" && /^https?:\/\//i.test(window.location.origin)) {
    return window.location.origin
  }
  return ""
}
