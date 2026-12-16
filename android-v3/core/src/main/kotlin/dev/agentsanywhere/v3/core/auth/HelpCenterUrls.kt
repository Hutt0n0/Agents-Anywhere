package dev.agentsanywhere.v3.core.auth

import java.net.URI

/**
 * Resolves the Help Center (`/help`) URL for the active Agents Anywhere backend.
 *
 * This client is fully self-hosted and ships without any official domain: there is no vendor-hosted
 * Help Center to fall back to. [DEFAULT_CLOUD_WEB_ORIGIN] is deliberately empty, and a deployment that
 * really operates a shared cloud control plane may set it explicitly at build time.
 *
 * Resolution priority:
 * 1. Explicit [webOrigin] advertised by the control server (when valid HTTP(S)).
 * 2. Active [serverUrl] normalized to its Web origin by stripping any trailing `/api/control`
 *    mount path and trailing slashes (preserving scheme, host, port, and any reverse-proxy prefix).
 * 3. Nothing configured: [resolveWebOrigin] / [resolveHelpUrl] return `null`, so callers hide the Help
 *    entry instead of requesting a vendor address.
 */
object HelpCenterUrls {
    /**
     * Empty by default: a self-hosted build has no built-in official origin. Set this explicitly if the
     * deployment operates a shared cloud control plane whose Web app serves `/help`.
     */
    const val DEFAULT_CLOUD_WEB_ORIGIN = ""

    private const val CONTROL_API_SUFFIX = "/api/control"
    private const val HELP_PATH = "/help"

    /** Returns the Web origin for [serverUrl] / [webOrigin], or `null` when nothing valid is configured. */
    fun resolveWebOrigin(serverUrl: String?, webOrigin: String? = null): String? {
        normalizeBaseUrl(webOrigin, stripControlSuffix = false)?.let { return it }
        normalizeBaseUrl(serverUrl, stripControlSuffix = true)?.let { return it }
        // Explicit build-time configuration only; empty by default, so there is no official fallback.
        return normalizeBaseUrl(DEFAULT_CLOUD_WEB_ORIGIN, stripControlSuffix = false)
    }

    /** Returns the Help Center URL, or `null` when no origin is configured (no official fallback). */
    fun resolveHelpUrl(serverUrl: String?, webOrigin: String? = null): String? {
        val base = resolveWebOrigin(serverUrl = serverUrl, webOrigin = webOrigin) ?: return null
        return if (base.endsWith(HELP_PATH, ignoreCase = true)) base else "$base$HELP_PATH"
    }

    private fun normalizeBaseUrl(raw: String?, stripControlSuffix: Boolean): String? {
        val trimmed = raw?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        if (trimmed.startsWith("//")) return null
        val uri = runCatching { URI(trimmed) }.getOrNull() ?: return null
        val scheme = uri.scheme?.lowercase() ?: return null
        if (scheme != "https" && scheme != "http") return null
        val host = uri.host?.takeIf { it.isNotBlank() }?.lowercase() ?: return null
        val hostPort = if (uri.port != -1) "$host:${uri.port}" else host

        var path = uri.rawPath.orEmpty().trimEnd('/')
        if (stripControlSuffix && path.endsWith(CONTROL_API_SUFFIX, ignoreCase = true)) {
            path = path.dropLast(CONTROL_API_SUFFIX.length).trimEnd('/')
        }
        return "$scheme://$hostPort$path"
    }
}
