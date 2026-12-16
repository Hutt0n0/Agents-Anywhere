// Resolves the Web Help Center URL (`/help`) for the currently connected Agents Anywhere backend.
// Ensures `/api/control` is always stripped so links never turn into `/api/control/help`.
//
// This client is fully self-hosted: it has no built-in official cloud origin, so there is no
// "official" fallback URL baked into the binary. Callers get `nil` when neither the server
// (server config / QR payload) nor the locally configured server address provides an origin, and
// the UI degrades by hiding the Help entry instead of linking to a vendor site.

import Foundation

public enum HelpURLResolver {
    /// Resolves the Web origin/base URL (scheme + host + optional port + optional reverse-proxy subpath,
    /// without trailing slash or `/api/control`).
    ///
    /// Priority:
    /// 1. Explicit `webOrigin` (when provided by server config or QR payload for split-origin deployments).
    /// 2. Derived from `serverURL` after stripping query/fragment, trailing slashes, and trailing `/api/control`.
    ///
    /// - Returns: `nil` when neither input yields a valid HTTP(S) origin. There is intentionally no
    ///   built-in vendor fallback.
    public static func resolveWebBaseURL(
        webOrigin: String? = nil,
        serverURL: String? = nil
    ) -> URL? {
        if let explicit = normalizeBaseURL(webOrigin, stripControlSuffix: true) {
            return explicit
        }
        return normalizeBaseURL(serverURL, stripControlSuffix: true)
    }

    /// Resolves a Help Center URL (default `/help`), preserving any reverse-proxy subpath
    /// and never appending `/help` onto `/api/control`.
    ///
    /// - Returns: `nil` when no origin is configured (signed out, blank, or invalid input); callers
    ///   should then hide the Help entry rather than fall back to a vendor-hosted page.
    public static func resolveHelpURL(
        webOrigin: String? = nil,
        serverURL: String? = nil,
        path: String = "/help"
    ) -> URL? {
        guard let base = resolveWebBaseURL(webOrigin: webOrigin, serverURL: serverURL),
              var components = URLComponents(url: base, resolvingAgainstBaseURL: false)
        else {
            return nil
        }
        components.query = nil
        components.fragment = nil

        let normalizedSubpath = normalizeRelativeHelpPath(path)
        var basePath = stripTrailingSlashes(components.path)

        let lowered = basePath.lowercased()
        if lowered == "/help" {
            basePath = ""
        } else if lowered.hasSuffix("/help") {
            basePath = stripTrailingSlashes(String(basePath.dropLast("/help".count)))
        }

        components.path = basePath + normalizedSubpath
        return components.url
    }

    private static func normalizeBaseURL(_ raw: String?, stripControlSuffix: Bool) -> URL? {
        guard let raw else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.unicodeScalars.contains(where: { CharacterSet.whitespacesAndNewlines.contains($0) || $0.value < 0x20 }) {
            return nil
        }

        let candidateString: String
        if trimmed.contains("://") {
            candidateString = trimmed
        } else {
            // Allow bare domains like `aa.example.com`, `aa.example.com:8443/api/control`, or `localhost:3000`,
            // while strictly rejecting non-HTTP schemes like `javascript:alert(1)` or `mailto:a@b`.
            let authority = trimmed.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? trimmed
            if let colonIdx = authority.firstIndex(of: ":") {
                let portPart = authority[authority.index(after: colonIdx)...]
                guard !portPart.isEmpty, portPart.allSatisfy({ $0.isASCII && $0.isNumber }) else {
                    return nil
                }
            } else if !authority.contains(".") && authority.lowercased() != "localhost" {
                return nil
            }
            candidateString = "https://\(trimmed)"
        }

        guard var components = URLComponents(string: candidateString),
              let scheme = components.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = components.host,
              !host.isEmpty
        else {
            return nil
        }

        components.scheme = scheme
        components.query = nil
        components.fragment = nil

        var path = stripTrailingSlashes(components.path)
        if stripControlSuffix {
            let lowered = path.lowercased()
            if lowered == "/api/control" {
                path = ""
            } else if lowered.hasSuffix("/api/control") {
                path = stripTrailingSlashes(String(path.dropLast("/api/control".count)))
            }
        }
        components.path = path
        return components.url
    }

    private static func normalizeRelativeHelpPath(_ rawPath: String) -> String {
        let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed != "/" else { return "/help" }
        let withLeadingSlash = trimmed.hasPrefix("/") ? trimmed : "/\(trimmed)"
        let cleaned = stripTrailingSlashes(withLeadingSlash)
        return cleaned.isEmpty ? "/help" : cleaned
    }

    private static func stripTrailingSlashes(_ path: String) -> String {
        var result = path
        while result.hasSuffix("/") {
            result.removeLast()
        }
        return result
    }
}
