import Foundation
import Testing
@testable import AAClientCore

@Suite("HelpURLResolver")
struct HelpURLResolverTests {
    @Test("Configured server strips /api/control and trailing slashes")
    func configuredServerURL() {
        #expect(
            HelpURLResolver.resolveHelpURL(serverURL: "https://aa.example.test/api/control")?.absoluteString
                == "https://aa.example.test/help"
        )
        #expect(
            HelpURLResolver.resolveHelpURL(serverURL: "https://aa.example.test/api/control///")?.absoluteString
                == "https://aa.example.test/help"
        )
        #expect(
            HelpURLResolver.resolveHelpURL(serverURL: "https://aa.example.test/API/Control/?foo=1#top")?.absoluteString
                == "https://aa.example.test/help"
        )
    }

    @Test("Self-hosted origins with ports, subpaths, bare domains, and HTTP preserve host & subpath")
    func selfHostedOrigins() {
        #expect(
            HelpURLResolver.resolveHelpURL(serverURL: "https://aa.example.com:8443/api/control")?.absoluteString
                == "https://aa.example.com:8443/help"
        )
        #expect(
            HelpURLResolver.resolveHelpURL(serverURL: "https://aa.example.com/agents/api/control/")?.absoluteString
                == "https://aa.example.com/agents/help"
        )
        #expect(
            HelpURLResolver.resolveHelpURL(serverURL: "https://aa.example.com/agents/")?.absoluteString
                == "https://aa.example.com/agents/help"
        )
        #expect(
            HelpURLResolver.resolveHelpURL(serverURL: "https://aa.example.com")?.absoluteString
                == "https://aa.example.com/help"
        )
        #expect(
            HelpURLResolver.resolveHelpURL(serverURL: "http://127.0.0.1:3000/api/control")?.absoluteString
                == "http://127.0.0.1:3000/help"
        )
        #expect(
            HelpURLResolver.resolveHelpURL(serverURL: "aa.company.internal:8443/api/control")?.absoluteString
                == "https://aa.company.internal:8443/help"
        )
        #expect(
            HelpURLResolver.resolveHelpURL(serverURL: "aa.company.internal")?.absoluteString
                == "https://aa.company.internal/help"
        )
        // Must not strip a partial segment match like `/api/controller`.
        #expect(
            HelpURLResolver.resolveHelpURL(serverURL: "https://aa.example.com/api/controller")?.absoluteString
                == "https://aa.example.com/api/controller/help"
        )
    }

    @Test("Explicit webOrigin takes precedence over split-origin serverURL and avoids double /help")
    func explicitWebOriginTakesPrecedence() {
        #expect(
            HelpURLResolver.resolveHelpURL(
                webOrigin: "https://workbench.example.com/",
                serverURL: "https://control.example.com/api/control"
            )?.absoluteString == "https://workbench.example.com/help"
        )
        #expect(
            HelpURLResolver.resolveHelpURL(
                webOrigin: "https://workbench.example.com/help/",
                serverURL: "https://control.example.com/api/control"
            )?.absoluteString == "https://workbench.example.com/help"
        )
        #expect(
            HelpURLResolver.resolveHelpURL(
                webOrigin: "https://workbench.example.com",
                serverURL: "https://control.example.com/api/control",
                path: "/help/security"
            )?.absoluteString == "https://workbench.example.com/help/security"
        )
        // Blank or invalid webOrigin falls through cleanly to serverURL.
        #expect(
            HelpURLResolver.resolveHelpURL(
                webOrigin: "   ",
                serverURL: "https://self.example.com/api/control"
            )?.absoluteString == "https://self.example.com/help"
        )
        #expect(
            HelpURLResolver.resolveHelpURL(
                webOrigin: "javascript:alert(1)",
                serverURL: "https://self.example.com/api/control"
            )?.absoluteString == "https://self.example.com/help"
        )
    }

    @Test("No built-in official fallback: unconfigured or unsafe inputs resolve to nil")
    func noOfficialFallback() {
        // This client is fully self-hosted: when neither the server nor local config provides an
        // origin, there must be NO vendor-hosted Help Center fallback (callers hide the entry).
        #expect(HelpURLResolver.resolveHelpURL(webOrigin: nil, serverURL: nil) == nil)
        #expect(HelpURLResolver.resolveHelpURL(webOrigin: "", serverURL: "") == nil)
        #expect(HelpURLResolver.resolveHelpURL(webOrigin: "   ", serverURL: " \n ") == nil)
        #expect(HelpURLResolver.resolveHelpURL(serverURL: "javascript:alert(1)") == nil)
        #expect(HelpURLResolver.resolveHelpURL(serverURL: "ftp://files.example.com") == nil)
        #expect(HelpURLResolver.resolveHelpURL(serverURL: "not a valid url") == nil)
        #expect(HelpURLResolver.resolveWebBaseURL(webOrigin: nil, serverURL: nil) == nil)
    }
}
