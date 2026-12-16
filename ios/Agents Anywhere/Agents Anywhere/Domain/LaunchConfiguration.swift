import Foundation

/// Deployment-supplied addresses.
///
/// The app ships with no vendor endpoints. Whoever builds the app sets these
/// keys in the built app's `Info.plist`; a missing or blank value hides the
/// matching entry instead of falling back to an official site.
enum LaunchConfiguration {
    /// Server the "sign in to the service" button uses. Blank means the sign-in
    /// screen only offers the self-hosted address form.
    static var defaultServerURL: String {
        string(for: "AgentsAnywhereDefaultServerURL")
    }

    /// Desktop installer page offered while pairing a device. Blank hides the
    /// download action.
    static var desktopDownloadURL: String {
        string(for: "AgentsAnywhereDesktopDownloadURL")
    }

    private static func string(for key: String) -> String {
        let raw = Bundle.main.object(forInfoDictionaryKey: key) as? String ?? ""
        return raw.trimmingCharacters(in: .whitespacesAndNewlines)
    }
}
