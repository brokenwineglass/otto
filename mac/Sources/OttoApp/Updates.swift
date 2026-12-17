import Sparkle
import SwiftUI

/// Updates through Sparkle, from the appcast on otto.thunk.cc. An update has to pass three checks before
/// it's installed: the feed itself is signed with otto's EdDSA key (SURequireSignedFeed), the download is
/// signed with it too (checked before it's unpacked), and the app inside carries the same Developer ID as
/// this one. The public key is in Info.plist; the private one stays in the keychain of the Mac that builds
/// releases. Only release builds have a feed: a dev build never replaces itself.
@MainActor @Observable
final class Updates {
    static let shared = Updates()

    @ObservationIgnored let controller: SPUStandardUpdaterController
    @ObservationIgnored private let watcher = Watcher()
    var updater: SPUUpdater { controller.updater }
    /// this build has a feed to check
    @ObservationIgnored let enabled = Bundle.main.object(forInfoDictionaryKey: "SUFeedURL") != nil
    /// a newer version is out: the menu bar panel offers it
    var available: String?

    private init() {
        controller = SPUStandardUpdaterController(startingUpdater: enabled, updaterDelegate: watcher, userDriverDelegate: nil)
        guard enabled else { return }
        // Sparkle's own schedule checks once an hour at most: this looks every minute, quietly (no window), unless
        // the user turned automatic checks off
        Task { @MainActor in
            while true {
                try? await Task.sleep(for: .seconds(60))
                if updater.automaticallyChecksForUpdates && !updater.sessionInProgress { updater.checkForUpdateInformation() }
            }
        }
    }

    func check() {
        guard enabled else { return }
        NSApp.activate()
        controller.checkForUpdates(nil)
    }

    /// What Sparkle found, from any check: the quiet ones and the user's own.
    private final class Watcher: NSObject, SPUUpdaterDelegate {
        func updater(_ updater: SPUUpdater, didFindValidUpdate item: SUAppcastItem) {
            let v = item.displayVersionString
            Task { @MainActor in Updates.shared.available = v }
        }

        func updaterDidNotFindUpdate(_ updater: SPUUpdater) {
            Task { @MainActor in Updates.shared.available = nil }
        }
    }

    static var version: String {
        let v = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?"
        let b = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"
        return b == v ? v : "\(v) (\(b))"
    }
}

/// Settings → General: which version this is, and whether it looks for new ones by itself.
struct UpdateSettings: View {
    @State private var auto = Updates.shared.updater.automaticallyChecksForUpdates
    @State private var last = Updates.shared.updater.lastUpdateCheckDate

    var body: some View {
        Section {
            if Updates.shared.enabled {
                Toggle("Check for updates automatically", isOn: $auto)
                    .onChange(of: auto) { _, v in Updates.shared.updater.automaticallyChecksForUpdates = v }
            }
            LabeledContent {
                if Updates.shared.enabled { Button("Check Now") { Updates.shared.check() } }
            } label: {
                Text("otto \(Updates.version)")
                Text(caption)
            }
        }
        .onAppear { last = Updates.shared.updater.lastUpdateCheckDate }
    }

    private var caption: String {
        guard Updates.shared.enabled else { return "a development build: it doesn't update itself" }
        let checks = "each update carries two signatures, Apple's and otto's own, and otto checks both before installing it"
        guard let last else { return checks }
        return "last checked \(last.formatted(.relative(presentation: .named))). \(checks)"
    }
}
