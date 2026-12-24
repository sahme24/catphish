import AppIntents
import Observation
import Photos
import UIKit

/// The screenshot someone just took, ready to check with one tap. It is only
/// shown here, on the phone. Nothing is read or sent before the tap.
@MainActor @Observable
final class NewestScreenshot {
    struct Found: Equatable {
        let id: String
        let taken: Date
        let picture: UIImage
        let data: Data
    }

    static let shared = NewestScreenshot()

    private(set) var found: Found?
    private(set) var canAsk = PHPhotoLibrary.authorizationStatus(for: .readWrite) == .notDetermined
    /// Set by the shortcut: show the last screenshot, however old it is.
    var isWanted = false
    private var isLooking = false
    private var hasNews = false
    private let watcher = LibraryWatcher()
    private var isWatching = false

    private let memory = UserDefaults.standard
    private static let seenKey = "seen-screenshot"

    /// Asks for access to the photos, then looks.
    func ask() async {
        _ = await PHPhotoLibrary.requestAuthorization(for: .readWrite)
        await look()
    }

    /// An iPhone saves a screenshot a few seconds after taking it, when its small
    /// preview goes away. So this also runs when something new arrives, and then
    /// (`isNews`) it doesn't take away what is already on the screen.
    func look(isNews: Bool = false) async {
        let access = PHPhotoLibrary.authorizationStatus(for: .readWrite)
        canAsk = access == .notDetermined
        if canAsk, isWanted { return await ask() }
        guard access == .authorized || access == .limited else { return }
        if !isWatching {
            isWatching = true
            PHPhotoLibrary.shared().register(watcher)
        }
        guard !isLooking else { hasNews = true; return }
        isLooking = true
        repeat {
            let anyAge = isWanted
            isWanted = false
            hasNews = false
            await find(anyAge: anyAge, isNews: isNews)
        } while isWanted || hasNews    // something changed while we were looking
        isLooking = false
    }

    private func find(anyAge: Bool, isNews: Bool) async {
        let newestFirst = PHFetchOptions()
        newestFirst.sortDescriptors = [NSSortDescriptor(key: "creationDate", ascending: false)]
        newestFirst.fetchLimit = 1
        // Pictures from a camera with a wrong clock can lie in the future.
        let soon = Date.now.addingTimeInterval(60) as NSDate
        newestFirst.predicate = anyAge
            ? NSPredicate(format: "creationDate <= %@ AND (mediaSubtypes & %d) != 0", soon, PHAssetMediaSubtype.photoScreenshot.rawValue)
            : NSPredicate(format: "creationDate <= %@", soon)
        guard let photo = PHAsset.fetchAssets(with: .image, options: newestFirst).firstObject,
              anyAge || Self.isFresh(isScreenshot: photo.mediaSubtypes.contains(.photoScreenshot), taken: photo.creationDate,
                                     isSeen: photo.localIdentifier == memory.string(forKey: Self.seenKey)) else {
            if !isNews { found = nil }
            return
        }
        if found?.id == photo.localIdentifier { return }
        guard let data = await Self.data(of: photo), let picture = UIImage(data: data) else { return }
        found = Found(id: photo.localIdentifier, taken: photo.creationDate ?? .now, picture: picture, data: data)
    }

    /// Checked or waved away: don't offer the same one again.
    func done() {
        if let found { memory.set(found.id, forKey: Self.seenKey) }
        found = nil
    }

    static func isFresh(isScreenshot: Bool, taken: Date?, isSeen: Bool, now: Date = .now) -> Bool {
        guard isScreenshot, !isSeen, let taken else { return false }
        return abs(now.timeIntervalSince(taken)) < 5 * 60
    }

    private static func data(of photo: PHAsset) async -> Data? {
        let options = PHImageRequestOptions()
        options.isNetworkAccessAllowed = false
        options.deliveryMode = .highQualityFormat
        return await withCheckedContinuation { done in
            PHImageManager.default().requestImageDataAndOrientation(for: photo, options: options) { data, _, _, _ in
                done.resume(returning: data)
            }
        }
    }
}

/// Tells us when a picture was added to Photos.
private final class LibraryWatcher: NSObject, PHPhotoLibraryChangeObserver {
    func photoLibraryDidChange(_ change: PHChange) {
        Task { @MainActor in await NewestScreenshot.shared.look(isNews: true) }
    }
}

/// For the Action button, Control Center, Siri and the Shortcuts app. It opens
/// CatPhish on the last screenshot. The person still taps to check it.
struct CheckLastScreenshot: AppIntent {
    static let title: LocalizedStringResource = "Check my last screenshot"
    static let description = IntentDescription("Opens CatPhish with your last screenshot, ready to check.")
    static let openAppWhenRun = true

    @MainActor
    func perform() async throws -> some IntentResult {
        NewestScreenshot.shared.isWanted = true
        await NewestScreenshot.shared.look()
        return .result()
    }
}

struct CatPhishShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: CheckLastScreenshot(),
                    phrases: ["Check my last screenshot with \(.applicationName)"],
                    shortTitle: "Check my last screenshot", systemImageName: "photo.badge.magnifyingglass")
    }
}
