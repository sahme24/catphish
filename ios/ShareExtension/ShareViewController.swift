import SwiftUI
import UniformTypeIdentifiers

/// CatPhish in the Share menu: takes a picture, text or a link from any app
/// and shows the answer without leaving it.
@objc(ShareViewController)
final class ShareViewController: UIViewController {
    private let checker = Checker()

    override func viewDidLoad() {
        super.viewDidLoad()
        let screen = UIHostingController(rootView: ShareView(checker: checker) { [weak self] in
            self?.extensionContext?.completeRequest(returningItems: nil)
        })
        addChild(screen)
        screen.view.frame = view.bounds
        screen.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        view.addSubview(screen.view)
        screen.didMove(toParent: self)
        Task { await take() }
    }

    private func take() async {
        let items = extensionContext?.inputItems.compactMap { $0 as? NSExtensionItem } ?? []
        let shared = items.flatMap { $0.attachments ?? [] }
        if let picture = shared.first(where: { $0.hasItemConformingToTypeIdentifier(UTType.image.identifier) }) {
            await checker.take(picture: { try await picture.picture() })
        } else {
            var parts: [String] = []
            for item in shared {
                if let words = await item.words(), !parts.contains(words) { parts.append(words) }
            }
            let text = parts.isEmpty ? items.compactMap { $0.attributedContentText?.string }.joined(separator: "\n")
                : parts.joined(separator: "\n")
            if text.isEmpty { checker.nothingToCheck() } else { checker.take(text: text) }
        }
        // After the first time, sharing to CatPhish is the one tap to check.
        if checker.step == .ready, checker.hasAgreed { checker.check() }
    }
}

struct ShareView: View {
    @Bindable var checker: Checker
    let close: () -> Void

    var body: some View {
        NavigationStack {
            ScrollView {
                Group {
                    if checker.step == .start {
                        Text(checker.note).font(.words).frame(maxWidth: .infinity, alignment: .leading)
                    } else {
                        CheckView(checker: checker, ending: ("Done", close))
                    }
                }
                .padding(20)
            }
            .background(Theme.background)
            .foregroundStyle(Theme.ink)
            .toolbar {
                ToolbarItem(placement: .principal) {
                    HStack(spacing: 8) {
                        Image("Cat").resizable().scaledToFit().frame(width: 28, height: 28).accessibilityHidden(true)
                        Text("CatPhish").font(.headline2)
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Close", action: close)
                }
            }
            .navigationBarTitleDisplayMode(.inline)
        }
        .tint(Theme.ink)
    }
}

private extension NSItemProvider {
    /// Apps share a picture as a file, as its data, or as an image in memory.
    func picture() async throws -> Data? {
        let type = registeredTypeIdentifiers.first { UTType($0)?.conforms(to: .image) == true } ?? UTType.image.identifier
        if let data = try? await data(type) { return data }
        switch try await loadItem(forTypeIdentifier: UTType.image.identifier) {
        case let data as Data: return data
        case let url as URL: return try Data(contentsOf: url)
        case let image as UIImage: return image.pngData()
        default: return nil
        }
    }

    func words() async -> String? {
        if hasItemConformingToTypeIdentifier(UTType.url.identifier) {
            let link = try? await loadItem(forTypeIdentifier: UTType.url.identifier) as? URL
            return link.flatMap { $0.isFileURL ? nil : $0.absoluteString }
        }
        guard hasItemConformingToTypeIdentifier(UTType.text.identifier) else { return nil }
        switch try? await loadItem(forTypeIdentifier: UTType.plainText.identifier) {
        case let text as String: return text
        case let data as Data: return String(data: data, encoding: .utf8)
        default: return nil
        }
    }

    private func data(_ type: String) async throws -> Data {
        try await withCheckedThrowingContinuation { done in
            _ = loadDataRepresentation(forTypeIdentifier: type) { data, error in
                if let data { done.resume(returning: data) } else { done.resume(throwing: error ?? CocoaError(.fileReadUnknown)) }
            }
        }
    }
}
