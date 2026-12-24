import PhotosUI
import SwiftUI

struct HomeView: View {
    @Bindable var checker: Checker
    var newest: NewestScreenshot
    @State private var picked: PhotosPickerItem?
    @Environment(\.dynamicTypeSize) private var textSize

    var body: some View {
        VStack(alignment: .leading, spacing: 28) {
            HStack(spacing: 10) {
                Image("Cat").resizable().scaledToFit().frame(width: 44, height: 44).accessibilityHidden(true)
                Text("CatPhish").font(.headline2)
            }
            Text("Smells phishy? Ask the cat.").font(.huge).accessibilityAddTraits(.isHeader)
            if !checker.note.isEmpty {
                Text(checker.note).font(.words)
                    .padding(14)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Theme.wash(.warn), in: .rect(cornerRadius: 10))
                    .accessibilityIdentifier("note")
            }
            if newest.canAsk {
                Panel(title: "Check with one tap") {
                    Text("Take a screenshot of the message, then open CatPhish. Your newest screenshot is waiting here.")
                        .font(.words)
                    Button("Show my newest screenshot") { Task { await newest.ask() } }
                        .buttonStyle(BigButton(isMain: false))
                        .accessibilityIdentifier("ask-photos")
                }
            }
            VStack(alignment: .leading, spacing: 10) {
                PhotosPicker(selection: $picked, matching: .images) {
                    if textSize.isAccessibilitySize {
                        Text("Check a screenshot")
                    } else {
                        Label("Check a screenshot", systemImage: "photo")
                    }
                }
                .buttonStyle(BigButton())
                .accessibilityIdentifier("screenshot")
                Text("Your phone reads the picture. Only the words are sent.")
                    .font(.small).foregroundStyle(Theme.dim)
            }
            VStack(alignment: .leading, spacing: 10) {
                Text("Paste a message").font(.headline2).accessibilityAddTraits(.isHeader)
                PasteButton { checker.take(text: $0) }
                Text("Press and hold the message, tap Copy, then come back here.")
                    .font(.small).foregroundStyle(Theme.dim)
            }
            Text("Even quicker: tap Share on a screenshot, then CatPhish.")
                .font(.small)
            Text(linked("[Terms](/terms)  |  [How data is used](/privacy)"))
                .font(.small).tint(Theme.ink)
        }
        .onChange(of: picked) { _, item in
            guard let item else { return }
            picked = nil
            Task { await checker.take(picture: { try await item.loadTransferable(type: Data.self) }) }
        }
    }
}

/// Apple's own Paste button, as wide as ours. Because the person taps Apple's
/// button, the phone doesn't ask for permission to paste.
struct PasteButton: UIViewRepresentable {
    let onPaste: (String) -> Void

    final class Receiver: UIResponder {
        var onPaste: (String) -> Void = { _ in }

        override func paste(itemProviders: [NSItemProvider]) {
            guard let words = itemProviders.first(where: { $0.canLoadObject(ofClass: String.self) }) else {
                return onPaste("")
            }
            _ = words.loadObject(ofClass: String.self) { [weak self] text, _ in
                DispatchQueue.main.async { self?.onPaste(text ?? "") }
            }
        }
    }

    func makeCoordinator() -> Receiver {
        let receiver = Receiver()
        receiver.pasteConfiguration = UIPasteConfiguration(forAccepting: NSString.self)
        return receiver
    }

    func makeUIView(context: Context) -> UIPasteControl {
        let look = UIPasteControl.Configuration()
        look.displayMode = .iconAndLabel
        look.cornerStyle = .fixed
        look.cornerRadius = 10
        look.baseBackgroundColor = Theme.uiColor(0x0F0F0F, 0xF6F6F6)
        look.baseForegroundColor = Theme.uiColor(0xFFFFFF, 0x0A0A0A)
        let control = UIPasteControl(configuration: look)
        control.target = context.coordinator
        return control
    }

    func updateUIView(_ control: UIPasteControl, context: Context) {
        context.coordinator.onPaste = onPaste
    }

    func sizeThatFits(_ proposal: ProposedViewSize, uiView: UIPasteControl, context: Context) -> CGSize? {
        CGSize(width: proposal.width ?? 280, height: max(64, uiView.intrinsicContentSize.height))
    }
}
