import SwiftUI

/// The newest screenshot, big, with one button.
struct OfferView: View {
    let found: NewestScreenshot.Found
    let hasAgreed: Bool
    let check: () -> Void
    let skip: () -> Void

    var body: some View {
        VStack(spacing: 18) {
            Text("Your newest screenshot").font(.headline1).multilineTextAlignment(.center)
                .accessibilityAddTraits(.isHeader)
            Image(uiImage: found.picture)
                .resizable()
                .scaledToFit()
                .clipShape(.rect(cornerRadius: 14))
                .overlay { RoundedRectangle(cornerRadius: 14).strokeBorder(Theme.edge) }
                .containerRelativeFrame(.vertical) { height, _ in height * 0.5 }
                .accessibilityLabel("Screenshot taken \(found.taken.formatted(.relative(presentation: .named)))")
            Button("Check this screenshot", action: check)
                .buttonStyle(BigButton())
                .accessibilityIdentifier("check-newest")
            Agreement(isShort: hasAgreed)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button("Check something else", action: skip)
                .buttonStyle(BigButton(isMain: false))
        }
    }
}
