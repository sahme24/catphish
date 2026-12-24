import SwiftUI

/// The website's colours (static/theme.css), light and dark.
enum Theme {
    static let background = color(0xFFFFFF, 0x0A0A0A)
    static let soft = color(0xF4F4F4, 0x121212)
    static let panel = color(0xFFFFFF, 0x171717)
    static let line = color(0xE2E2E2, 0x2A2A2A)
    static let edge = color(0x8A8A8A, 0x6E6E6E)
    static let ink = color(0x0F0F0F, 0xF6F6F6)
    static let dim = color(0x5A5A5A, 0xA8A8A8)
    static let primary = color(0x0F0F0F, 0xF6F6F6)
    static let primaryInk = color(0xFFFFFF, 0x0A0A0A)

    static func text(_ tone: Answer.Tone) -> Color {
        switch tone {
        case .bad: color(0xC9271B, 0xFF6257)
        case .warn: color(0x8A5A00, 0xF2B640)
        case .ok: color(0x13773A, 0x43C774)
        case .neutral: dim
        }
    }

    static func wash(_ tone: Answer.Tone) -> Color {
        switch tone {
        case .bad: color(0xFBE7E5, 0x2C1614)
        case .warn: color(0xF7EDD6, 0x2A2212)
        case .ok: color(0xE3F3E8, 0x12241A)
        case .neutral: soft
        }
    }

    static func color(_ light: UInt32, _ dark: UInt32) -> Color { Color(uiColor: uiColor(light, dark)) }

    static func uiColor(_ light: UInt32, _ dark: UInt32) -> UIColor {
        UIColor { $0.userInterfaceStyle == .dark ? plain(dark) : plain(light) }
    }

    private static func plain(_ hex: UInt32) -> UIColor {
        UIColor(red: CGFloat(hex >> 16 & 0xFF) / 255, green: CGFloat(hex >> 8 & 0xFF) / 255,
                blue: CGFloat(hex & 0xFF) / 255, alpha: 1)
    }
}

/// The website's fonts. All of them grow with the text size set on the phone.
extension Font {
    static let huge = Font.custom("Gabarito-Bold", size: 40, relativeTo: .largeTitle)
    static let headline1 = Font.custom("Gabarito-Bold", size: 32, relativeTo: .title)
    static let headline2 = Font.custom("Gabarito-Bold", size: 22, relativeTo: .title2)
    static let words = Font.custom("Figtree-Regular", size: 18, relativeTo: .body)
    static let strongWords = Font.custom("Figtree-SemiBold", size: 18, relativeTo: .body)
    static let button = Font.custom("Figtree-SemiBold", size: 20, relativeTo: .body)
    static let small = Font.custom("Figtree-Regular", size: 15, relativeTo: .subheadline)
}

struct BigButton: ButtonStyle {
    var isMain = true

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.button)
            .multilineTextAlignment(.center)
            // The very largest sizes would split "screenshot" in two.
            .dynamicTypeSize(...DynamicTypeSize.accessibility3)
            .frame(maxWidth: .infinity, minHeight: 48)
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .foregroundStyle(isMain ? Theme.primaryInk : Theme.ink)
            .background(isMain ? Theme.primary : Theme.soft, in: .rect(cornerRadius: 10))
            .overlay { if !isMain { RoundedRectangle(cornerRadius: 10).strokeBorder(Theme.edge) } }
            .opacity(configuration.isPressed ? 0.75 : 1)
            .contentShape(.rect)
    }
}

struct Panel<Content: View>: View {
    var title: String?
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if let title {
                Text(title).font(.headline2).accessibilityAddTraits(.isHeader)
            }
            content
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(18)
        .background(Theme.panel, in: .rect(cornerRadius: 14))
        .overlay { RoundedRectangle(cornerRadius: 14).strokeBorder(Theme.line) }
    }
}
