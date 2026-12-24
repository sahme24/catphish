import SwiftUI

@main
struct CatPhishApp: App {
    @State private var checker = Checker()

    var body: some Scene {
        WindowGroup { MainView(checker: checker) }
    }
}

struct MainView: View {
    @Bindable var checker: Checker
    var newest = NewestScreenshot.shared
    @Environment(\.scenePhase) private var phase

    var body: some View {
        NavigationStack {
            ScrollView {
                Group {
                    if checker.step == .start, let found = newest.found {
                        OfferView(found: found, hasAgreed: checker.hasAgreed, check: {
                            newest.done()
                            Task { await checker.checkNow(picture: found.data) }
                        }, skip: newest.done)
                    } else if checker.step == .start {
                        HomeView(checker: checker, newest: newest)
                    } else {
                        CheckView(checker: checker, ending: ("Check another message", { checker.startOver() }))
                    }
                }
                .padding(20)
                .frame(maxWidth: 640)
                .frame(maxWidth: .infinity)
            }
            // Each step starts at its top, not where the last one was left.
            .id(place)
            .background(Theme.background)
            .foregroundStyle(Theme.ink)
            .scrollDismissesKeyboard(.interactively)
            .toolbar {
                if checker.step != .start {
                    ToolbarItem(placement: .topBarLeading) {
                        Button("Back", systemImage: "chevron.left") { checker.startOver() }
                    }
                }
            }
            .toolbarBackground(Theme.background, for: .navigationBar)
            .navigationBarTitleDisplayMode(.inline)
        }
        .tint(Theme.ink)
        .onChange(of: phase, initial: true) { _, now in
            if now == .active { Task { await newest.look() } }
        }
        // A new screenshot takes the place of an old answer, never of a
        // message someone is still looking at or checking.
        .onChange(of: newest.found?.id) { _, id in
            guard id != nil else { return }
            switch checker.step {
            case .answer, .problem: checker.startOver()
            default: break
            }
        }
    }

    private var place: Int {
        switch checker.step {
        case .start: newest.found == nil ? 0 : 6
        case .reading: 1
        case .ready: 2
        case .checking: 3
        case .answer: 4
        case .problem: 5
        }
    }
}
