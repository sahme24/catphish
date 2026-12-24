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

    var body: some View {
        NavigationStack {
            ScrollView {
                Group {
                    if checker.step == .start {
                        HomeView(checker: checker)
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
    }

    private var place: Int {
        switch checker.step {
        case .start: 0
        case .reading: 1
        case .ready: 2
        case .checking: 3
        case .answer: 4
        case .problem: 5
        }
    }
}
