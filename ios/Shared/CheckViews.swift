import SwiftUI

/// Every step after a message came in. The app and the Share sheet show the same.
struct CheckView: View {
    @Bindable var checker: Checker
    /// What the button under an answer says and does.
    var ending: (title: String, action: () -> Void)

    var body: some View {
        switch checker.step {
        case .start:
            EmptyView()
        case .reading:
            Waiting(title: "Reading the picture", hint: "")
        case .ready:
            ReadyView(checker: checker)
        case .checking:
            Waiting(title: "Checking your message", hint: checker.isSlow ? Said.slow : "")
        case .answer(let answer):
            AnswerView(answer: answer, ending: ending)
        case .problem(let problem):
            ProblemView(problem: problem, tryAgain: checker.check, ending: ending)
        }
    }
}

struct Waiting: View {
    let title: String
    let hint: String

    var body: some View {
        VStack(spacing: 20) {
            Image("Cat").resizable().scaledToFit().frame(width: 88, height: 88).accessibilityHidden(true)
            Text(title).font(.headline1).multilineTextAlignment(.center)
            ProgressView().controlSize(.large)
            Text(hint).font(.words).foregroundStyle(Theme.dim).multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .padding(.top, 80)
        .accessibilityElement(children: .combine)
    }
}

/// The words we are about to send, and one tap to send them.
struct ReadyView: View {
    @Bindable var checker: Checker
    @FocusState private var isTyping: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text("Is this the message?").font(.headline1).accessibilityAddTraits(.isHeader)
            TextField("The message", text: $checker.message, axis: .vertical)
                .font(.words)
                .lineLimit(3...14)
                .focused($isTyping)
                .padding(14)
                .background(Theme.soft, in: .rect(cornerRadius: 10))
                .overlay { RoundedRectangle(cornerRadius: 10).strokeBorder(Theme.edge) }
                .accessibilityIdentifier("message")
            Button("Check it") {
                isTyping = false
                checker.check()
            }
            .buttonStyle(BigButton())
            .disabled(!checker.hasWords)
            .accessibilityIdentifier("check")
            Agreement(isShort: checker.hasAgreed)
        }
    }
}

/// The scan page's own words about where a message goes. In full until the
/// first check, then the short line with the same links.
struct Agreement: View {
    let isShort: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if !isShort { Text(Said.privacy) }
            Text(linked("\(Said.secrets) By scanning you agree to the [terms](/terms). [How data is used](/privacy)"))
        }
        .font(.small)
        .foregroundStyle(Theme.dim)
        .tint(Theme.ink)
        .accessibilityIdentifier("agreement")
    }
}

/// Our own sentences with links to pages of the website in them.
func linked(_ markdown: String) -> AttributedString {
    var text = (try? AttributedString(markdown: markdown, baseURL: Server.live)) ?? AttributedString(markdown)
    for run in text.runs where run.link != nil {
        text[run.range].underlineStyle = .single
    }
    return text
}

struct ProblemView: View {
    let problem: ScanProblem
    let tryAgain: () -> Void
    var ending: (title: String, action: () -> Void)

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text("Not checked").font(.huge).accessibilityAddTraits(.isHeader)
                .accessibilityIdentifier("problem")
            Text(problem.words).font(.words)
            if problem.canTryAgain {
                Button("Try again", action: tryAgain).buttonStyle(BigButton())
            }
            if case .usedUp = problem {
                Link("Sign in on catphishai.com", destination: Server.page("/login?next=/scan"))
                    .buttonStyle(BigButton())
            }
            Button(ending.title, action: ending.action).buttonStyle(BigButton(isMain: false))
        }
    }
}

struct AnswerView: View {
    let answer: Answer
    var ending: (title: String, action: () -> Void)
    @AccessibilityFocusState private var isRead: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            result
            if let tip = answer.tip {
                Panel(title: tip.title) { Text(tip.text).font(.words) }
            }
            reasons
            nextSteps
            Text(linked("\(Said.disclaimer) [Terms](/terms)"))
                .font(.small).foregroundStyle(Theme.dim).tint(Theme.ink)
            if let left = answer.checksLeft, left <= 1 {
                Text(left == 1 ? "1 free AI scan left today without an account." : "You’ve used today’s guest scans.")
                    .font(.small).foregroundStyle(Theme.dim)
            }
            Button(ending.title, action: ending.action)
                .buttonStyle(BigButton())
                .accessibilityIdentifier("ending")
        }
        .onAppear { isRead = true }
    }

    private var result: some View {
        VStack(alignment: .leading, spacing: 12) {
            Image(systemName: symbol).font(.system(.largeTitle, weight: .semibold)).accessibilityHidden(true)
                .foregroundStyle(Theme.text(answer.tone))
            Text(answer.label).font(.huge)
                .foregroundStyle(Theme.text(answer.tone))
                .accessibilityLabel("Result: \(answer.label)")
                .accessibilityAddTraits(.isHeader)
                .accessibilityFocused($isRead)
                .accessibilityIdentifier("result")
            Text(answer.advice).font(.words).foregroundStyle(Theme.ink)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(18)
        .background(Theme.wash(answer.tone), in: .rect(cornerRadius: 14))
    }

    private var symbol: String {
        switch answer.tone {
        case .bad: "exclamationmark.octagon.fill"
        case .warn: "exclamationmark.triangle.fill"
        case .ok: "checkmark.circle.fill"
        case .neutral: "magnifyingglass"
        }
    }

    @ViewBuilder private var reasons: some View {
        if let review = answer.review {
            Panel(title: "Why this result") { Text(review).font(.words) }
        }
        if !answer.warnings.isEmpty {
            Panel(title: "What we noticed") {
                ForEach(Array(answer.warnings.enumerated()), id: \.offset) { _, finding in
                    VStack(alignment: .leading, spacing: 4) {
                        Text(finding.title).font(.strongWords)
                        Text(finding.detail).font(.words).foregroundStyle(Theme.dim)
                    }
                    .accessibilityElement(children: .combine)
                }
            }
        }
        if !answer.checks.isEmpty {
            More(title: "What we checked") {
                ForEach(Array(answer.checks.enumerated()), id: \.offset) { _, check in
                    VStack(alignment: .leading, spacing: 4) {
                        Text("\(check.name): \(Self.ended[check.status] ?? "Skipped")").font(.strongWords)
                        Text(check.detail).font(.words).foregroundStyle(Theme.dim)
                    }
                    .accessibilityElement(children: .combine)
                }
            }
        }
    }

    /// static/shared.js, checksHtml()
    private static let ended = ["done": "Done", "hit": "Warning sign", "skipped": "Skipped", "failed": "Didn't work"]

    /// After a calm answer only the way to be sure: no list of alarms.
    @ViewBuilder private var nextSteps: some View {
        if answer.isCalm {
            if !answer.verificationStep.isEmpty {
                Panel(title: "To be sure") { Text(answer.verificationStep).font(.words) }
            }
        } else if let plan = answer.plan {
            Panel(title: answer.heading("next_steps", "What to do in the next 5 minutes")) {
                Steps(steps: plan.next_steps, isNumbered: true)
                (Text("Check safely: ").font(.strongWords) + Text(plan.verify)).font(.words)
            }
            Panel(title: answer.heading("dont", "What NOT to do")) { Steps(steps: plan.dont) }
            More(title: answer.heading("if_clicked", "If you already clicked, replied or paid")) {
                Steps(steps: plan.if_clicked, isNumbered: true)
            }
            More(title: answer.heading("contacts", "Who to contact")) {
                ForEach(Array(plan.contacts.enumerated()), id: \.offset) { _, contact in
                    (Text("\(contact.who): ").font(.strongWords) + Text(contact.how)).font(.words)
                }
            }
        } else if !answer.verificationStep.isEmpty {
            Panel(title: "What to do") { Text(answer.verificationStep).font(.words) }
        }
        if !answer.isCalm, !answer.recommendations.isEmpty {
            More(title: "Report it and clean up") { Steps(steps: answer.recommendations) }
        }
    }
}

struct Steps: View {
    let steps: [String]
    var isNumbered = false

    var body: some View {
        ForEach(Array(steps.enumerated()), id: \.offset) { index, step in
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Text(isNumbered ? "\(index + 1)." : "•").font(.strongWords)
                Text(step).font(.words)
            }
            .accessibilityElement(children: .combine)
        }
    }
}

/// A part that opens with a tap.
struct More<Content: View>: View {
    let title: String
    @ViewBuilder var content: Content
    @State private var isOpen = false

    var body: some View {
        Panel {
            Button { isOpen.toggle() } label: {
                HStack {
                    Text(title).font(.strongWords).multilineTextAlignment(.leading)
                    Spacer()
                    Image(systemName: isOpen ? "chevron.up" : "chevron.down").accessibilityHidden(true)
                }
                .frame(minHeight: 28)
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .accessibilityValue(isOpen ? "Open" : "Closed")
            if isOpen { content }
        }
    }
}
