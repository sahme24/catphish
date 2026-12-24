import Foundation

/// What the server says about a message. The words are the server's own, the
/// same ones the website shows. Only the result itself is required: a part we
/// can't read is left out instead of losing the whole answer.
struct Answer: Decodable, Equatable {
    struct Tip: Decodable, Equatable { let title, text: String }
    struct Finding: Decodable, Equatable { let severity, title, detail: String }
    struct Check: Decodable, Equatable { let name, status, detail: String }
    struct Contact: Decodable, Equatable { let who, how: String }
    struct Review: Decodable, Equatable { let summary: String }

    struct Plan: Decodable, Equatable {
        var headings: [String: String]?
        let next_steps, dont, if_clicked: [String]
        let contacts: [Contact]
        let verify: String
    }

    /// Red, amber, green, or the plain colour for "Nothing found by our checks".
    enum Tone: Equatable { case bad, warn, ok, neutral }

    let label, advice: String
    let tone: Tone
    let tip: Tip?
    let findings: [Finding]
    let checks: [Check]
    let plan: Plan?
    let verificationStep: String
    let recommendations: [String]
    let review: String?
    let checksLeft: Int?

    private enum Key: String, CodingKey {
        case outcome, findings, checks, action_plan, verification_step
        case recommendations, ai_opinion, anon_scans_left
    }
    private struct Outcome: Decodable {
        let key, label, advice: String
        let tone: String?
        let tip: Tip?
    }

    init(from decoder: Decoder) throws {
        let all = try decoder.container(keyedBy: Key.self)
        let outcome = try all.decode(Outcome.self, forKey: .outcome)
        label = outcome.label
        advice = outcome.advice
        tone = Self.tone(outcome.tone, key: outcome.key)
        tip = outcome.key == "nothing_found" ? outcome.tip : nil
        findings = (try? all.decode([Finding].self, forKey: .findings)) ?? []
        checks = (try? all.decode([Check].self, forKey: .checks)) ?? []
        plan = try? all.decode(Plan.self, forKey: .action_plan)
        verificationStep = (try? all.decode(String.self, forKey: .verification_step)) ?? ""
        recommendations = (try? all.decode([String].self, forKey: .recommendations)) ?? []
        review = (try? all.decode(Review.self, forKey: .ai_opinion))?.summary
        checksLeft = try? all.decode(Int.self, forKey: .anon_scans_left)
    }

    private static func tone(_ said: String?, key: String) -> Tone {
        if said == "neutral" { return .neutral }
        switch key {
        case "likely_scam": return .bad
        case "nothing_found": return .ok
        default: return .warn
        }
    }

    /// The warning signs, without the notes that nothing was wrong.
    var warnings: [Finding] { findings.filter { ["bad", "warn"].contains($0.severity) } }

    var isCalm: Bool { tone == .ok || tone == .neutral }

    func heading(_ key: String, _ fallback: String) -> String { plan?.headings?[key] ?? fallback }
}
