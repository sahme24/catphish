import Foundation
import Observation

/// One check from start to finish. The app and the Share sheet both use it.
@MainActor @Observable
final class Checker {
    enum Step: Equatable {
        case start
        case reading
        case ready
        case checking
        case answer(Answer)
        case problem(ScanProblem)
    }

    private(set) var step = Step.start
    /// The words that will be sent. The person can change them first.
    var message = ""
    /// Something to say on the first screen, like a picture without words.
    private(set) var note = ""
    private(set) var isSlow = false
    private(set) var hasAgreed: Bool

    private let client: ScanClient
    private let memory: UserDefaults
    private var fromPicture = false
    private var attempt = (message: "", id: "")
    private var work: Task<Void, Never>?

    init(client: ScanClient = ScanClient(), memory: UserDefaults = .standard) {
        self.client = client
        self.memory = memory
        hasAgreed = memory.bool(forKey: "agreed-2")
    }

    var hasWords: Bool { !message.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }

    func take(text: String) {
        fromPicture = false
        message = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if hasWords { step = .ready } else { startOver(saying: Said.nothingCopied) }
    }

    func take(picture: @escaping () async throws -> Data?) async {
        note = ""
        step = .reading
        fromPicture = true
        message = ""
        if let data = try? await picture(), let words = try? await PictureReader.words(in: data) {
            message = words
        }
        if hasWords { step = .ready } else { startOver(saying: Said.noWordsInPicture) }
    }

    /// One tap from a picture to the answer.
    func checkNow(picture: Data) async {
        await take(picture: { picture })
        if step == .ready { check() }
    }

    func check() {
        guard hasWords, step != .checking else { return }
        memory.set(true, forKey: "agreed-2")
        hasAgreed = true
        if attempt.message != message {
            attempt = (message, UUID().uuidString)
        }
        step = .checking
        isSlow = false
        let (words, id, picture) = (message, attempt.id, fromPicture)
        work = Task {
            let patience = Task { try await Task.sleep(for: .seconds(15)); isSlow = true }
            defer { patience.cancel() }
            do {
                let answer = try await client.check(words, attempt: id, fromPicture: picture)
                step = .answer(answer)
            } catch let problem as ScanProblem {
                step = .problem(problem)
            } catch is CancellationError {
            } catch {
                step = .problem(.unreachable)
            }
        }
    }

    func startOver(saying note: String = "") {
        work?.cancel()
        self.note = note
        message = ""
        step = .start
    }

    /// For a share with nothing we can check in it.
    func nothingToCheck() { startOver(saying: Said.nothingShared) }
}
