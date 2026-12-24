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
    /// Goes up with every new start, so a picture that is still being read when
    /// someone goes back is forgotten.
    private var turn = 0

    init(client: ScanClient = ScanClient(), memory: UserDefaults = .standard) {
        self.client = client
        self.memory = memory
        hasAgreed = memory.bool(forKey: "agreed-2")
    }

    var hasWords: Bool { !message.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }

    func take(text: String) {
        turn += 1
        fromPicture = false
        message = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if hasWords { step = .ready } else { startOver(saying: Said.nothingCopied) }
    }

    func take(picture: @escaping () async throws -> Data?) async {
        _ = await read(picture, turn: beginReading())
    }

    /// One tap from a picture to the answer.
    func checkNow(picture: Data) {
        // Straight away, so the first screen doesn't show for a moment.
        let mine = beginReading()
        Task { if await read({ picture }, turn: mine) { check() } }
    }

    private func beginReading() -> Int {
        turn += 1
        note = ""
        step = .reading
        fromPicture = true
        message = ""
        return turn
    }

    /// True when the words are there and nobody went back in the meantime.
    private func read(_ picture: () async throws -> Data?, turn mine: Int) async -> Bool {
        guard turn == mine else { return false }
        var words = ""
        if let data = try? await picture() { words = (try? await PictureReader.words(in: data)) ?? "" }
        guard turn == mine else { return false }
        message = words
        guard hasWords else { startOver(saying: Said.noWordsInPicture); return false }
        step = .ready
        return true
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
        turn += 1
        self.note = note
        message = ""
        step = .start
    }

    /// For a share with nothing we can check in it.
    func nothingToCheck() { startOver(saying: Said.nothingShared) }
}
