import Foundation

/// Why there is no answer, in words for the person.
enum ScanProblem: Error, Equatable {
    /// We never got an answer: no connection, or it broke off.
    case unreachable
    /// The server said why. Trying again can help.
    case trouble(String)
    /// The server said why. The same message won't work a second time.
    case refused(String)
    /// Today's free checks are used up. The date is when they come back.
    case usedUp(String, Date?)

    var words: String {
        switch self {
        case .unreachable: "We couldn't reach CatPhish. Check your connection and try again."
        case .trouble(let said), .refused(let said): said
        case .usedUp(let said, let back):
            if let back {
                "\(said) You can also check again \(back.formatted(.relative(presentation: .named)))."
            } else {
                said
            }
        }
    }

    var canTryAgain: Bool {
        switch self {
        case .unreachable, .trouble: true
        case .refused, .usedUp: false
        }
    }
}

enum Server {
    static let live = URL(string: "https://catphishai.com")!

    /// The live site. A debug build can use a server on this Mac instead, and
    /// only one on this Mac: `-server-port 8791`.
    static var address: URL {
        #if DEBUG
        let built = (Bundle.main.object(forInfoDictionaryKey: "CatPhishDebugPort") as? String).flatMap(Int.init) ?? 0
        let asked = UserDefaults.standard.integer(forKey: "server-port")
        if let port = [asked, built].first(where: { (1...65535).contains($0) }) {
            return URL(string: "http://localhost:\(port)")!
        }
        #endif
        return live
    }

    static func page(_ path: String) -> URL { URL(string: path, relativeTo: live)!.absoluteURL }
}

struct ScanClient {
    var server = Server.address
    var session = ScanClient.privateSession

    /// Keeps nothing on the phone: no cookies, no cache.
    private static let privateSession: URLSession = {
        let settings = URLSessionConfiguration.ephemeral
        settings.httpShouldSetCookies = false
        settings.httpCookieAcceptPolicy = .never
        settings.urlCache = nil
        settings.timeoutIntervalForRequest = 180
        settings.timeoutIntervalForResource = 300
        return URLSession(configuration: settings)
    }()

    private struct Message: Encodable { let raw, kind, attempt: String }

    /// Everything that leaves the phone: the words, what kind of message they
    /// are, and a random number so a second try isn't counted twice.
    func request(for message: String, attempt: String, fromPicture: Bool = false) throws -> URLRequest {
        var request = URLRequest(url: server.appending(path: "api/scan"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        // The person has read the same sentence the scan page shows.
        request.setValue("2", forHTTPHeaderField: "X-CatPhish-Guest-AI")
        let kind = fromPicture || Words.readsAsText(message) ? "sms" : "email"
        request.httpBody = try JSONEncoder().encode(Message(raw: message, kind: kind, attempt: attempt))
        return request
    }

    func check(_ message: String, attempt: String, fromPicture: Bool = false) async throws -> Answer {
        let request = try request(for: message, attempt: attempt, fromPicture: fromPicture)
        let data: Data, response: URLResponse
        do {
            (data, response) = try await session.data(for: request)
        } catch {
            if Task.isCancelled { throw CancellationError() }
            throw ScanProblem.unreachable
        }
        return try Self.read(data, status: (response as? HTTPURLResponse)?.statusCode ?? 0)
    }

    static func read(_ data: Data, status: Int) throws -> Answer {
        if status == 200 {
            guard let answer = try? JSONDecoder().decode(Answer.self, from: data) else {
                throw ScanProblem.unreachable   // the answer was cut off
            }
            return answer
        }
        let body = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        let detail = body?["detail"]
        let more = detail as? [String: Any]
        let said = (more?["message"] ?? detail) as? String
            ?? "Something went wrong on our side. Please try again in a minute."
        if status == 429, more?["needs_auth"] as? Bool == true {
            throw ScanProblem.usedUp(said, (more?["refresh_at"] as? String).flatMap(date))
        }
        throw [400, 413, 422].contains(status) ? ScanProblem.refused(said) : ScanProblem.trouble(said)
    }

    private static func date(_ text: String) -> Date? {
        let reader = ISO8601DateFormatter()
        for options: ISO8601DateFormatter.Options in [[.withInternetDateTime],
                                                      [.withInternetDateTime, .withFractionalSeconds]] {
            reader.formatOptions = options
            if let date = reader.date(from: text) { return date }
        }
        return nil
    }
}
