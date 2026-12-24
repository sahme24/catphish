import UIKit
import XCTest
@testable import CatPhish

/// What leaves the phone.
final class SendingTests: XCTestCase {
    private func sent(_ message: String, fromPicture: Bool = false) throws -> (URLRequest, [String: String]) {
        let request = try ScanClient(server: Server.live).request(for: message, attempt: "try-1", fromPicture: fromPicture)
        return (request, try JSONDecoder().decode([String: String].self, from: XCTUnwrap(request.httpBody)))
    }

    func testOnlyTheWordsAreSent() throws {
        let (request, body) = try sent("Hi \"Mom\"\nsee you ☕️")
        XCTAssertEqual(request.url?.absoluteString, "https://catphishai.com/api/scan")
        XCTAssertEqual(request.httpMethod, "POST")
        XCTAssertEqual(body, ["raw": "Hi \"Mom\"\nsee you ☕️", "kind": "sms", "attempt": "try-1"])
        XCTAssertEqual(Set((request.allHTTPHeaderFields ?? [:]).keys), ["Content-Type", "Accept", "X-CatPhish-Guest-AI"])
    }

    func testAnEmailIsSentAsAnEmail() throws {
        XCTAssertEqual(try sent("From: Shop <a@shop.example>\nSubject: Your order\n\nHello").1["kind"], "email")
        XCTAssertEqual(try sent("From: Shop\nToday 9:41", fromPicture: true).1["kind"], "sms")
        XCTAssertEqual(try sent("Date: Friday\nSee you there").1["kind"], "sms")
    }

    func testALinkOnTwoLinesIsPutBackTogether() {
        XCTAssertEqual(Words.joinWrappedLinks("Pay: https://parcel-\nfee.example/pay now"),
                       "Pay: https://parcel-fee.example/pay now")
        XCTAssertEqual(Words.joinWrappedLinks("http://\nrefund-claim.example/pay"), "http://refund-claim.example/pay")
        XCTAssertEqual(Words.joinWrappedLinks("See https://shop.example/a\nThanks"), "See https://shop.example/a\nThanks")
        XCTAssertEqual(Words.joinWrappedLinks("www.a.example\nhttps://b.example"), "www.a.example\nhttps://b.example")
    }

    func testThePhonesOwnClockIsLeftOut() {
        let lines = [("9:41", 0.02), ("5G", 0.02), ("87", 0.02), ("Refund Office", 0.15), ("9:41", 0.3), ("Pay now", 0.4)]
        XCTAssertEqual(Words.tidy(lines.map { (text: $0.0, fromTop: $0.1) }), "Refund Office\n9:41\nPay now")
        XCTAssertEqual(Words.tidy([(text: "Pay $50 now", fromTop: 0.01)]), "Pay $50 now")
    }

    func testAPictureIsReadOnThePhone() async throws {
        let url = try XCTUnwrap(Bundle(for: Self.self).url(forResource: "refund", withExtension: "jpg"))
        let words = try await PictureReader.words(in: Data(contentsOf: url))
        print("READ \(words.replacingOccurrences(of: "\n", with: " / "))")
        XCTAssertTrue(words.contains("http://refund-claim.example/pay"), words)
        XCTAssertTrue(words.contains("tax refund of"), words)
        XCTAssertFalse(words.contains("9:41"), words)
    }
}

/// One check from start to finish, with a stand-in for the server.
@MainActor
final class CheckerTests: XCTestCase {
    private var memory: UserDefaults!

    override func setUp() async throws {
        memory = UserDefaults(suiteName: "tests")
        memory.removePersistentDomain(forName: "tests")
        Stub.answers = []
        Stub.tries = 0
    }

    private func checker() -> Checker {
        let settings = URLSessionConfiguration.ephemeral
        settings.protocolClasses = [Stub.self]
        return Checker(client: ScanClient(server: Server.live, session: URLSession(configuration: settings)), memory: memory)
    }

    private func finish(_ checker: Checker) async throws {
        for _ in 0..<200 where checker.step == .checking { try await Task.sleep(for: .milliseconds(20)) }
    }

    func testNoConnectionThenItWorks() async throws {
        let calm = #"{"outcome":{"key":"nothing_found","label":"Nothing found","advice":"Fine."}}"#
        Stub.answers = [.failure(URLError(.notConnectedToInternet)), .success((200, calm))]
        let checker = checker()
        checker.take(text: "  hello  ")
        XCTAssertEqual(checker.message, "hello")
        XCTAssertFalse(checker.hasAgreed)
        checker.check()
        try await finish(checker)
        XCTAssertEqual(checker.step, .problem(.unreachable))
        checker.check()
        try await finish(checker)
        guard case .answer(let answer) = checker.step else { return XCTFail("\(checker.step)") }
        XCTAssertEqual(answer.label, "Nothing found")
        XCTAssertTrue(checker.hasAgreed)
    }

    func testNothingIsSentWithoutATap() async throws {
        let checker = checker()
        checker.take(text: "hello")
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertEqual(checker.step, .ready)
        XCTAssertEqual(Stub.tries, 0)
    }

    func testOneTapFromAScreenshotToTheAnswer() async throws {
        let scam = #"{"outcome":{"key":"likely_scam","label":"Likely scam","advice":"Don't click."}}"#
        Stub.answers = [.success((200, scam))]
        let url = try XCTUnwrap(Bundle(for: Self.self).url(forResource: "refund", withExtension: "jpg"))
        let checker = checker()
        checker.checkNow(picture: try Data(contentsOf: url))
        XCTAssertEqual(checker.step, .reading)
        for _ in 0..<1000 where checker.step == .reading { try await Task.sleep(for: .milliseconds(20)) }
        try await finish(checker)
        guard case .answer(let answer) = checker.step else { return XCTFail("\(checker.step)") }
        XCTAssertEqual(answer.tone, .bad)
        XCTAssertEqual(Stub.tries, 1)
    }

    func testGoingBackWhileThePictureIsReadSendsNothing() async throws {
        Stub.answers = []
        let before = Stub.tries
        let url = try XCTUnwrap(Bundle(for: Self.self).url(forResource: "refund", withExtension: "jpg"))
        let checker = checker()
        checker.checkNow(picture: try Data(contentsOf: url))
        try await Task.sleep(for: .milliseconds(50))
        checker.startOver()
        try await Task.sleep(for: .seconds(6))
        XCTAssertEqual(checker.step, .start)
        XCTAssertEqual(checker.message, "")
        XCTAssertEqual(Stub.tries, before)
    }

    func testOnlyAFreshScreenshotIsOffered() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        func offered(_ isScreenshot: Bool, _ secondsAgo: Double?, seen: Bool = false) -> Bool {
            NewestScreenshot.isFresh(isScreenshot: isScreenshot, taken: secondsAgo.map { now.addingTimeInterval(-$0) },
                                     isSeen: seen, now: now)
        }
        XCTAssertTrue(offered(true, 20))
        XCTAssertFalse(offered(true, 3600))
        XCTAssertFalse(offered(false, 20))
        XCTAssertFalse(offered(true, nil))
        XCTAssertFalse(offered(true, 20, seen: true))
    }

    func testNothingCopied() {
        let checker = checker()
        checker.take(text: " \n")
        XCTAssertEqual(checker.step, .start)
        XCTAssertFalse(checker.note.isEmpty)
    }

    func testAPictureWithoutWords() async {
        let checker = checker()
        await checker.take(picture: { Data("not a picture".utf8) })
        XCTAssertEqual(checker.step, .start)
        XCTAssertEqual(checker.note, Said.noWordsInPicture)
    }
}

private final class Stub: URLProtocol {
    static var answers: [Result<(Int, String), URLError>] = []
    static var tries = 0

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}
    override func startLoading() {
        Self.tries += 1
        switch Self.answers.isEmpty ? .failure(URLError(.unknown)) : Self.answers.removeFirst() {
        case .success((let status, let body)):
            let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: Data(body.utf8))
            client?.urlProtocolDidFinishLoading(self)
        case .failure(let error):
            client?.urlProtocol(self, didFailWithError: error)
        }
    }
}

final class FontTests: XCTestCase {
    /// A font that doesn't load is quietly replaced by another one.
    func testOurFontsAreThere() {
        for name in ["Gabarito-Bold", "Figtree-Regular", "Figtree-SemiBold"] {
            XCTAssertEqual(UIFont(name: name, size: 18)?.fontName, name)
        }
    }
}
