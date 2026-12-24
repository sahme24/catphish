import XCTest
@testable import CatPhish

/// Reading the server's answer. The files in Answers came from a real server.
final class AnswerTests: XCTestCase {
    private func file(_ name: String) throws -> Data {
        try Data(contentsOf: XCTUnwrap(Bundle(for: Self.self).url(forResource: name, withExtension: "json")))
    }

    private func problem(_ data: Data, _ status: Int) -> ScanProblem? {
        do { _ = try ScanClient.read(data, status: status); return nil } catch { return error as? ScanProblem }
    }

    func testLikelyScam() throws {
        let answer = try ScanClient.read(file("likely_scam"), status: 200)
        XCTAssertEqual(answer.label, "Likely scam")
        XCTAssertEqual(answer.advice, "Don't click or reply. Open the company's site yourself to check.")
        XCTAssertEqual(answer.tone, .bad)
        XCTAssertFalse(answer.warnings.isEmpty)
        XCTAssertEqual(answer.plan?.next_steps.count, 3)
        XCTAssertEqual(answer.heading("dont", ""), "What NOT to do")
        XCTAssertEqual(answer.checksLeft, 1)
    }

    func testBeCareful() throws {
        let answer = try ScanClient.read(file("be_careful"), status: 200)
        XCTAssertEqual(answer.label, "Be careful")
        XCTAssertEqual(answer.tone, .warn)
        XCTAssertFalse(answer.isCalm)
        XCTAssertFalse(answer.warnings.isEmpty)
    }

    func testNothingFoundWithoutTheAIReviewIsNotGreen() throws {
        let answer = try ScanClient.read(file("nothing_found"), status: 200)
        XCTAssertEqual(answer.label, "Nothing found by our checks")
        XCTAssertEqual(answer.tone, .neutral)
        XCTAssertTrue(answer.isCalm)
        XCTAssertTrue(answer.warnings.isEmpty)
    }

    func testNothingFoundWithTheAIReview() throws {
        let sent = #"{"outcome":{"key":"nothing_found","label":"Nothing found","advice":"That's not a guarantee.","tone":"ok","tip":{"title":"Do you know them?","text":"Ask."}},"ai_opinion":{"summary":"An ordinary message."}}"#
        let answer = try ScanClient.read(Data(sent.utf8), status: 200)
        XCTAssertEqual(answer.tone, .ok)
        XCTAssertEqual(answer.tip?.title, "Do you know them?")
        XCTAssertEqual(answer.review, "An ordinary message.")
    }

    func testAPartWeCannotReadDoesNotLoseTheAnswer() throws {
        let sent = #"{"outcome":{"key":"likely_scam","label":"Likely scam","advice":"Don't click."},"findings":7,"action_plan":null,"checks":[{"new":1}]}"#
        let answer = try ScanClient.read(Data(sent.utf8), status: 200)
        XCTAssertEqual(answer.tone, .bad)
        XCTAssertTrue(answer.findings.isEmpty)
        XCTAssertNil(answer.plan)
    }

    /// An answer we don't know yet must never look calm.
    func testAnUnknownResultIsAWarning() throws {
        let sent = #"{"outcome":{"key":"new","label":"New","advice":"Wait."}}"#
        XCTAssertEqual(try ScanClient.read(Data(sent.utf8), status: 200).tone, .warn)
    }

    func testAnAnswerThatWasCutOffIsNoAnswer() {
        XCTAssertEqual(problem(Data(#"{"outcome":{"key":"nothi"#.utf8), 200), .unreachable)
        XCTAssertEqual(problem(Data("{}".utf8), 200), .unreachable)
        XCTAssertEqual(problem(Data("<html>".utf8), 200), .unreachable)
    }

    func testDailyLimit() throws {
        guard case .usedUp(let said, let back) = try problem(file("daily_limit"), 429) else { return XCTFail() }
        XCTAssertEqual(said, "You've used today's guest scans. Sign in free to keep scanning.")
        XCTAssertNotNil(back)
        XCTAssertEqual(try problem(file("daily_limit"), 429)?.canTryAgain, false)
    }

    func testBusyServer() {
        let busy = #"{"detail":"The scanner is busy. Please try again shortly.","verdict_label":"Not checked","outcome":{"advice":"Busy"}}"#
        for status in [429, 503] {
            let found = problem(Data(busy.utf8), status)
            XCTAssertEqual(found, .trouble("The scanner is busy. Please try again shortly."))
            XCTAssertEqual(found?.canTryAgain, true)
        }
        XCTAssertEqual(problem(Data("Bad gateway".utf8), 502),
                       .trouble("Something went wrong on our side. Please try again in a minute."))
    }

    func testAMessageThatIsTooLong() {
        XCTAssertEqual(problem(Data(#"{"detail":"Too large."}"#.utf8), 413), .refused("Too large."))
    }
}
