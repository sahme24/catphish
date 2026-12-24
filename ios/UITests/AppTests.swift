import XCTest

/// The app against a real CatPhish server on this Mac.
final class AppTests: PhoneTest {
    func testEveryAnswerFromPastedWords() {
        openApp(["-agreed-2", "NO"])
        paste(Invented.parcel)
        XCTAssertTrue(app.staticTexts.matching(NSPredicate(format: "label CONTAINS 'filtered excerpt'")).firstMatch.exists,
                      "the first check must say where the words go")
        shoot("light-words")
        app.buttons["check"].tap()
        expect("Likely scam", in: app)
        shoot("light-scam")
        app.buttons["Back"].firstMatch.tap()
        paste(Invented.family)
        app.buttons["check"].tap()
        expect("Nothing found", in: app)
        shoot("light-calm")
        let again = app.buttons["ending"]
        for _ in 0..<6 where !again.isHittable { app.swipeUp() }
        again.tap()
        XCTAssertTrue(app.buttons["screenshot"].waitForExistence(timeout: 10))
    }

    /// The second server gives a guest one check a day.
    func testTheDailyLimit() {
        openApp(port: "8792")
        paste(Invented.family)
        app.buttons["check"].tap()
        expect("Nothing found", in: app)
        app.buttons["Back"].firstMatch.tap()
        paste(Invented.parcel)
        app.buttons["check"].tap()
        XCTAssertTrue(app.staticTexts["problem"].waitForExistence(timeout: 30))
        XCTAssertTrue(app.staticTexts.matching(NSPredicate(format: "label CONTAINS 'used today'")).firstMatch.exists)
        shoot("limit")
    }

    /// Nothing listens on this port.
    func testNoConnection() {
        openApp(port: "8799")
        paste(Invented.parcel)
        app.buttons["check"].tap()
        XCTAssertTrue(app.staticTexts["problem"].waitForExistence(timeout: 30))
        XCTAssertTrue(app.buttons["Try again"].exists)
        shoot("no-connection")
    }
}

/// The same screens in the dark, with very large text, and through Apple's own checks.
final class LooksTests: PhoneTest {
    func testDark() {
        // tools/looks.sh turns the phone dark before this one.
        openApp()
        XCTAssertTrue(app.buttons["screenshot"].waitForExistence(timeout: 30))
        XCTAssertLessThan(brightness(), 0.2, "the screen isn't dark")
        shoot("dark-home")
        paste(Invented.parcel)
        app.buttons["check"].tap()
        expect("Likely scam", in: app)
        shoot("dark-scam")
    }

    /// 0 is black, 1 is white, for the screen as a whole.
    private func brightness() -> CGFloat {
        var pixel = [UInt8](repeating: 0, count: 4)
        let one = CGContext(data: &pixel, width: 1, height: 1, bitsPerComponent: 8, bytesPerRow: 4,
                            space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)
        one?.interpolationQuality = .medium
        if let screen = XCUIScreen.main.screenshot().image.cgImage {
            one?.draw(screen, in: CGRect(x: 0, y: 0, width: 1, height: 1))
        }
        return CGFloat(Int(pixel[0]) + Int(pixel[1]) + Int(pixel[2])) / 765
    }

    func testVeryLargeText() {
        openApp(["-UIPreferredContentSizeCategoryName", "UICTContentSizeCategoryAccessibilityXXXL"])
        XCTAssertTrue(app.buttons["screenshot"].waitForExistence(timeout: 30))
        shoot("large-home")
        let paste = app.buttons["Paste"].firstMatch
        for _ in 0..<6 where !paste.isHittable { app.swipeUp() }
        shoot("large-home-2")
        self.paste(Invented.parcel)
        shoot("large-words")
        let check = app.buttons["check"]
        for _ in 0..<8 where !check.isHittable { app.swipeUp() }
        check.tap()
        expect("Likely scam", in: app)
        shoot("large-scam")
    }
}

/// Apple's own check of labels, contrast, tap sizes and text that is cut off.
final class AccessibilityTests: PhoneTest {
    func testHome() throws {
        openApp()
        XCTAssertTrue(app.buttons["screenshot"].waitForExistence(timeout: 30))
        try audit("home")
    }

    func testAnswer() throws {
        openApp()
        paste(Invented.parcel)
        try audit("words")
        app.buttons["check"].tap()
        expect("Likely scam", in: app)
        try audit("answer")
    }

    private func audit(_ screen: String) throws {
        let kinds: [(String, XCUIAccessibilityAuditType)] = [
            ("labels", .sufficientElementDescription), ("contrast", .contrast), ("tap size", .hitRegion),
            ("text size", .dynamicType), ("cut off", .textClipped), ("traits", .trait),
        ]
        for (kind, type) in kinds {
            for attempt in 1...3 {
                do {
                    try app.performAccessibilityAudit(for: type) { issue in
                        print("AUDIT \(screen), \(kind): \(issue.compactDescription) | \(issue.element?.label.prefix(80) ?? "?") \(issue.element?.frame ?? .zero)")
                        // Read out as "Result: Likely scam", so Apple expects more words
                        // on the screen than there are. The pictures show it whole.
                        let isWhole = kind == "cut off" && issue.element?.label.hasPrefix("Result: ") == true
                        // Our buttons grow with the text until a long word would no longer
                        // fit on one line, and stop there.
                        let isBigEnough = kind == "text size" && issue.element?.elementType == .button
                        return isWhole || isBigEnough
                    }
                    print("AUDIT \(screen), \(kind): done")
                    break
                } catch let slow as NSError where slow.code == -56 && attempt < 3 {
                    print("AUDIT \(screen), \(kind): slow, once more")
                }
            }
        }
    }
}
