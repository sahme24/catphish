import XCTest

/// What every test here needs: patient taps, and a note of when and where each
/// one happened, so the video can show it.
class PhoneTest: XCTestCase {
    let photos = XCUIApplication(bundleIdentifier: "com.apple.mobileslideshow")
    let app = XCUIApplication()
    let out = ProcessInfo.processInfo.environment["OUT"].map(URL.init(fileURLWithPath:))

    override func setUp() {
        continueAfterFailure = false
        addTeardownBlock { [self] in
            if (testRun?.failureCount ?? 0) > 0 {
                shoot("failed-\(name.filter(\.isLetter))")
                for (part, tree) in [("photos", photos), ("app", app)] where tree.state != .notRunning {
                    write(tree.debugDescription, "failed-\(part).txt")
                }
            }
        }
    }

    func mark(_ what: String) {
        print("MARK \(Date().timeIntervalSince1970) \(what)")
    }

    /// 0 is black, 1 is white. For the whole screen, or around one spot of it.
    func brightness(_ spot: CGPoint? = nil) -> CGFloat {
        guard var screen = XCUIScreen.main.screenshot().image.cgImage else { return 1 }
        if let spot {
            let place = CGRect(x: spot.x * CGFloat(screen.width), y: spot.y * CGFloat(screen.height), width: 10, height: 10)
            screen = screen.cropping(to: place) ?? screen
        }
        var pixel = [UInt8](repeating: 0, count: 4)
        let one = CGContext(data: &pixel, width: 1, height: 1, bitsPerComponent: 8, bytesPerRow: 4,
                            space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)
        one?.interpolationQuality = .medium
        one?.draw(screen, in: CGRect(x: 0, y: 0, width: 1, height: 1))
        return CGFloat(Int(pixel[0]) + Int(pixel[1]) + Int(pixel[2])) / 765
    }

    func pause(_ seconds: Double) { Thread.sleep(forTimeInterval: seconds) }

    func shoot(_ name: String) {
        guard let out else { return }
        try? XCUIScreen.main.screenshot().pngRepresentation.write(to: out.appending(path: "\(name).png"))
    }

    func write(_ text: String, _ name: String) {
        guard let out else { return }
        try? text.write(to: out.appending(path: name), atomically: true, encoding: .utf8)
    }

    func tap(_ element: XCUIElement, _ what: String, wait: Double = 30, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertTrue(element.waitForExistence(timeout: wait), "no \(what)", file: file, line: line)
        let spot = element.frame
        mark("tap \(what) \(spot.midX) \(spot.midY)")
        element.tap()
    }

    /// The first of these that turns up.
    func first(of options: [XCUIElement], wait: Double = 30) -> XCUIElement? {
        let end = Date().addingTimeInterval(wait)
        repeat {
            if let found = options.first(where: \.exists) { return found }
            pause(0.3)
        } while Date() < end
        return nil
    }

    func named(_ label: String, in tree: XCUIApplication) -> XCUIElement {
        tree.descendants(matching: .any).matching(NSPredicate(format: "label == %@", label)).firstMatch
    }

    func result(in tree: XCUIApplication) -> XCUIElement { tree.staticTexts["result"].firstMatch }

    func openApp(port: String = "8791", _ more: [String] = []) {
        // From the home screen, so no "back to Photos" sits in the status bar.
        XCUIDevice.shared.press(.home)
        app.launchArguments = ["-server-port", port] + more
        app.launch()
    }

    func paste(_ message: String) {
        UIPasteboard.general.string = message
        tap(app.buttons["Paste"].firstMatch, "Paste")
        if app.buttons["check"].waitForExistence(timeout: 8) { return }
        // Apple's button normally pastes without a question. Now and then, on a
        // slow Mac, the phone asks after all.
        let allow = XCUIApplication(bundleIdentifier: "com.apple.springboard").alerts.buttons["Allow Paste"].firstMatch
        if allow.exists {
            print("AUDIT paste: the phone asked first")
            allow.tap()
        }
        XCTAssertTrue(app.buttons["check"].waitForExistence(timeout: 30))
    }

    func expect(_ label: String, in tree: XCUIApplication, file: StaticString = #filePath, line: UInt = #line) {
        let shown = result(in: tree)
        XCTAssertTrue(shown.waitForExistence(timeout: 60), "no result", file: file, line: line)
        XCTAssertTrue(shown.label.contains(label), "said \(shown.label)", file: file, line: line)
        mark("answer \(shown.label)")
    }
}

/// Made up for these tests. The addresses end in .example, so they can't exist.
enum Invented {
    static let parcel = "Your parcel is on hold because of an unpaid customs fee of $2.95. Enter your card number and password within 12 hours or it will be returned: http://parcel-fee.example/pay"
    static let family = "Hi Mom, dinner is at 6 on Sunday. I'll bring the salad. Can you pick up some bread on the way?"
}
