import XCTest

/// The video: every way in, at a pace a person can follow.
final class FilmTests: PhoneTest {
    /// Not filmed: Photos' welcome screens and the first share, which asks to agree.
    func testBeforeTheFilm() {
        // The app comes first, as for everyone who just installed it.
        openApp()
        tap(app.buttons["screenshot"].firstMatch, "Check a screenshot")
        pause(4)
        write(app.debugDescription, "picker.txt")
        shoot("picker")
        app.terminate()

        openPhotos()
        pause(5)
        openPhotos()
        write(photos.debugDescription, "photos-grid.txt")
        openPicture(minute: "9:32")
        write(photos.debugDescription, "photos-picture.txt")
        share()
        let check = photos.buttons["check"].firstMatch
        if check.waitForExistence(timeout: 40) {
            shoot("share-first-time")
            tap(check, "Check it")
        }
        expect("Likely scam", in: photos)
        write(photos.debugDescription, "share-answer.txt")
        tap(photos.buttons["Close"].firstMatch, "Close")
        photos.terminate()
    }

    /// Asks for the photos when the person taps for it, then shows the newest
    /// screenshot without checking it.
    func testTheNewestScreenshotIsOffered() {
        openApp()
        tap(app.buttons["ask-photos"].firstMatch, "Show my newest screenshot")
        let allow = phone.alerts.buttons.matching(NSPredicate(format: "label CONTAINS 'Full Access'")).firstMatch
        XCTAssertTrue(allow.waitForExistence(timeout: 30), "no question about the photos")
        shoot("photos-question")
        allow.tap()
        XCTAssertTrue(app.buttons["screenshot"].waitForExistence(timeout: 30))
        takeAScreenshotOfTheText()
        // The first one ever comes with a tip from Apple. This taps "Keep Full Screen".
        pause(8)
        shoot("screenshot-tip")
        phone.coordinate(withNormalizedOffset: CGVector(dx: 0.42, dy: 0.322)).tap()
        pause(2)
        openFromHomeScreen()
        pause(3)
        XCTAssertTrue(app.buttons["check-newest"].exists, "it was checked without a tap")
        shoot("offer")
        app.terminate()
    }

    func testFilm1OneTap() {
        takeAScreenshotOfTheText()
        openFromHomeScreen()
        mark("offered")
        shoot("still-1-one-tap")
        pause(3)
        tap(app.buttons["check-newest"].firstMatch, "Check this screenshot")
        expect("Likely scam", in: app)
        shoot("still-2-one-tap-answer")
        pause(3)
        app.swipeUp(velocity: .slow)
        pause(2)
        mark("end one tap")
    }

    func testFilm2Share() {
        openPhotos()
        pause(1.5)
        mark("scene share")
        openPicture(minute: "9:32")
        pause(2.5)
        share()
        expect("Likely scam", in: photos)
        shoot("still-3-share")
        pause(3.5)
        photos.scrollViews.containing(.staticText, identifier: "result").firstMatch.swipeUp(velocity: .slow)
        pause(2.5)
        tap(photos.buttons["Close"].firstMatch, "Close")
        mark("end share")
    }

    func testFilm3TheApp() {
        openApp()
        pause(3)
        let other = app.buttons["Check something else"].firstMatch
        if other.exists { other.tap() }
        XCTAssertTrue(app.buttons["screenshot"].waitForExistence(timeout: 30))
        mark("scene screenshot")
        shoot("home")
        pause(2)
        tap(app.buttons["screenshot"].firstMatch, "Check a screenshot")
        pause(2)
        let bank = picture(minute: "9:35", in: app)
        XCTAssertTrue(bank.waitForExistence(timeout: 40), "no pictures to choose from")
        touch(bank, "the picture")
        XCTAssertTrue(app.buttons["check"].waitForExistence(timeout: 60))
        shoot("still-4-words")
        pause(3)
        tap(app.buttons["check"].firstMatch, "Check it")
        expect("Be careful", in: app)
        shoot("still-5-screenshot-answer")
        pause(3)
        app.swipeUp(velocity: .slow)
        pause(2.5)
        tap(app.buttons["Back"].firstMatch, "Back")
        pause(1.5)

        mark("scene paste")
        paste(Invented.parcel)
        pause(2)
        tap(app.buttons["check"].firstMatch, "Check it")
        expect("Likely scam", in: app)
        pause(3)
        tap(app.buttons["Back"].firstMatch, "Back")
        pause(1)

        mark("scene calm")
        paste(Invented.family)
        pause(2)
        tap(app.buttons["check"].firstMatch, "Check it")
        expect("Nothing found", in: app)
        shoot("still-6-calm")
        pause(3)
        mark("end")
    }

    private var phone: XCUIApplication { XCUIApplication(bundleIdentifier: "com.apple.springboard") }

    /// A strange text fills the screen. tools/film.sh takes the screenshot, the
    /// way the two side buttons do.
    private func takeAScreenshotOfTheText() {
        openPhotos()
        openPicture(minute: "9:38")
        pause(1.5)
        // One tap in the middle hides everything around the picture.
        phone.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.55)).tap()
        pause(1.5)
        mark("scene one tap")
        pause(3)
        guard let out else { return }
        let answer = out.appending(path: "screenshot-taken")
        try? FileManager.default.removeItem(at: answer)
        mark("screenshot wanted")
        write("please", "screenshot-wanted")
        for _ in 0..<240 where !FileManager.default.fileExists(atPath: answer.path) { pause(0.5) }
        mark("screenshot taken")
        // The text has a white page. The open screenshot has a dark edge.
        for _ in 0..<60 where brightness(CGPoint(x: 0.06, y: 0.97)) > 0.8 { pause(0.5) }
        mark("screenshot open")
        pause(2)
        shoot("screenshot-open")
    }

    private func openFromHomeScreen() {
        // The new screenshot is open over the whole screen. The first time only
        // closes that, the second time goes home.
        let icon = phone.icons["CatPhish"].firstMatch
        for round in 1...6 {
            XCUIDevice.shared.press(.home)
            mark("home pressed")
            if isReady(icon) { break }
            // Our icon sits on the second page.
            if round > 1 {
                phone.swipeLeft()
                if isReady(icon) { break }
            }
        }
        mark("home screen")
        pause(1)
        tap(icon, "the CatPhish icon")
        XCTAssertTrue(app.buttons["check-newest"].waitForExistence(timeout: 60), "the screenshot isn't offered")
    }

    private func isReady(_ icon: XCUIElement) -> Bool {
        for _ in 0..<8 {
            if icon.exists, icon.isHittable { return true }
            pause(0.4)
        }
        return false
    }

    private func openPhotos() {
        XCUIDevice.shared.press(.home)
        photos.launch()
        // Its welcome screens can take a while to show up, on top of the pictures.
        let welcome = ["Continue", "Get Started", "Not Now", "OK"].map { photos.buttons[$0].firstMatch }
        let ours = picture(minute: "9:32", in: photos)
        var calm = 0
        for _ in 0..<30 where calm < 3 {
            let no = phone.alerts.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Don'")).firstMatch
            if let button = ([no] + welcome).first(where: \.exists) {
                button.tap()
                calm = 0
            } else if ours.exists {
                calm += 1
            } else if photos.buttons["PUOneUpBarButtonItemIdentifierDone"].exists {
                // Photos opens where it was left: on one picture.
                photos.buttons["PUOneUpBarButtonItemIdentifierDone"].tap()
            }
            pause(1)
        }
    }

    /// Our two pictures carry different times, and Photos reads them out.
    private func picture(minute: String, in tree: XCUIApplication) -> XCUIElement {
        tree.images.matching(NSPredicate(format: "label CONTAINS %@", ", " + minute)).firstMatch
    }

    private func openPicture(minute: String) {
        let ours = picture(minute: minute, in: photos)
        XCTAssertTrue(ours.waitForExistence(timeout: 40), "no picture from \(minute)")
        for _ in 0..<3 {
            touch(ours, "the picture")
            if photos.buttons["Share"].waitForExistence(timeout: 12) { return }
        }
        XCTFail("the picture didn't open")
    }

    /// Photos says its pictures can't be tapped, so tap the place where one is.
    private func touch(_ element: XCUIElement, _ what: String) {
        let spot = element.frame
        mark("tap \(what) \(spot.midX) \(spot.midY)")
        phone.coordinate(withNormalizedOffset: .zero)
            .withOffset(CGVector(dx: spot.midX, dy: spot.midY)).tap()
    }

    private func share() {
        tap(photos.buttons["Share"].firstMatch, "Share")
        let ours = named("CatPhish", in: photos)
        if !ours.waitForExistence(timeout: 20) {
            // A phone can keep new apps one step away, behind More.
            write(photos.debugDescription, "share-menu.txt")
            shoot("share-menu-without")
            let more = photos.descendants(matching: .any).matching(NSPredicate(format: "label == 'More'"))
                .allElementsBoundByIndex.last { $0.frame.minY > 300 }
            if let more { tap(more, "More") }
            pause(4)
            write(photos.debugDescription, "share-more.txt")
            shoot("share-more")
        }
        XCTAssertTrue(ours.waitForExistence(timeout: 20), "CatPhish is not in the Share menu")
        pause(2)
        shoot("share-menu")
        tap(ours, "CatPhish")
    }
}
