import XCTest

/// The video: every way in, at a pace a person can follow.
final class FilmTests: PhoneTest {
    /// Not filmed: Photos' welcome screens and the first share, which asks to agree.
    func testBeforeTheFilm() {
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

        // The same for the picture picker in the app, so it opens quickly.
        openApp()
        tap(app.buttons["screenshot"].firstMatch, "Check a screenshot")
        pause(4)
        write(app.debugDescription, "picker.txt")
        shoot("picker")
        app.terminate()
    }

    /// Asks for the photos when the person taps for it, then shows the newest
    /// screenshot without checking it.
    func testTheNewestScreenshotIsOffered() {
        openApp()
        tap(app.buttons["ask-photos"].firstMatch, "Show my newest screenshot")
        let phone = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        let allow = phone.alerts.buttons.matching(NSPredicate(format: "label CONTAINS 'Full Access'")).firstMatch
        XCTAssertTrue(allow.waitForExistence(timeout: 30), "no question about the photos")
        shoot("photos-question")
        allow.tap()
        XCTAssertTrue(app.buttons["check-newest"].waitForExistence(timeout: 60), "the screenshot isn't offered")
        pause(3)
        XCTAssertTrue(app.buttons["check-newest"].exists, "it was checked without a tap")
        shoot("offer")
        app.terminate()
    }

    func testFilm() {
        XCUIDevice.shared.press(.home)
        pause(2)
        mark("scene one tap")
        let icon = XCUIApplication(bundleIdentifier: "com.apple.springboard").icons["CatPhish"].firstMatch
        for _ in 0..<3 where !icon.isHittable { XCUIApplication(bundleIdentifier: "com.apple.springboard").swipeLeft() }
        mark("home screen")
        pause(1.5)
        tap(icon, "the CatPhish icon")
        XCTAssertTrue(app.buttons["check-newest"].waitForExistence(timeout: 60), "the screenshot isn't offered")
        mark("offered")
        shoot("still-1-one-tap")
        pause(3)
        tap(app.buttons["check-newest"].firstMatch, "Check this screenshot")
        expect("Likely scam", in: app)
        shoot("still-2-one-tap-answer")
        pause(3)
        app.swipeUp(velocity: .slow)
        pause(2)
        app.terminate()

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
        pause(1)

        XCUIDevice.shared.press(.home)
        pause(1)
        openApp()
        XCTAssertTrue(app.buttons["screenshot"].waitForExistence(timeout: 30))
        mark("scene screenshot")
        shoot("home")
        pause(2)
        tap(app.buttons["screenshot"].firstMatch, "Check a screenshot")
        pause(2)
        tap(picture(minute: "9:35", in: app), "the picture")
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

    private func openPhotos() {
        photos.launch()
        // Its welcome screens can take a while to show up, on top of the pictures.
        let welcome = ["Continue", "Get Started", "Not Now", "OK"].map { photos.buttons[$0].firstMatch }
        let ours = picture(minute: "9:32", in: photos)
        for _ in 0..<30 {
            if let button = welcome.first(where: \.exists) {
                button.tap()
                pause(1.5)
            } else if ours.exists, ours.isHittable {
                return
            }
            pause(1)
        }
    }

    /// Our two pictures carry different times, and Photos reads them out.
    private func picture(minute: String, in tree: XCUIApplication) -> XCUIElement {
        tree.images.matching(NSPredicate(format: "label CONTAINS %@", minute)).firstMatch
    }

    private func openPicture(minute: String) {
        let ours = picture(minute: minute, in: photos)
        XCTAssertTrue(ours.waitForExistence(timeout: 40), "no picture from \(minute)")
        tap(ours, "the picture")
    }

    private func share() {
        tap(photos.buttons["Share"].firstMatch, "Share")
        let ours = named("CatPhish", in: photos)
        XCTAssertTrue(ours.waitForExistence(timeout: 40), "CatPhish is not in the Share menu")
        pause(2)
        shoot("share-menu")
        tap(ours, "CatPhish")
    }
}
