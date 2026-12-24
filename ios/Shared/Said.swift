import Foundation

/// Sentences the app shows. `tools/same_words.py` checks that the ones shared
/// with the website are still the website's own.
enum Said {
    // static/scan.html
    static let privacy = "Each guest scan can send a filtered excerpt and findings to our AI provider for review. Signed-in reviews use our AI provider or, with your own API key, the company that key belongs to. We check domains and eligible links with threat services. Scans with AI may also visit links, which can alert the sender. After your daily AI scans, basic scans do neither. We don’t save message bodies."
    static let secrets = "Remove secrets before scanning."
    static let disclaimer = "An automated second opinion, not a guarantee. It can miss a scam or flag a real message. Before you pay, reply or sign in, contact the company using a number or app you find yourself."
    static let slow = "Still working. This can take a minute. You can leave this page open."

    static let nothingCopied = "There’s nothing copied yet. Press and hold the message, tap Copy, then come back and tap Paste."
    static let noWordsInPicture = "We couldn’t read any words in that picture. Try one that shows the whole message."
    static let nothingShared = "We couldn’t find a picture, text or link to check. Share a screenshot of the message instead."
}
