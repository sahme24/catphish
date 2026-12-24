import Foundation

/// Getting the words of a message ready, the same way the website does.
enum Words {
    // static/scan.html, readsAsText()
    private static let header = regex(#"^(from|subject|received|reply-to|return-path|delivered-to|message-id|mime-version|content-type|authentication-results|dkim-signature)[ \t]*:"#)
    private static let line = regex(#"^[>*\s]*(to|cc|date|sent|de|à|objet|envoyé|von|an|betreff|gesendet|para|asunto|enviado|fecha|assunto|data|da|a|oggetto|inviato)\*?[ \t\u00a0]*:"#)
    private static let passedOn = regex(#"^[>\s]*-{2,}\s*(forwarded message|original message|message transféré|message d.origine|weitergeleitete nachricht|ursprüngliche nachricht|mensaje (reenviado|original)|mensagem (encaminhada|original)|messaggio (inoltrato|originale))"#)
    private static let code = regex(#"<(html|body|table|td|div|p|br|a)[\s/>]"#)

    /// A message with an email's headers is an email. Anything else copied on
    /// a phone is checked as a text.
    static func readsAsText(_ message: String) -> Bool {
        let text = message.trimmingCharacters(in: .whitespacesAndNewlines)
        let lines = Set(line.matches(in: text, range: all(text)).map {
            (text as NSString).substring(with: $0.range(at: 1)).lowercased()
        })
        return !(found(header, text) || lines.count > 1 || found(passedOn, text) || found(code, text))
    }

    // threadline/ocr.py, join_wrapped_links(), and a break right after "http://"
    private static let wrapped = regex(#"((?<!\S)(?:https?://|www\.)[^\s]{0,300}|(?<!\S)[\w.-]{1,100}-)[ \t]*\n[ \t]*(?!https?://|www\.)([^\s]{1,300})"#, [.caseInsensitive])
    private static let hasDomain = regex(#"^[\w-]*(?:\.[\w-]+)*\.?[a-z]{2,}/|^[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}$"#, [.caseInsensitive])
    private static let pathMark = regex(#"[/=&?%_]"#)

    /// Puts a link back together when the picture showed it on several lines.
    static func joinWrappedLinks(_ message: String) -> String {
        var text = message
        for _ in 0..<4 {
            let source = text as NSString
            var joined = "", end = 0
            for match in wrapped.matches(in: text, range: all(text)) {
                joined += source.substring(with: NSRange(location: end, length: match.range.location - end))
                let first = source.substring(with: match.range(at: 1))
                let rest = source.substring(with: match.range(at: 2))
                joined += belongs(rest, to: first) ? first + rest : source.substring(with: match.range)
                end = match.range.location + match.range.length
            }
            joined += source.substring(from: end)
            if joined == text { break }
            text = joined
        }
        return text
    }

    private static func belongs(_ rest: String, to first: String) -> Bool {
        var bare = rest
        while let last = bare.last, ".,;:!?)".contains(last) { bare.removeLast() }
        if found(hasDomain, bare) { return true }
        let start = first.lowercased()
        guard start.hasPrefix("http") || start.hasPrefix("www.") else { return false }
        return first.hasSuffix("-") || found(pathMark, rest)
            || "/=&?%_".contains(first.last!) && rest.contains(where: \.isNumber)
    }

    private static let statusBar = regex(#"^(\d{1,2}[:.]\d{2}( ?[ap]m)?|\d{1,3} ?%?|5g|4g|lte|[.\s•·]+)$"#)

    /// The words of a picture, top to bottom, without the phone's own clock and
    /// battery at the very top. `fromTop` is 0 at the top edge and 1 at the bottom.
    static func tidy(_ lines: [(text: String, fromTop: Double)]) -> String {
        joinWrappedLinks(lines
            .filter { !($0.fromTop < 0.06 && found(statusBar, $0.text)) }
            .map(\.text).joined(separator: "\n"))
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func regex(_ pattern: String,
                              _ options: NSRegularExpression.Options = [.caseInsensitive, .anchorsMatchLines]) -> NSRegularExpression {
        try! NSRegularExpression(pattern: pattern, options: options)
    }
    private static func all(_ text: String) -> NSRange { NSRange(location: 0, length: (text as NSString).length) }
    private static func found(_ pattern: NSRegularExpression, _ text: String) -> Bool {
        pattern.firstMatch(in: text, range: all(text)) != nil
    }
}
