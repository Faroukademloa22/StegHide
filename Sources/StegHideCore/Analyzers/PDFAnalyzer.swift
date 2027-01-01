import Foundation
import PDFKit

public enum PDFAnalyzer {
    public static let signature: [UInt8] = Array("%PDF-".utf8)

    public static func analyze(data: Data, url: URL) -> [Finding] {
        var findings: [Finding] = []
        let bytes = [UInt8](data)
        guard bytes.count >= 8, Array(bytes[0..<5]) == signature else {
            return [
                Finding(
                    severity: .low,
                    category: "Structure",
                    title: "Invalid PDF header",
                    detail: "File does not begin with %PDF-."
                )
            ]
        }

        // Convert via ISO-Latin-1 so every byte maps 1:1 to a character offset safely
        let latin = String(data: data, encoding: .isoLatin1) ?? ""
        // Normalize PDF hex-escaped names (e.g., /J#61vaScript -> /JavaScript) to catch obfuscation
        let normalized = decodePDFHexEscapes(in: latin)
        let hadHexObfuscation = containsSuspiciousHexEscape(in: latin)

        if hadHexObfuscation {
            findings.append(
                Finding(
                    severity: .high,
                    category: "Obfuscation",
                    title: "Hex-escaped PDF name obfuscation detected",
                    detail: "PDF uses #XX hex escapes inside dictionary names (commonly used to hide /JavaScript, /OpenAction, or /EmbeddedFile from naive scanners)."
                )
            )
        }

        // 1. Check active / risky PDF keywords (read-only static match)
        let riskyKeywords: [(pattern: String, title: String, severity: RiskLevel, detail: String)] = [
            ("/JavaScript", "Embedded JavaScript (/JavaScript)", .high, "PDF contains JavaScript actions or streams. JavaScript in PDFs is a common vector for hidden behavior or exploits."),
            ("/JS", "Embedded JavaScript shorthand (/JS)", .high, "PDF contains /JS entries indicating executable script code."),
            ("/OpenAction", "Automatic open action (/OpenAction)", .high, "PDF executes an action automatically when opened."),
            ("/AA", "Additional automatic actions (/AA)", .medium, "PDF defines additional automatic trigger actions (page open, close, focus, etc.)."),
            ("/Launch", "External program launch action (/Launch)", .high, "PDF attempts to launch an external command or application."),
            ("/SubmitForm", "Form submission action (/SubmitForm)", .medium, "PDF can submit data to an external target."),
            ("/EmbeddedFile", "Embedded file stream (/EmbeddedFile)", .medium, "PDF contains one or more embedded hidden files/attachments."),
            ("/Filespec", "File specification (/Filespec)", .low, "PDF references attached or external file specifications."),
            ("/RichMedia", "Rich media / Flash embed (/RichMedia)", .medium, "PDF contains embedded multimedia content which can conceal payloads."),
            ("/XFA", "Dynamic XFA form (/XFA)", .low, "PDF uses XML Forms Architecture, which increases parsing complexity."),
            ("/Encrypt", "PDF encryption dictionary (/Encrypt)", .low, "PDF uses built-in encryption/permissions; compressed streams cannot be fully inspected statically.")
        ]

        for item in riskyKeywords {
            let count = countWordToken(item.pattern, in: normalized)
            if count > 0 {
                // Skip /JS if already reported via /JavaScript unless /JS appears more times separately
                if item.pattern == "/JS" && countWordToken("/JavaScript", in: normalized) > 0 && count == 0 {
                    continue
                }
                findings.append(
                    Finding(
                        severity: item.severity,
                        category: "PDF Active Content",
                        title: "\(item.title) (×\(count))",
                        detail: item.detail
                    )
                )
            }
        }

        // 2. Count external URIs
        let uriCount = countWordToken("/URI", in: normalized)
        if uriCount >= 10 {
            findings.append(
                Finding(
                    severity: .low,
                    category: "External Links",
                    title: "Multiple external URI links (/URI ×\(uriCount))",
                    detail: "PDF contains many external links; review destinations before opening."
                )
            )
        }

        // 3. Check incremental updates (multiple %%EOF) & trailing data after last %%EOF
        let eofNeedle = Array("%%EOF".utf8)
        let eofOffsets = findAllOccurrences(eofNeedle, in: bytes)
        if eofOffsets.count > 1 {
            findings.append(
                Finding(
                    severity: .low,
                    category: "Structure",
                    title: "Multiple %%EOF markers (\(eofOffsets.count)) — incremental updates",
                    detail: "PDF has appended revision blocks. Legitimate edits/signatures create these, but old hidden objects can also remain in earlier revisions."
                )
            )
        }

        if let lastEOF = eofOffsets.last {
            var afterEOF = lastEOF + eofNeedle.count
            // Allow standard trailing CR/LF/whitespace after %%EOF
            while afterEOF < bytes.count && (bytes[afterEOF] == 0x0A || bytes[afterEOF] == 0x0D || bytes[afterEOF] == 0x20 || bytes[afterEOF] == 0x09) {
                afterEOF += 1
            }
            if afterEOF < bytes.count {
                let trailingCount = bytes.count - afterEOF
                let trailingData = Data(bytes[afterEOF..<bytes.count])
                let entropy = BinaryUtils.shannonEntropy(of: trailingData)
                findings.append(
                    Finding(
                        severity: trailingCount >= 16 ? .high : .medium,
                        category: "Appended Data",
                        title: "Trailing data after PDF %%EOF — \(BinaryUtils.formatBytes(Int64(trailingCount)))",
                        detail: String(format: "%d extra bytes found after the final %%EOF marker (entropy: %.2f bits/byte).", trailingCount, entropy),
                        offset: Int64(afterEOF)
                    )
                )
                for sig in BinaryUtils.detectSignatures(in: trailingData, baseOffset: afterEOF) {
                    findings.append(
                        Finding(
                            severity: .high,
                            category: "Polyglot / Embedded File",
                            title: "Embedded file signature in trailing data: \(sig.label)",
                            detail: "A known file header was detected past the final PDF %%EOF marker.",
                            offset: Int64(sig.offset)
                        )
                    )
                }
            }
        } else {
            findings.append(
                Finding(
                    severity: .low,
                    category: "Structure",
                    title: "Missing %%EOF marker",
                    detail: "PDF ended without a standard %%EOF trailer."
                )
            )
        }

        // 4. Safe PDFKit annotation check (never executes scripts)
        if let doc = PDFDocument(url: url) {
            var suspiciousAnnotations = 0
            for i in 0..<min(doc.pageCount, 50) {
                if let page = doc.page(at: i) {
                    for annot in page.annotations {
                        if let t = annot.type, t == "FileAttachment" || t == "Sound" || t == "Movie" || t == "RichMedia" {
                            suspiciousAnnotations += 1
                        }
                    }
                }
            }
            if suspiciousAnnotations > 0 {
                findings.append(
                    Finding(
                        severity: .medium,
                        category: "PDF Annotations",
                        title: "Found \(suspiciousAnnotations) embedded media/file attachment annotation(s)",
                        detail: "PDF pages include FileAttachment/Sound/Movie/RichMedia annotations that can store hidden payloads."
                    )
                )
            }
        }

        return findings
    }

    // Counts exact PDF name tokens (ensuring e.g. `/JS` does not match `/JavaScript` or `/JSon`).
    private static func countWordToken(_ token: String, in text: String) -> Int {
        let escaped = NSRegularExpression.escapedPattern(for: token)
        guard let regex = try? NSRegularExpression(pattern: "\(escaped)(?![A-Za-z0-9_])") else {
            return 0
        }
        let range = NSRange(text.startIndex..<text.endIndex, in: text)
        return regex.numberOfMatches(in: text, range: range)
    }

    private static func findAllOccurrences(_ needle: [UInt8], in haystack: [UInt8]) -> [Int] {
        var offsets: [Int] = []
        var start = 0
        while let idx = BinaryUtils.findSubsequence(needle, in: haystack, startIndex: start) {
            offsets.append(idx)
            start = idx + needle.count
        }
        return offsets
    }

    private static func containsSuspiciousHexEscape(in text: String) -> Bool {
        let pattern = "/[A-Za-z0-9_]*#[0-9A-Fa-f]{2}[A-Za-z0-9_#]*"
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return false }
        let range = NSRange(text.startIndex..<text.endIndex, in: text)
        for match in regex.matches(in: text, range: range) {
            guard let swiftRange = Range(match.range, in: text) else { continue }
            let raw = String(text[swiftRange])
            let decoded = decodePDFHexEscapes(in: raw)
            if ["/JavaScript", "/JS", "/OpenAction", "/AA", "/Launch", "/EmbeddedFile", "/Filespec", "/URI", "/SubmitForm"]
                .contains(where: { decoded.hasPrefix($0) }) {
                return true
            }
        }
        return false
    }

    private static func decodePDFHexEscapes(in text: String) -> String {
        guard text.contains("#") else { return text }
        let pattern = "/[A-Za-z0-9_#]+"
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return text }
        let ns = text as NSString
        let matches = regex.matches(in: text, range: NSRange(location: 0, length: ns.length))
        guard !matches.isEmpty else { return text }

        let result = NSMutableString(string: text)
        for match in matches.reversed() {
            let token = ns.substring(with: match.range)
            guard token.contains("#") else { continue }
            var out = ""
            let chars = Array(token)
            var i = 0
            while i < chars.count {
                if chars[i] == "#", i + 2 < chars.count,
                   let byte = UInt8(String([chars[i + 1], chars[i + 2]]), radix: 16) {
                    out.append(Character(UnicodeScalar(byte)))
                    i += 3
                } else {
                    out.append(chars[i])
                    i += 1
                }
            }
            result.replaceCharacters(in: match.range, with: out)
        }
        return result as String
    }
}
