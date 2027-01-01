import Foundation

public enum TextAnalyzer {
    private static let zeroWidthScalars: Set<UInt32> = [
        0x200B, // Zero Width Space
        0x200C, // Zero Width Non-Joiner
        0x200D, // Zero Width Joiner
        0x2060, // Word Joiner
        0x2061, // Function Application
        0x2062, // Invisible Times
        0x2063, // Invisible Separator
        0x2064, // Invisible Plus
        0x180E, // Mongolian Vowel Separator
        0x00AD, // Soft Hyphen
        0x034F  // Combining Grapheme Joiner
    ]

    private static let bidiScalars: Set<UInt32> = [
        0x202A, 0x202B, 0x202C, 0x202D, 0x202E, // LRE, RLE, PDF, LRO, RLO
        0x2066, 0x2067, 0x2068, 0x2069,         // LRI, RLI, FSI, PDI
        0x200E, 0x200F                          // LRM, RLM
    ]

    public static func analyze(data: Data) -> [Finding] {
        var findings: [Finding] = []
        guard let text = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .utf16) else {
            return findings
        }

        // 1. Zero-width & invisible Unicode characters (classic Unicode steganography)
        var zwCount = 0
        var zwTypes: [UInt32: Int] = [:]
        var bidiCount = 0
        var tagCharCount = 0
        var nonBOMZwnbspCount = 0

        for (index, scalar) in text.unicodeScalars.enumerated() {
            let v = scalar.value
            if zeroWidthScalars.contains(v) {
                zwCount += 1
                zwTypes[v, default: 0] += 1
            } else if v == 0xFEFF && index > 0 {
                nonBOMZwnbspCount += 1
                zwCount += 1
                zwTypes[v, default: 0] += 1
            } else if bidiScalars.contains(v) {
                bidiCount += 1
            } else if v >= 0xE0000 && v <= 0xE007F {
                tagCharCount += 1
            }
        }

        if zwCount > 0 {
            let breakdown = zwTypes
                .sorted { $0.value > $1.value }
                .prefix(5)
                .map { String(format: "U+%04X (×%d)", $0.key, $0.value) }
                .joined(separator: ", ")
            findings.append(
                Finding(
                    severity: zwCount >= 8 ? .high : .medium,
                    category: "Invisible Unicode",
                    title: "Detected \(zwCount) invisible / zero-width character(s)",
                    detail: "Characters found: \(breakdown). Zero-width characters are commonly used to encode hidden binary messages inside plain text."
                )
            )
        }

        if tagCharCount > 0 {
            findings.append(
                Finding(
                    severity: .high,
                    category: "Invisible Unicode",
                    title: "Detected \(tagCharCount) Unicode Tag character(s) (U+E0000–U+E007F)",
                    detail: "Unicode tag characters are invisible in most viewers and are frequently used for hidden ASCII smuggling."
                )
            )
        }

        if bidiCount > 0 {
            findings.append(
                Finding(
                    severity: .high,
                    category: "Bidi Override",
                    title: "Detected \(bidiCount) bidirectional control character(s)",
                    detail: "Bidi overrides can visually disguise text order or filenames (sometimes called Trojan Source)."
                )
            )
        }

        // 2. Trailing whitespace steganography (SNOW-style spaces/tabs at line ends)
        let lines = text.components(separatedBy: .newlines)
        var trailingSpaceLines = 0
        var mixedTrailingLines = 0
        for line in lines {
            let trimmed = line.replacingOccurrences(of: "[ \\t]+$", with: "", options: .regularExpression)
            if trimmed.count < line.count {
                let tail = line.suffix(line.count - trimmed.count)
                if tail.count >= 2 {
                    trailingSpaceLines += 1
                    if tail.contains(" ") && tail.contains("\t") {
                        mixedTrailingLines += 1
                    }
                }
            }
        }
        if mixedTrailingLines >= 2 || trailingSpaceLines >= 4 {
            findings.append(
                Finding(
                    severity: mixedTrailingLines >= 3 ? .high : .medium,
                    category: "Whitespace Stego",
                    title: "Suspicious trailing whitespace on \(trailingSpaceLines) line(s)",
                    detail: "Found \(trailingSpaceLines) lines with 2+ trailing spaces/tabs (\(mixedTrailingLines) mixing spaces and tabs). This matches classic whitespace steganography (e.g., SNOW)."
                )
            )
        }

        // 3. Mixed-script homoglyph words (e.g. Cyrillic/Greek letters inside Latin words)
        var homoglyphWords: [String] = []
        let tokens = text.components(separatedBy: CharacterSet.alphanumerics.inverted)
        for token in tokens where token.count >= 3 {
            var hasLatin = false
            var hasCyrillicOrGreek = false
            for scalar in token.unicodeScalars {
                let v = scalar.value
                if (v >= 0x41 && v <= 0x5A) || (v >= 0x61 && v <= 0x7A) {
                    hasLatin = true
                } else if (v >= 0x0400 && v <= 0x04FF) || (v >= 0x0370 && v <= 0x03FF) {
                    hasCyrillicOrGreek = true
                }
            }
            if hasLatin && hasCyrillicOrGreek && homoglyphWords.count < 10 {
                homoglyphWords.append(token)
            }
        }
        if !homoglyphWords.isEmpty {
            let sample = homoglyphWords.prefix(5).joined(separator: ", ")
            findings.append(
                Finding(
                    severity: .medium,
                    category: "Homoglyphs",
                    title: "Mixed-script homoglyph characters in \(homoglyphWords.count)+ word(s)",
                    detail: "Words mixing Latin with Cyrillic/Greek lookalikes can hide bits or spoof text. Samples: \(sample)."
                )
            )
        }

        // 4. Embedded Base64 / long hex blobs
        if let base64Match = findSuspiciousBase64(in: text) {
            findings.append(
                Finding(
                    severity: .low,
                    category: "Encoded Blob",
                    title: "Long Base64-like encoded block (\(base64Match.count) chars)",
                    detail: String(format: "High-entropy Base64-like sequence detected (entropy: %.2f bits/char). Preview: \"%@...\"", base64Match.entropy, base64Match.preview)
                )
            )
        }

        _ = nonBOMZwnbspCount
        return findings
    }

    private static func findSuspiciousBase64(in text: String) -> (count: Int, entropy: Double, preview: String)? {
        let pattern = "[A-Za-z0-9+/]{80,}={0,2}"
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return nil }
        let range = NSRange(text.startIndex..<text.endIndex, in: text)
        for match in regex.matches(in: text, range: range) {
            guard let swiftRange = Range(match.range, in: text) else { continue }
            let candidate = String(text[swiftRange])
            let entropy = BinaryUtils.shannonEntropy(of: Data(candidate.utf8))
            if entropy >= 5.2 {
                return (candidate.count, entropy, String(candidate.prefix(24)))
            }
        }
        return nil
    }
}
