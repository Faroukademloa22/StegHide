import Foundation

public enum JPEGAnalyzer {
    public static func analyze(data: Data, url: URL) -> [Finding] {
        var findings: [Finding] = []
        let bytes = [UInt8](data)
        guard bytes.count >= 4, bytes[0] == 0xFF, bytes[1] == 0xD8 else {
            return [
                Finding(
                    severity: .low,
                    category: "Structure",
                    title: "Invalid or truncated JPEG header",
                    detail: "File does not begin with a valid JPEG SOI marker (FF D8)."
                )
            ]
        }

        // 1. Check for exact SteghideGUI SGUIJPG1 encrypted attachment signature
        if let info = SGUIJPG1.inspectHeader(at: url) {
            let extra = info.fileSize - info.startOffset
            findings.append(
                Finding(
                    severity: .confirmed,
                    category: "Encrypted Attachment",
                    title: "SteghideGUI encrypted attachment detected (SGUIJPG1)",
                    detail: "Contains an AES-256-CBC + HMAC-SHA256 encrypted payload appended at offset \(info.startOffset) (\(BinaryUtils.formatBytes(extra)) total trailer, \(info.payloadCipherLength) bytes ciphertext). Switch to Extract mode with the password to recover it.",
                    offset: info.startOffset
                )
            )
        }

        // 2. Walk JPEG markers properly to inspect metadata/comments and locate the real EOI (FF D9)
        var pos = 2
        var eoiEndOffset: Int?
        var commentCount = 0
        var largeAppCount = 0

        while pos + 1 < bytes.count {
            guard bytes[pos] == 0xFF else {
                // Unexpected byte outside entropy-coded scan; fallback to last FF D9
                break
            }
            // Skip fill bytes (FF FF ...)
            while pos < bytes.count && bytes[pos] == 0xFF { pos += 1 }
            guard pos < bytes.count else { break }

            let marker = bytes[pos]
            pos += 1

            // Standalone markers without length field
            if marker == 0xD9 { // EOI
                eoiEndOffset = pos
                break
            }
            if marker == 0x01 || (marker >= 0xD0 && marker <= 0xD8) {
                continue
            }

            guard pos + 1 < bytes.count else { break }
            let segLen = (Int(bytes[pos]) << 8) | Int(bytes[pos + 1])
            guard segLen >= 2, pos + segLen <= bytes.count else { break }

            let payloadStart = pos + 2
            let payloadEnd = pos + segLen

            if marker == 0xFE { // COM (Comment)
                commentCount += 1
                let comData = Data(bytes[payloadStart..<payloadEnd])
                let entropy = BinaryUtils.shannonEntropy(of: comData)
                let preview = asciiPreview(comData, limit: 100)
                let isSuspicious = comData.count > 256 || entropy > 6.8
                findings.append(
                    Finding(
                        severity: isSuspicious ? .medium : .low,
                        category: "Metadata",
                        title: "JPEG comment segment (COM) — \(comData.count) bytes",
                        detail: String(format: "Entropy: %.2f bits/byte.%@", entropy, preview.isEmpty ? "" : " Preview: \"\(preview)\""),
                        offset: Int64(pos - 2)
                    )
                )
            } else if marker >= 0xE2 && marker <= 0xEF {
                // APP2..APP15 (ICC, custom app blocks, sometimes used for hidden data)
                if segLen > 65_000 {
                    largeAppCount += 1
                    let appData = Data(bytes[payloadStart..<payloadEnd])
                    let entropy = BinaryUtils.shannonEntropy(of: appData)
                    findings.append(
                        Finding(
                            severity: entropy > 7.5 ? .medium : .low,
                            category: "Metadata",
                            title: String(format: "Oversized APP%d marker segment (%d bytes)", marker - 0xE0, segLen),
                            detail: String(format: "Entropy: %.2f bits/byte. Large custom APP segments can carry hidden payloads or color profiles.", entropy),
                            offset: Int64(pos - 2)
                        )
                    )
                }
            }

            pos = payloadEnd

            // Start of Scan (FF DA): scan forward through entropy-coded data until real marker
            if marker == 0xDA {
                var scanFoundEOI: Int?
                while pos + 1 < bytes.count {
                    if bytes[pos] == 0xFF {
                        let next = bytes[pos + 1]
                        if next == 0x00 || (next >= 0xD0 && next <= 0xD7) {
                            pos += 2
                            continue
                        }
                        if next == 0xFF {
                            pos += 1
                            continue
                        }
                        if next == 0xD9 {
                            scanFoundEOI = pos + 2
                            break
                        }
                        // Another marker (e.g., progressive JPEG next SOS / DHT / DQT)
                        break
                    }
                    pos += 1
                }
                if let found = scanFoundEOI {
                    eoiEndOffset = found
                    break
                }
            }
        }

        // If marker walk couldn't locate EOI cleanly, check the last occurrence of FF D9
        if eoiEndOffset == nil {
            if let last = findLastEOI(in: bytes) {
                eoiEndOffset = last
            } else {
                findings.append(
                    Finding(
                        severity: .low,
                        category: "Structure",
                        title: "Missing JPEG End-of-Image marker (FF D9)",
                        detail: "The file may be truncated or malformed."
                    )
                )
            }
        }

        // 3. Inspect trailing bytes after EOI (if not already explained solely by SGUIJPG1)
        if let eoiEnd = eoiEndOffset, eoiEnd < bytes.count {
            let trailingCount = bytes.count - eoiEnd
            let trailingData = Data(bytes[eoiEnd..<bytes.count])
            let entropy = BinaryUtils.shannonEntropy(of: trailingData)
            let hasSGUI = SGUIJPG1.hasSignature(at: url)

            // Ignore tiny 1–4 zero/padding bytes sometimes left by cameras
            let isOnlyTinyPadding = trailingCount <= 4 && trailingData.allSatisfy { $0 == 0x00 || $0 == 0xFF }
            if !hasSGUI && !isOnlyTinyPadding {
                let severity: RiskLevel = trailingCount >= 32 ? .high : .medium
                findings.append(
                    Finding(
                        severity: severity,
                        category: "Appended Data",
                        title: "Trailing data after JPEG EOF (FF D9) — \(BinaryUtils.formatBytes(Int64(trailingCount)))",
                        detail: String(format: "%d extra bytes found past the end of the image (entropy: %.2f bits/byte). High entropy or large size often indicates an appended hidden file or encrypted payload.", trailingCount, entropy),
                        offset: Int64(eoiEnd)
                    )
                )
            }

            if !hasSGUI {
                let sigs = BinaryUtils.detectSignatures(in: trailingData, baseOffset: eoiEnd)
                for sig in sigs {
                    findings.append(
                        Finding(
                            severity: .high,
                            category: "Polyglot / Embedded File",
                            title: "Embedded file signature in trailing data: \(sig.label)",
                            detail: "A known file header was detected past the JPEG end marker, suggesting a concatenated or polyglot file.",
                            offset: Int64(sig.offset)
                        )
                    )
                }
            }
        }

        // Suppress unused variable warnings cleanly
        _ = commentCount
        _ = largeAppCount

        return findings
    }

    private static func findLastEOI(in bytes: [UInt8]) -> Int? {
        guard bytes.count >= 2 else { return nil }
        var i = bytes.count - 2
        while i >= 2 {
            if bytes[i] == 0xFF && bytes[i + 1] == 0xD9 {
                return i + 2
            }
            i -= 1
        }
        return nil
    }

    private static func asciiPreview(_ data: Data, limit: Int) -> String {
        let slice = data.prefix(limit)
        let chars = slice.compactMap { byte -> Character? in
            if byte >= 0x20 && byte <= 0x7E { return Character(UnicodeScalar(byte)) }
            return nil
        }
        let str = String(chars).trimmingCharacters(in: .whitespacesAndNewlines)
        return str.count >= 3 ? str : ""
    }
}
