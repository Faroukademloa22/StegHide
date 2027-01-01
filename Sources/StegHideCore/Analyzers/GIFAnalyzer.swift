import Foundation

public enum GIFAnalyzer {
    public static func analyze(data: Data) -> [Finding] {
        var findings: [Finding] = []
        let bytes = [UInt8](data)
        guard bytes.count >= 14,
              let header = String(bytes: bytes[0..<6], encoding: .ascii),
              header == "GIF87a" || header == "GIF89a" else {
            return [
                Finding(
                    severity: .low,
                    category: "Structure",
                    title: "Invalid GIF header",
                    detail: "File does not begin with GIF87a or GIF89a."
                )
            ]
        }

        var pos = 6
        // Logical Screen Descriptor (7 bytes)
        let packed = bytes[pos + 4]
        let hasGCT = (packed & 0x80) != 0
        let gctSize = hasGCT ? (3 * (1 << (Int(packed & 0x07) + 1))) : 0
        pos += 7 + gctSize

        var trailerOffset: Int?
        var commentBytesTotal = 0

        while pos < bytes.count {
            let introducer = bytes[pos]
            pos += 1

            if introducer == 0x3B { // Trailer (EOF)
                trailerOffset = pos
                break
            } else if introducer == 0x21 { // Extension block
                guard pos < bytes.count else { break }
                let label = bytes[pos]
                pos += 1

                if label == 0xFE { // Comment Extension
                    let start = pos
                    var collected = Data()
                    while pos < bytes.count {
                        let subLen = Int(bytes[pos])
                        pos += 1
                        if subLen == 0 { break }
                        guard pos + subLen <= bytes.count else { pos = bytes.count; break }
                        collected.append(contentsOf: bytes[pos..<(pos + subLen)])
                        pos += subLen
                    }
                    commentBytesTotal += collected.count
                    if collected.count > 0 {
                        let entropy = BinaryUtils.shannonEntropy(of: collected)
                        let suspicious = collected.count > 256 || entropy > 6.5
                        findings.append(
                            Finding(
                                severity: suspicious ? .medium : .low,
                                category: "Metadata",
                                title: "GIF comment extension — \(collected.count) bytes",
                                detail: String(format: "Entropy: %.2f bits/byte. Comment extensions can hold hidden text or encoded data.", entropy),
                                offset: Int64(start)
                            )
                        )
                    }
                } else {
                    // Skip sub-blocks (Graphics Control, Plain Text, Application Extension)
                    let blockStart = pos
                    var blockLen = 0
                    var appID = ""
                    if label == 0xFF && pos + 12 <= bytes.count && bytes[pos] == 11 {
                        appID = String(bytes: bytes[(pos + 1)..<(pos + 12)], encoding: .ascii) ?? ""
                    }
                    while pos < bytes.count {
                        let subLen = Int(bytes[pos])
                        pos += 1
                        if subLen == 0 { break }
                        guard pos + subLen <= bytes.count else { pos = bytes.count; break }
                        blockLen += subLen
                        pos += subLen
                    }
                    if label == 0xFF && blockLen > 4096 {
                        findings.append(
                            Finding(
                                severity: .medium,
                                category: "Extension Anomaly",
                                title: "Large GIF application extension (\(appID.isEmpty ? "unknown" : appID)) — \(blockLen) bytes",
                                detail: "Oversized application extension blocks may contain embedded payloads.",
                                offset: Int64(blockStart)
                            )
                        )
                    }
                }
            } else if introducer == 0x2C { // Image Descriptor
                guard pos + 9 <= bytes.count else { break }
                let imgPacked = bytes[pos + 8]
                let hasLCT = (imgPacked & 0x80) != 0
                let lctSize = hasLCT ? (3 * (1 << (Int(imgPacked & 0x07) + 1))) : 0
                pos += 9 + lctSize
                guard pos < bytes.count else { break }
                pos += 1 // LZW minimum code size
                while pos < bytes.count {
                    let subLen = Int(bytes[pos])
                    pos += 1
                    if subLen == 0 { break }
                    guard pos + subLen <= bytes.count else { pos = bytes.count; break }
                    pos += subLen
                }
            } else {
                // Unknown block byte; stop parsing safely
                break
            }
        }

        if let end = trailerOffset, end < bytes.count {
            let trailingCount = bytes.count - end
            let trailingData = Data(bytes[end..<bytes.count])
            let entropy = BinaryUtils.shannonEntropy(of: trailingData)
            findings.append(
                Finding(
                    severity: trailingCount >= 16 ? .high : .medium,
                    category: "Appended Data",
                    title: "Trailing data after GIF trailer (0x3B) — \(BinaryUtils.formatBytes(Int64(trailingCount)))",
                    detail: String(format: "%d extra bytes found after the end of the GIF stream (entropy: %.2f bits/byte).", trailingCount, entropy),
                    offset: Int64(end)
                )
            )
            for sig in BinaryUtils.detectSignatures(in: trailingData, baseOffset: end) {
                findings.append(
                    Finding(
                        severity: .high,
                        category: "Polyglot / Embedded File",
                        title: "Embedded file signature in trailing data: \(sig.label)",
                        detail: "A known file header was found after the GIF trailer byte.",
                        offset: Int64(sig.offset)
                    )
                )
            }
        } else if trailerOffset == nil {
            findings.append(
                Finding(
                    severity: .low,
                    category: "Structure",
                    title: "Missing GIF trailer byte (0x3B)",
                    detail: "The GIF stream ended without a standard trailer byte."
                )
            )
        }

        _ = commentBytesTotal
        return findings
    }
}
