import Foundation

public enum StickerAnalyzer {
    private static let standardWebPChunks: Set<String> = [
        "VP8 ", "VP8L", "VP8X", "ALPH", "ANIM", "ANMF", "ICCP", "EXIF", "XMP "
    ]

    public static func isWebP(data: Data) -> Bool {
        let bytes = [UInt8](data.prefix(12))
        guard bytes.count >= 12 else { return false }
        return String(bytes: bytes[0..<4], encoding: .ascii) == "RIFF" &&
               String(bytes: bytes[8..<12], encoding: .ascii) == "WEBP"
    }

    public static func isGzip(data: Data) -> Bool {
        let bytes = [UInt8](data.prefix(3))
        return bytes.count >= 3 && bytes[0] == 0x1F && bytes[1] == 0x8B && bytes[2] == 0x08
    }

    // MARK: - WebP Sticker Inspector

    public static func analyzeWebP(data: Data) -> [Finding] {
        var findings: [Finding] = []
        let bytes = [UInt8](data)
        guard bytes.count >= 12 else {
            return [
                Finding(
                    severity: .low,
                    category: "Structure",
                    title: "Truncated WebP file",
                    detail: "File is shorter than a minimal 12-byte RIFF/WEBP header."
                )
            ]
        }

        let declaredRiffPayloadSize = Int(readUInt32LE(bytes, at: 4))
        let declaredTotalSize = 8 + declaredRiffPayloadSize

        // Walk RIFF sub-chunks
        var pos = 12
        let walkLimit = min(bytes.count, declaredTotalSize)
        while pos + 8 <= walkLimit {
            guard let chunkID = String(bytes: bytes[pos..<(pos + 4)], encoding: .ascii) else {
                findings.append(
                    Finding(
                        severity: .medium,
                        category: "Chunk Anomaly",
                        title: "Malformed WebP chunk identifier",
                        detail: "Non-ASCII RIFF chunk ID encountered at offset \(pos).",
                        offset: Int64(pos)
                    )
                )
                break
            }
            let chunkSize = Int(readUInt32LE(bytes, at: pos + 4))
            let dataStart = pos + 8
            let paddedSize = chunkSize + (chunkSize & 1) // RIFF chunks are padded to even length
            guard chunkSize >= 0, dataStart + chunkSize <= bytes.count else {
                findings.append(
                    Finding(
                        severity: .medium,
                        category: "Structure",
                        title: "Truncated WebP chunk (\(chunkID))",
                        detail: "Chunk declared \(chunkSize) bytes, exceeding file length.",
                        offset: Int64(pos)
                    )
                )
                break
            }

            if !standardWebPChunks.contains(chunkID) {
                findings.append(
                    Finding(
                        severity: chunkSize > 256 ? .high : .medium,
                        category: "Chunk Anomaly",
                        title: "Non-standard WebP chunk \"\(chunkID)\" — \(chunkSize) bytes",
                        detail: "Unknown RIFF sub-chunks inside WebP stickers can store hidden data.",
                        offset: Int64(pos)
                    )
                )
            } else if (chunkID == "EXIF" || chunkID == "XMP ") && chunkSize > 8192 {
                let chunkData = Data(bytes[dataStart..<(dataStart + chunkSize)])
                let entropy = BinaryUtils.shannonEntropy(of: chunkData)
                findings.append(
                    Finding(
                        severity: entropy > 7.2 ? .medium : .low,
                        category: "Metadata",
                        title: "Oversized WebP \(chunkID.trimmingCharacters(in: .whitespaces)) chunk — \(chunkSize) bytes",
                        detail: String(format: "Entropy: %.2f bits/byte. Large sticker metadata blocks can hide payloads.", entropy),
                        offset: Int64(pos)
                    )
                )
            }

            pos = dataStart + paddedSize
        }

        // Check trailing data past declared RIFF size
        if declaredTotalSize < bytes.count {
            let trailingCount = bytes.count - declaredTotalSize
            let trailingData = Data(bytes[declaredTotalSize..<bytes.count])
            let entropy = BinaryUtils.shannonEntropy(of: trailingData)
            findings.append(
                Finding(
                    severity: trailingCount >= 16 ? .high : .medium,
                    category: "Appended Data",
                    title: "Trailing data after WebP RIFF container — \(BinaryUtils.formatBytes(Int64(trailingCount)))",
                    detail: String(format: "%d extra bytes found beyond the declared WebP RIFF size (entropy: %.2f bits/byte).", trailingCount, entropy),
                    offset: Int64(declaredTotalSize)
                )
            )
            for sig in BinaryUtils.detectSignatures(in: trailingData, baseOffset: declaredTotalSize) {
                findings.append(
                    Finding(
                        severity: .high,
                        category: "Polyglot / Embedded File",
                        title: "Embedded file signature in trailing data: \(sig.label)",
                        detail: "A known file header was found after the WebP container.",
                        offset: Int64(sig.offset)
                    )
                )
            }
        }

        return findings
    }

    // MARK: - Telegram Animated Sticker (.tgs = GZIP-compressed Lottie JSON)

    public static func analyzeTGS(data: Data) -> [Finding] {
        var findings: [Finding] = []
        let bytes = [UInt8](data)
        guard let deflateStart = gzipDeflateOffset(bytes: bytes) else {
            return [
                Finding(
                    severity: .medium,
                    category: "Structure",
                    title: "Invalid GZIP header in .tgs sticker",
                    detail: "Telegram animated stickers should be valid GZIP-compressed Lottie JSON."
                )
            ]
        }

        let compressedSlice = Array(bytes[deflateStart..<bytes.count])
        guard let jsonData = OfficeAnalyzer.inflateRawDeflate(compressedSlice, expectedSize: 65_536, maxOutputBytes: 4 * 1024 * 1024) else {
            findings.append(
                Finding(
                    severity: .medium,
                    category: "Structure",
                    title: "Unable to decompress .tgs GZIP payload",
                    detail: "The sticker stream may be corrupted, abnormally large, or non-standard."
                )
            )
            return findings
        }

        // Check decompressed JSON structure for unexpected hidden keys or embedded blobs
        guard let obj = try? JSONSerialization.jsonObject(with: jsonData) as? [String: Any] else {
            findings.append(
                Finding(
                    severity: .medium,
                    category: "Content Anomaly",
                    title: "Decompressed .tgs payload is not valid Lottie JSON",
                    detail: "A valid Telegram sticker decompresses to a Lottie JSON object."
                )
            )
            return findings
        }

        let standardLottieKeys: Set<String> = [
            "v", "fr", "ip", "op", "w", "h", "nm", "ddd", "assets", "layers",
            "markers", "chars", "fonts", "meta", "tgs", "props"
        ]
        let extraKeys = obj.keys.filter { !standardLottieKeys.contains($0) }.sorted()
        if !extraKeys.isEmpty {
            findings.append(
                Finding(
                    severity: .medium,
                    category: "Lottie Anomaly",
                    title: "Unexpected top-level JSON key(s) in .tgs sticker",
                    detail: "Non-standard key(s): \(extraKeys.joined(separator: ", ")). Extra JSON fields can conceal hidden data."
                )
            )
        }

        // Collect decoded string values (unescaping \u200b etc. that JSON escapes hide)
        var stringValues: [String] = []
        collectStrings(from: obj, into: &stringValues)
        let joinedStrings = stringValues.joined(separator: "\n")
        if !joinedStrings.isEmpty {
            let textFindings = TextAnalyzer.analyze(data: Data(joinedStrings.utf8))
            findings.append(contentsOf: textFindings)

            if joinedStrings.contains("http://") || joinedStrings.contains("https://") {
                findings.append(
                    Finding(
                        severity: .low,
                        category: "External Link",
                        title: "Embedded URL string inside .tgs sticker JSON",
                        detail: "Animated stickers normally contain only vector paths and animation keyframes."
                    )
                )
            }
        }

        return findings
    }

    private static func collectStrings(from value: Any, into out: inout [String]) {
        if let str = value as? String {
            out.append(str)
        } else if let dict = value as? [String: Any] {
            for (k, v) in dict {
                out.append(k)
                collectStrings(from: v, into: &out)
            }
        } else if let arr = value as? [Any] {
            for item in arr {
                collectStrings(from: item, into: &out)
            }
        }
    }

    private static func gzipDeflateOffset(bytes: [UInt8]) -> Int? {
        guard bytes.count >= 10, bytes[0] == 0x1F, bytes[1] == 0x8B, bytes[2] == 0x08 else {
            return nil
        }
        let flags = bytes[3]
        var pos = 10
        if (flags & 0x04) != 0 { // FEXTRA
            guard pos + 2 <= bytes.count else { return nil }
            let xlen = Int(UInt16(bytes[pos]) | (UInt16(bytes[pos + 1]) << 8))
            pos += 2 + xlen
        }
        if (flags & 0x08) != 0 { // FNAME
            while pos < bytes.count && bytes[pos] != 0 { pos += 1 }
            pos += 1
        }
        if (flags & 0x10) != 0 { // FCOMMENT
            while pos < bytes.count && bytes[pos] != 0 { pos += 1 }
            pos += 1
        }
        if (flags & 0x02) != 0 { // FHCRC
            pos += 2
        }
        return pos < bytes.count ? pos : nil
    }

    private static func readUInt32LE(_ bytes: [UInt8], at offset: Int) -> UInt32 {
        UInt32(bytes[offset]) |
        (UInt32(bytes[offset + 1]) << 8) |
        (UInt32(bytes[offset + 2]) << 16) |
        (UInt32(bytes[offset + 3]) << 24)
    }
}
