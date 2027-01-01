import Foundation

public enum AudioAnalyzer {
    public static func isWAV(data: Data) -> Bool {
        let bytes = [UInt8](data.prefix(12))
        guard bytes.count >= 12 else { return false }
        return String(bytes: bytes[0..<4], encoding: .ascii) == "RIFF" &&
               String(bytes: bytes[8..<12], encoding: .ascii) == "WAVE"
    }

    public static func isAIFF(data: Data) -> Bool {
        let bytes = [UInt8](data.prefix(12))
        guard bytes.count >= 12 else { return false }
        let form = String(bytes: bytes[0..<4], encoding: .ascii)
        let type = String(bytes: bytes[8..<12], encoding: .ascii)
        return form == "FORM" && (type == "AIFF" || type == "AIFC")
    }

    public static func isAU(data: Data) -> Bool {
        let bytes = [UInt8](data.prefix(4))
        return bytes == [0x2E, 0x73, 0x6E, 0x64] // ".snd"
    }

    public static func isFLAC(data: Data) -> Bool {
        let bytes = [UInt8](data.prefix(4))
        return bytes == Array("fLaC".utf8)
    }

    public static func isMP3(data: Data) -> Bool {
        let bytes = [UInt8](data.prefix(4))
        guard bytes.count >= 3 else { return false }
        if String(bytes: bytes[0..<3], encoding: .ascii) == "ID3" { return true }
        // MPEG audio frame sync: 11 bits set (FF Ex / FF Fx)
        return bytes[0] == 0xFF && (bytes[1] & 0xE0) == 0xE0 && (bytes[1] & 0x06) != 0x00
    }

    public static func analyze(data: Data, url: URL) -> [Finding] {
        if isWAV(data: data) { return analyzeWAV(data: data) }
        if isAU(data: data) { return analyzeAU(data: data) }
        if isFLAC(data: data) { return analyzeFLAC(data: data) }
        if isAIFF(data: data) { return analyzeAIFF(data: data) }
        if VideoAnalyzer.isISOBMFF(data: data) { return VideoAnalyzer.analyzeISOBMFF(data: data, url: url) }
        if isMP3(data: data) { return analyzeMP3(data: data) }
        return []
    }

    // MARK: - WAV (RIFF / WAVE)

    private static let standardWAVChunks: Set<String> = [
        "fmt ", "data", "fact", "cue ", "plst", "list", "LIST", "labl", "note",
        "ltxt", "smpl", "inst", "JUNK", "PAD ", "bext", "id3 ", "ID3 ", "INFO", "acid"
    ]

    private static func analyzeWAV(data: Data) -> [Finding] {
        var findings: [Finding] = []
        let bytes = [UInt8](data)
        guard bytes.count >= 12 else { return findings }

        let declaredPayload = Int(readUInt32LE(bytes, at: 4))
        let declaredTotal = 8 + declaredPayload

        var pos = 12
        var audioFormat: UInt16 = 0
        var bitsPerSample: UInt16 = 0
        var pcmRange: Range<Int>?

        let limit = min(bytes.count, declaredTotal)
        while pos + 8 <= limit {
            guard let chunkID = String(bytes: bytes[pos..<(pos + 4)], encoding: .ascii) else {
                findings.append(Finding(severity: .medium, category: "Chunk Anomaly", title: "Malformed WAV chunk identifier", detail: "Non-ASCII chunk ID at offset \(pos).", offset: Int64(pos)))
                break
            }
            let chunkSize = Int(readUInt32LE(bytes, at: pos + 4))
            let dataStart = pos + 8
            let padded = chunkSize + (chunkSize & 1)
            guard chunkSize >= 0, dataStart + chunkSize <= bytes.count else { break }

            if chunkID == "fmt " && chunkSize >= 16 {
                audioFormat = readUInt16LE(bytes, at: dataStart)
                bitsPerSample = readUInt16LE(bytes, at: dataStart + 14)
            } else if chunkID == "data" {
                pcmRange = dataStart..<(dataStart + chunkSize)
            } else if !standardWAVChunks.contains(chunkID) {
                findings.append(
                    Finding(
                        severity: chunkSize > 256 ? .high : .medium,
                        category: "Chunk Anomaly",
                        title: "Non-standard WAV chunk \"\(chunkID)\" — \(chunkSize) bytes",
                        detail: "Custom RIFF chunks inside WAV files can conceal arbitrary payloads.",
                        offset: Int64(pos)
                    )
                )
            } else if (chunkID == "JUNK" || chunkID == "PAD " || chunkID == "id3 " || chunkID == "ID3 ") && chunkSize > 4096 {
                let chunkData = Data(bytes[dataStart..<(dataStart + chunkSize)])
                let entropy = BinaryUtils.shannonEntropy(of: chunkData)
                findings.append(
                    Finding(
                        severity: entropy > 6.8 ? .medium : .low,
                        category: "Metadata",
                        title: "Oversized WAV \(chunkID.trimmingCharacters(in: .whitespaces)) chunk — \(chunkSize) bytes",
                        detail: String(format: "Entropy: %.2f bits/byte. Large padding/metadata chunks can store hidden data.", entropy),
                        offset: Int64(pos)
                    )
                )
            }

            pos = dataStart + padded
        }

        // Trailing bytes past declared RIFF size
        if declaredTotal < bytes.count {
            appendTrailingFindings(to: &findings, bytes: bytes, from: declaredTotal, label: "WAV RIFF container")
        }

        // Statistical LSB heuristic on uncompressed 16-bit PCM samples
        if audioFormat == 1, bitsPerSample == 16, let range = pcmRange, range.count >= 4096 {
            let sampleEnd = min(range.upperBound, range.lowerBound + 512 * 1024)
            var ones = 0
            var total = 0
            var byteCounts = [Int](repeating: 0, count: 256)
            var acc: UInt8 = 0
            var bitPos = 0
            var packed = 0
            var idx = range.lowerBound
            while idx + 1 < sampleEnd {
                // Little-endian 16-bit sample -> LSB is bit 0 of the low byte
                let lsb = bytes[idx] & 1
                ones += Int(lsb)
                total += 1
                acc = (acc << 1) | lsb
                bitPos += 1
                if bitPos == 8 {
                    byteCounts[Int(acc)] += 1
                    packed += 1
                    acc = 0
                    bitPos = 0
                }
                idx += 2
            }
            if packed >= 512 {
                let ratio = Double(ones) / Double(total)
                let entropy = entropyFromCounts(byteCounts, total: packed)
                // Account for finite-sample entropy bias on shorter clips
                let threshold = packed < 8192 ? 7.88 : 7.95
                if entropy >= threshold && abs(ratio - 0.5) <= 0.015 {
                    findings.append(
                        Finding(
                            severity: .low,
                            category: "LSB Heuristic",
                            title: "High-uniformity PCM audio LSB bit-plane (heuristic)",
                            detail: String(format: "16-bit PCM LSB entropy is %.3f/8.0 (1-bit ratio: %.2f%%). Can indicate audio LSB steganography or naturally dithered/noisy recordings.", entropy, ratio * 100.0)
                        )
                    )
                }
            }
        }

        return findings
    }

    // MARK: - AU (.snd)

    private static func analyzeAU(data: Data) -> [Finding] {
        var findings: [Finding] = []
        let bytes = [UInt8](data)
        guard bytes.count >= 24 else { return findings }

        let dataOffset = Int(readUInt32BE(bytes, at: 4))
        let dataSize = readUInt32BE(bytes, at: 8)

        if dataOffset > 128 && dataOffset <= bytes.count {
            let ann = Data(bytes[24..<dataOffset])
            let entropy = BinaryUtils.shannonEntropy(of: ann)
            findings.append(
                Finding(
                    severity: entropy > 6.5 ? .medium : .low,
                    category: "Metadata",
                    title: "Large AU annotation header — \(dataOffset - 24) bytes",
                    detail: String(format: "Entropy: %.2f bits/byte. AU annotation regions can hide text or binary payloads.", entropy),
                    offset: 24
                )
            )
        }

        if dataSize != 0xFFFF_FFFF {
            let expectedEnd = dataOffset + Int(dataSize)
            if expectedEnd > 0 && expectedEnd < bytes.count {
                appendTrailingFindings(to: &findings, bytes: bytes, from: expectedEnd, label: "AU audio data")
            }
        }
        return findings
    }

    // MARK: - FLAC

    private static func analyzeFLAC(data: Data) -> [Finding] {
        var findings: [Finding] = []
        let bytes = [UInt8](data)
        var pos = 4
        var isLast = false
        while !isLast && pos + 4 <= bytes.count {
            let header = bytes[pos]
            isLast = (header & 0x80) != 0
            let blockType = header & 0x7F
            let length = (Int(bytes[pos + 1]) << 16) | (Int(bytes[pos + 2]) << 8) | Int(bytes[pos + 3])
            let dataStart = pos + 4
            guard dataStart + length <= bytes.count else { break }

            if blockType == 2 && length > 256 { // APPLICATION block
                let entropy = BinaryUtils.shannonEntropy(of: Data(bytes[dataStart..<(dataStart + length)]))
                findings.append(
                    Finding(
                        severity: entropy > 6.8 ? .medium : .low,
                        category: "Metadata",
                        title: "FLAC APPLICATION metadata block — \(length) bytes",
                        detail: String(format: "Entropy: %.2f bits/byte. Custom application blocks can store hidden data.", entropy),
                        offset: Int64(pos)
                    )
                )
            } else if blockType == 1 && length > 1_048_576 { // PADDING > 1 MB
                findings.append(
                    Finding(
                        severity: .low,
                        category: "Metadata",
                        title: "Unusually large FLAC PADDING block — \(BinaryUtils.formatBytes(Int64(length)))",
                        detail: "Oversized padding blocks may conceal hidden data.",
                        offset: Int64(pos)
                    )
                )
            }
            pos = dataStart + length
        }
        return findings
    }

    // MARK: - AIFF

    private static func analyzeAIFF(data: Data) -> [Finding] {
        var findings: [Finding] = []
        let bytes = [UInt8](data)
        guard bytes.count >= 12 else { return findings }
        let declaredTotal = 8 + Int(readUInt32BE(bytes, at: 4))
        if declaredTotal < bytes.count {
            appendTrailingFindings(to: &findings, bytes: bytes, from: declaredTotal, label: "AIFF FORM container")
        }
        return findings
    }

    // MARK: - MP3

    private static func analyzeMP3(data: Data) -> [Finding] {
        var findings: [Finding] = []
        let bytes = [UInt8](data)
        var audioStart = 0

        if bytes.count >= 10 && String(bytes: bytes[0..<3], encoding: .ascii) == "ID3" {
            let tagSize = (Int(bytes[6] & 0x7F) << 21) |
                          (Int(bytes[7] & 0x7F) << 14) |
                          (Int(bytes[8] & 0x7F) << 7) |
                          Int(bytes[9] & 0x7F)
            audioStart = 10 + tagSize
            if tagSize > 2 * 1024 * 1024 {
                findings.append(
                    Finding(
                        severity: .low,
                        category: "Metadata",
                        title: "Oversized ID3v2 tag — \(BinaryUtils.formatBytes(Int64(tagSize)))",
                        detail: "Very large ID3 tags may contain high-resolution cover art or hidden embedded data.",
                        offset: 0
                    )
                )
            }
        }

        // Check tail (last 64 KB) for known embedded file signatures past MP3 frames
        let tailLen = min(65_536, max(0, bytes.count - audioStart))
        if tailLen >= 16 {
            let tailStart = bytes.count - tailLen
            let tailData = Data(bytes[tailStart..<bytes.count])
            for sig in BinaryUtils.detectSignatures(in: tailData, baseOffset: tailStart) {
                findings.append(
                    Finding(
                        severity: .high,
                        category: "Polyglot / Embedded File",
                        title: "Embedded file signature near end of MP3: \(sig.label)",
                        detail: "A known file header was detected inside the trailing section of the MP3.",
                        offset: Int64(sig.offset)
                    )
                )
            }
        }

        return findings
    }

    // MARK: - Helpers

    static func appendTrailingFindings(to findings: inout [Finding], bytes: [UInt8], from offset: Int, label: String) {
        let count = bytes.count - offset
        let trailing = Data(bytes[offset..<bytes.count])
        let entropy = BinaryUtils.shannonEntropy(of: trailing)
        findings.append(
            Finding(
                severity: count >= 16 ? .high : .medium,
                category: "Appended Data",
                title: "Trailing data after \(label) — \(BinaryUtils.formatBytes(Int64(count)))",
                detail: String(format: "%d extra bytes found beyond declared container size (entropy: %.2f bits/byte).", count, entropy),
                offset: Int64(offset)
            )
        )
        for sig in BinaryUtils.detectSignatures(in: trailing, baseOffset: offset) {
            findings.append(
                Finding(
                    severity: .high,
                    category: "Polyglot / Embedded File",
                    title: "Embedded file signature in trailing data: \(sig.label)",
                    detail: "A known file header was found past the end of the \(label).",
                    offset: Int64(sig.offset)
                )
            )
        }
    }

    private static func entropyFromCounts(_ counts: [Int], total: Int) -> Double {
        let n = Double(total)
        var h = 0.0
        for c in counts where c > 0 {
            let p = Double(c) / n
            h -= p * log2(p)
        }
        return h
    }

    private static func readUInt16LE(_ bytes: [UInt8], at offset: Int) -> UInt16 {
        UInt16(bytes[offset]) | (UInt16(bytes[offset + 1]) << 8)
    }

    private static func readUInt32LE(_ bytes: [UInt8], at offset: Int) -> UInt32 {
        UInt32(bytes[offset]) |
        (UInt32(bytes[offset + 1]) << 8) |
        (UInt32(bytes[offset + 2]) << 16) |
        (UInt32(bytes[offset + 3]) << 24)
    }

    private static func readUInt32BE(_ bytes: [UInt8], at offset: Int) -> UInt32 {
        (UInt32(bytes[offset]) << 24) |
        (UInt32(bytes[offset + 1]) << 16) |
        (UInt32(bytes[offset + 2]) << 8) |
        UInt32(bytes[offset + 3])
    }
}
