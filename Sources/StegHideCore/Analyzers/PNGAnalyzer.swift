import Foundation
import CoreGraphics
import ImageIO

public enum PNGAnalyzer {
    public static let signature: [UInt8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]

    private static let standardChunks: Set<String> = [
        "IHDR", "PLTE", "IDAT", "IEND",
        "tRNS", "cHRM", "gAMA", "iCCP", "sBIT", "sRGB",
        "tEXt", "zTXt", "iTXt", "bKGD", "hIST", "pHYs", "sPLT", "tIME",
        "eXIf", "acTL", "fcTL", "fdAT", "cICP", "mDCv", "cLLI", "pCAL", "sCAL", "oFFs"
    ]

    public static func analyze(data: Data, url: URL) -> [Finding] {
        var findings: [Finding] = []
        let bytes = [UInt8](data)
        guard bytes.count >= 8, Array(bytes[0..<8]) == signature else {
            return [
                Finding(
                    severity: .low,
                    category: "Structure",
                    title: "Invalid PNG signature",
                    detail: "File does not begin with the standard 8-byte PNG header."
                )
            ]
        }

        // 1. Parse PNG chunk structure
        var pos = 8
        var iendEndOffset: Int?
        var unknownChunks: [(type: String, length: Int, offset: Int)] = []

        while pos + 12 <= bytes.count {
            let chunkLen = Int(readUInt32BE(bytes, at: pos))
            guard let chunkType = String(bytes: bytes[(pos + 4)..<(pos + 8)], encoding: .ascii) else {
                findings.append(
                    Finding(
                        severity: .medium,
                        category: "Structure",
                        title: "Malformed PNG chunk type",
                        detail: "Encountered non-ASCII chunk type bytes at offset \(pos).",
                        offset: Int64(pos)
                    )
                )
                break
            }
            let dataStart = pos + 8
            let chunkEnd = dataStart + chunkLen + 4 // +4 CRC
            guard chunkLen >= 0, chunkEnd <= bytes.count else {
                findings.append(
                    Finding(
                        severity: .medium,
                        category: "Structure",
                        title: "Truncated PNG chunk (\(chunkType))",
                        detail: "Chunk declared \(chunkLen) bytes, exceeding the file size.",
                        offset: Int64(pos)
                    )
                )
                break
            }

            if !standardChunks.contains(chunkType) {
                unknownChunks.append((chunkType, chunkLen, pos))
            }

            if chunkType == "tEXt" || chunkType == "zTXt" || chunkType == "iTXt" {
                let chunkData = Data(bytes[dataStart..<(dataStart + chunkLen)])
                let entropy = BinaryUtils.shannonEntropy(of: chunkData)
                if chunkLen > 4096 || (chunkLen > 256 && entropy > 6.8) {
                    findings.append(
                        Finding(
                            severity: entropy > 7.2 && chunkLen > 1024 ? .high : .medium,
                            category: "Metadata",
                            title: "Suspicious PNG text chunk (\(chunkType)) — \(chunkLen) bytes",
                            detail: String(format: "Large or high-entropy text chunk (entropy: %.2f bits/byte). Text chunks are commonly used to hide payloads inside PNGs.", entropy),
                            offset: Int64(pos)
                        )
                    )
                }
            }

            pos = chunkEnd
            if chunkType == "IEND" {
                iendEndOffset = pos
                break
            }
        }

        for chunk in unknownChunks {
            findings.append(
                Finding(
                    severity: chunk.length > 256 ? .high : .medium,
                    category: "Chunk Anomaly",
                    title: "Non-standard PNG chunk \"\(chunk.type)\" — \(chunk.length) bytes",
                    detail: "Custom chunk types are not part of the standard PNG specification and can be used to conceal arbitrary data.",
                    offset: Int64(chunk.offset)
                )
            )
        }

        // 2. Check trailing bytes after IEND
        if let iendEnd = iendEndOffset, iendEnd < bytes.count {
            let trailingCount = bytes.count - iendEnd
            let trailingData = Data(bytes[iendEnd..<bytes.count])
            let entropy = BinaryUtils.shannonEntropy(of: trailingData)
            findings.append(
                Finding(
                    severity: trailingCount >= 16 ? .high : .medium,
                    category: "Appended Data",
                    title: "Trailing data after PNG IEND — \(BinaryUtils.formatBytes(Int64(trailingCount)))",
                    detail: String(format: "%d extra bytes found after the IEND chunk (entropy: %.2f bits/byte).", trailingCount, entropy),
                    offset: Int64(iendEnd)
                )
            )
            for sig in BinaryUtils.detectSignatures(in: trailingData, baseOffset: iendEnd) {
                findings.append(
                    Finding(
                        severity: .high,
                        category: "Polyglot / Embedded File",
                        title: "Embedded file signature in trailing data: \(sig.label)",
                        detail: "A known file header was found after the PNG IEND marker.",
                        offset: Int64(sig.offset)
                    )
                )
            }
        }

        // 3. Statistical LSB heuristic check on RGB pixel channels
        if let lsbFinding = analyzeLSB(url: url) {
            findings.append(lsbFinding)
        }

        return findings
    }

    private static func analyzeLSB(url: URL) -> Finding? {
        guard let src = CGImageSourceCreateWithURL(url as CFURL, nil),
              let cgImage = CGImageSourceCreateImageAtIndex(src, 0, nil) else {
            return nil
        }
        let width = cgImage.width
        let height = cgImage.height
        guard width > 8, height > 8 else { return nil }

        // Cap sample rows for very large images to stay fast
        let maxPixels = 500_000
        let sampleHeight = max(1, min(height, maxPixels / max(1, width)))
        let bytesPerPixel = 4
        let bytesPerRow = width * bytesPerPixel
        var buffer = [UInt8](repeating: 0, count: bytesPerRow * sampleHeight)

        let colorSpace = CGColorSpaceCreateDeviceRGB()
        guard let ctx = CGContext(
            data: &buffer,
            width: width,
            height: sampleHeight,
            bitsPerComponent: 8,
            bytesPerRow: bytesPerRow,
            space: colorSpace,
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        ) else {
            return nil
        }

        ctx.draw(cgImage, in: CGRect(x: 0, y: 0, width: width, height: sampleHeight))

        var ones = 0
        var totalBits = 0
        var byteCounts = [Int](repeating: 0, count: 256)
        var currentByte: UInt8 = 0
        var bitPos = 0
        var totalPackedBytes = 0
        var uniqueChannelValues = Set<UInt8>()

        let pixelCount = width * sampleHeight
        for p in 0..<pixelCount {
            let base = p * 4
            for c in 0..<3 { // R, G, B only
                let val = buffer[base + c]
                if uniqueChannelValues.count < 64 { uniqueChannelValues.insert(val) }
                let lsb = val & 1
                ones += Int(lsb)
                totalBits += 1
                currentByte = (currentByte << 1) | lsb
                bitPos += 1
                if bitPos == 8 {
                    byteCounts[Int(currentByte)] += 1
                    totalPackedBytes += 1
                    currentByte = 0
                    bitPos = 0
                }
            }
        }

        guard totalPackedBytes >= 512, uniqueChannelValues.count >= 16 else { return nil }

        let oneRatio = Double(ones) / Double(totalBits)
        var lsbEntropy = 0.0
        let n = Double(totalPackedBytes)
        for c in byteCounts where c > 0 {
            let p = Double(c) / n
            lsbEntropy -= p * log2(p)
        }

        // Only flag when LSB distribution is unusually uniform (entropy very close to 8.0 and balance near 0.5)
        let balanceDelta = abs(oneRatio - 0.5)
        if lsbEntropy >= 7.95 && balanceDelta <= 0.01 {
            return Finding(
                severity: .low,
                category: "LSB Heuristic",
                title: "High-uniformity RGB LSB bit-plane (heuristic)",
                detail: String(format: "RGB least-significant bits show near-random uniformity (LSB entropy: %.3f/8.0, 1-bit ratio: %.2f%%). This can happen with LSB steganography *or* naturally noisy camera photos / dithering.", lsbEntropy, oneRatio * 100.0)
            )
        }
        return nil
    }

    private static func readUInt32BE(_ bytes: [UInt8], at offset: Int) -> UInt32 {
        (UInt32(bytes[offset]) << 24) |
        (UInt32(bytes[offset + 1]) << 16) |
        (UInt32(bytes[offset + 2]) << 8) |
        UInt32(bytes[offset + 3])
    }
}
