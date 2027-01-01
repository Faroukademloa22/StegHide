import Foundation
import AVFoundation

public enum VideoAnalyzer {
    private static let ebmlSignature: [UInt8] = [0x1A, 0x45, 0xDF, 0xA3]
    private static let standardAtoms: Set<String> = [
        "ftyp", "moov", "mdat", "free", "skip", "wide", "pnot", "meta", "udta",
        "uuid", "moof", "mfra", "sidx", "prft", "styp", "emsg", "pdin"
    ]

    public static func isISOBMFF(data: Data) -> Bool {
        let bytes = [UInt8](data.prefix(12))
        guard bytes.count >= 12 else { return false }
        return String(bytes: bytes[4..<8], encoding: .ascii) == "ftyp"
    }

    public static func isISOBMFFAudioBrand(data: Data) -> Bool {
        let bytes = [UInt8](data.prefix(12))
        guard isISOBMFF(data: data),
              let brand = String(bytes: bytes[8..<12], encoding: .ascii) else { return false }
        return ["M4A ", "M4B ", "M4P ", "mp4a", "qt  "].contains(brand) && brand != "qt  "
    }

    public static func isAVI(data: Data) -> Bool {
        let bytes = [UInt8](data.prefix(12))
        guard bytes.count >= 12 else { return false }
        return String(bytes: bytes[0..<4], encoding: .ascii) == "RIFF" &&
               String(bytes: bytes[8..<12], encoding: .ascii) == "AVI "
    }

    public static func isMKVOrWebM(data: Data) -> Bool {
        let bytes = [UInt8](data.prefix(4))
        return bytes == ebmlSignature
    }

    public static func analyze(data: Data, url: URL) -> [Finding] {
        if isISOBMFF(data: data) { return analyzeISOBMFF(data: data, url: url) }
        if isAVI(data: data) { return analyzeAVI(data: data) }
        if isMKVOrWebM(data: data) { return analyzeMKV(data: data) }
        return []
    }

    // MARK: - MP4 / MOV / M4V / M4A (ISOBMFF Box Walk)

    public static func analyzeISOBMFF(data: Data, url: URL) -> [Finding] {
        var findings: [Finding] = []
        let bytes = [UInt8](data)
        var pos = 0

        while pos + 8 <= bytes.count {
            let size32 = UInt64(readUInt32BE(bytes, at: pos))
            guard let type = String(bytes: bytes[(pos + 4)..<(pos + 8)], encoding: .ascii) else {
                // Non-ASCII top-level atom indicates garbage / appended trailing data
                AudioAnalyzer.appendTrailingFindings(to: &findings, bytes: bytes, from: pos, label: "MP4/MOV atom stream")
                break
            }

            let boxSize: UInt64
            let headerLen: Int
            if size32 == 1 {
                guard pos + 16 <= bytes.count else { break }
                boxSize = readUInt64BE(bytes, at: pos + 8)
                headerLen = 16
            } else if size32 == 0 {
                boxSize = UInt64(bytes.count - pos)
                headerLen = 8
            } else {
                boxSize = size32
                headerLen = 8
            }

            guard boxSize >= UInt64(headerLen), UInt64(pos) + boxSize <= UInt64(bytes.count) else {
                if !standardAtoms.contains(type) {
                    AudioAnalyzer.appendTrailingFindings(to: &findings, bytes: bytes, from: pos, label: "MP4/MOV container")
                }
                break
            }

            let payloadStart = pos + headerLen
            let payloadLen = Int(boxSize) - headerLen

            if !standardAtoms.contains(type) {
                findings.append(
                    Finding(
                        severity: payloadLen > 256 ? .high : .medium,
                        category: "Atom Anomaly",
                        title: "Non-standard MP4/MOV atom \"\(type)\" — \(BinaryUtils.formatBytes(Int64(payloadLen)))",
                        detail: "Unknown top-level container atoms can conceal hidden files or metadata.",
                        offset: Int64(pos)
                    )
                )
            } else if (type == "free" || type == "skip" || type == "uuid") && payloadLen > 4096 {
                let sample = Data(bytes[payloadStart..<min(payloadStart + payloadLen, payloadStart + 65_536)])
                let entropy = BinaryUtils.shannonEntropy(of: sample)
                findings.append(
                    Finding(
                        severity: entropy > 6.8 ? .medium : .low,
                        category: "Metadata",
                        title: "Large \"\(type)\" atom — \(BinaryUtils.formatBytes(Int64(payloadLen)))",
                        detail: String(format: "Entropy: %.2f bits/byte. Oversized free/uuid atoms are a common hiding location in MP4/MOV files.", entropy),
                        offset: Int64(pos)
                    )
                )
            }

            pos += Int(boxSize)
        }

        // Track inspection via AVFoundation (read-only metadata only)
        findings.append(contentsOf: inspectTracks(url: url))
        return findings
    }

    /// Lightweight streaming top-level box walk for very large (>64 MB) MP4/MOV files.
    public static func analyzeLargeISOBMFF(url: URL) -> [Finding] {
        var findings: [Finding] = []
        guard let size = try? BinaryUtils.fileSize(of: url),
              let handle = try? FileHandle(forReadingFrom: url) else { return [] }
        defer { try? handle.close() }

        var pos: UInt64 = 0
        let total = UInt64(size)
        var guardCount = 0

        while pos + 8 <= total && guardCount < 5000 {
            guardCount += 1
            do {
                try handle.seek(toOffset: pos)
                guard let hdr = try handle.read(upToCount: 8), hdr.count == 8 else { break }
                let h = [UInt8](hdr)
                let size32 = UInt64(readUInt32BE(h, at: 0))
                guard let type = String(bytes: h[4..<8], encoding: .ascii) else {
                    findings.append(
                        Finding(
                            severity: .high,
                            category: "Appended Data",
                            title: "Trailing non-atom data at end of large MP4/MOV — \(BinaryUtils.formatBytes(Int64(total - pos)))",
                            detail: "Found unexpected bytes past the last valid MP4/MOV box.",
                            offset: Int64(pos)
                        )
                    )
                    break
                }
                let boxSize: UInt64
                if size32 == 1 {
                    guard let ext = try handle.read(upToCount: 8), ext.count == 8 else { break }
                    boxSize = readUInt64BE([UInt8](ext), at: 0)
                } else if size32 == 0 {
                    boxSize = total - pos
                } else {
                    boxSize = size32
                }
                guard boxSize >= 8, pos + boxSize <= total else { break }
                if !standardAtoms.contains(type) {
                    findings.append(
                        Finding(
                            severity: boxSize > 4096 ? .high : .medium,
                            category: "Atom Anomaly",
                            title: "Non-standard MP4/MOV atom \"\(type)\" — \(BinaryUtils.formatBytes(Int64(boxSize)))",
                            detail: "Unknown top-level container atom inside large video file.",
                            offset: Int64(pos)
                        )
                    )
                }
                pos += boxSize
            } catch {
                break
            }
        }
        findings.append(contentsOf: inspectTracks(url: url))
        return findings
    }

    // MARK: - AVI (RIFF / AVI)

    private static func analyzeAVI(data: Data) -> [Finding] {
        var findings: [Finding] = []
        let bytes = [UInt8](data)
        guard bytes.count >= 12 else { return findings }
        let declaredTotal = 8 + Int(readUInt32LE(bytes, at: 4))
        if declaredTotal < bytes.count {
            AudioAnalyzer.appendTrailingFindings(to: &findings, bytes: bytes, from: declaredTotal, label: "AVI RIFF container")
        }
        return findings
    }

    // MARK: - MKV / WebM (EBML)

    private static func analyzeMKV(data: Data) -> [Finding] {
        var findings: [Finding] = []
        let bytes = [UInt8](data)
        // Scan trailing 64 KB for appended polyglot headers
        let tailLen = min(65_536, max(0, bytes.count - 32))
        if tailLen >= 16 {
            let tailStart = bytes.count - tailLen
            let tailData = Data(bytes[tailStart..<bytes.count])
            for sig in BinaryUtils.detectSignatures(in: tailData, baseOffset: tailStart) {
                findings.append(
                    Finding(
                        severity: .high,
                        category: "Polyglot / Embedded File",
                        title: "Embedded file signature near end of MKV/WebM: \(sig.label)",
                        detail: "A known file header was detected inside the trailing section of the video container.",
                        offset: Int64(sig.offset)
                    )
                )
            }
        }
        return findings
    }

    // MARK: - AVFoundation Track Inspection

    private static func inspectTracks(url: URL) -> [Finding] {
        let asset = AVURLAsset(url: url)
        var loadedTracks: [AVAssetTrack] = []
        let sem = DispatchSemaphore(value: 0)
        Task.detached {
            if let tracks = try? await asset.load(.tracks) {
                loadedTracks = tracks
            }
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + .seconds(5))
        guard !loadedTracks.isEmpty else { return [] }

        var audioCount = 0
        var subtitleOrDataTypes: [String] = []
        for track in loadedTracks {
            switch track.mediaType {
            case .audio:
                audioCount += 1
            case .video:
                break
            default:
                subtitleOrDataTypes.append(track.mediaType.rawValue)
            }
        }

        var findings: [Finding] = []
        if audioCount >= 2 {
            findings.append(
                Finding(
                    severity: .low,
                    category: "Extra Tracks",
                    title: "Multiple audio tracks detected (\(audioCount))",
                    detail: "Multiple audio streams can be legitimate (multi-language) or occasionally used to conceal secondary audio payloads."
                )
            )
        }
        if !subtitleOrDataTypes.isEmpty {
            findings.append(
                Finding(
                    severity: .low,
                    category: "Extra Tracks",
                    title: "Additional non-video/audio track(s): \(subtitleOrDataTypes.joined(separator: ", "))",
                    detail: "Extra metadata, timecode, subtitle, or data tracks can carry hidden text or binary data."
                )
            )
        }
        return findings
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

    private static func readUInt64BE(_ bytes: [UInt8], at offset: Int) -> UInt64 {
        var val: UInt64 = 0
        for i in 0..<8 {
            val = (val << 8) | UInt64(bytes[offset + i])
        }
        return val
    }
}
