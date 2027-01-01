import Foundation

public enum FileAnalyzer {
    /// Performs read-only static steganography & anomaly analysis on any local file.
    /// Never executes scripts, macros, or embedded payloads.
    public static func analyze(url: URL) throws -> AnalysisReport {
        let size = try BinaryUtils.fileSize(of: url)
        let sha256 = try BinaryUtils.sha256Hex(of: url)
        let entropy = try BinaryUtils.shannonEntropy(ofFile: url)

        // Cap full-in-memory read to 64 MB so huge files stay responsive
        let maxInMemoryBytes: Int64 = 64 * 1024 * 1024
        var notes: [String] = [
            "Static read-only scan: no macros, scripts, or embedded payloads are executed.",
            "No tool can guarantee 100% absence of subtle encrypted steganography; treat results as evidence and risk indicators."
        ]

        if size > maxInMemoryBytes {
            notes.append("File exceeds 64 MB; using streaming header/box checks, hash, and sampled entropy.")
            var findings: [Finding] = []
            if let info = SGUIJPG1.inspectHeader(at: url) {
                findings.append(
                    Finding(
                        severity: .confirmed,
                        category: "Encrypted Attachment",
                        title: "SteghideGUI encrypted attachment detected (SGUIJPG1)",
                        detail: "Encrypted payload appended at offset \(info.startOffset). Switch to Extract mode with the password to recover it.",
                        offset: info.startOffset
                    )
                )
            }
            let headData = (try? {
                let h = try FileHandle(forReadingFrom: url)
                defer { try? h.close() }
                return try h.read(upToCount: 16)
            }()) ?? Data()
            if VideoAnalyzer.isISOBMFF(data: headData) {
                findings.append(contentsOf: VideoAnalyzer.analyzeLargeISOBMFF(url: url))
            }
            return AnalysisReport(
                fileName: url.lastPathComponent,
                filePath: url.path,
                fileSizeBytes: size,
                sha256: sha256,
                detectedCategory: inferCategoryFromExtension(url),
                overallEntropy: entropy,
                findings: findings,
                notes: notes
            )
        }

        let data = try Data(contentsOf: url, options: [.mappedIfSafe])
        let category = detectCategory(data: data, url: url)
        var findings: [Finding]

        switch category {
        case .jpeg:
            findings = JPEGAnalyzer.analyze(data: data, url: url)
        case .png:
            findings = PNGAnalyzer.analyze(data: data, url: url)
        case .gif:
            findings = GIFAnalyzer.analyze(data: data)
        case .pdf:
            findings = PDFAnalyzer.analyze(data: data, url: url)
        case .office:
            findings = OfficeAnalyzer.analyzeOOXML(data: data)
        case .officeLegacy:
            findings = OfficeAnalyzer.analyzeOLE2(data: data)
        case .webp:
            findings = StickerAnalyzer.analyzeWebP(data: data)
        case .tgs:
            findings = StickerAnalyzer.analyzeTGS(data: data)
        case .audio:
            findings = AudioAnalyzer.analyze(data: data, url: url)
        case .video:
            findings = VideoAnalyzer.analyze(data: data, url: url)
        case .text:
            findings = TextAnalyzer.analyze(data: data)
        case .unknown:
            findings = []
            if let info = SGUIJPG1.inspectHeader(at: url) {
                findings.append(
                    Finding(
                        severity: .confirmed,
                        category: "Encrypted Attachment",
                        title: "SteghideGUI encrypted attachment detected (SGUIJPG1)",
                        detail: "Encrypted payload appended at offset \(info.startOffset).",
                        offset: info.startOffset
                    )
                )
            }
            if entropy >= 7.85 && size >= 1024 {
                findings.append(
                    Finding(
                        severity: .low,
                        category: "Entropy",
                        title: "Very high overall entropy",
                        detail: String(format: "File entropy is %.2f / 8.00 bits/byte, typical of encrypted, compressed, or random data.", entropy)
                    )
                )
            }
            notes.append("Supported deep analyzers: JPEG, PNG/APNG, GIF, PDF, Office/Macros, Stickers (.webp/.tgs), Audio (.wav/.au/.flac/.aiff/.mp3/.m4a), Video (.mp4/.mov/.avi/.mkv/.webm), and Text.")
        }

        // Catch extension mismatch spoofing (e.g., PNG renamed to .txt or .jpg)
        let extCat = inferCategoryFromExtension(url)
        if extCat != .unknown && category != .unknown && extCat != category {
            findings.append(
                Finding(
                    severity: .medium,
                    category: "Extension Mismatch",
                    title: "File extension does not match actual content",
                    detail: "Extension suggests \(extCat.rawValue), but file magic bytes identify it as \(category.rawValue)."
                )
            )
        }

        return AnalysisReport(
            fileName: url.lastPathComponent,
            filePath: url.path,
            fileSizeBytes: size,
            sha256: sha256,
            detectedCategory: category,
            overallEntropy: entropy,
            findings: findings,
            notes: notes
        )
    }

    public static func detectCategory(data: Data, url: URL) -> FileCategory {
        let head = [UInt8](data.prefix(12))
        if head.count >= 2 && head[0] == 0xFF && head[1] == 0xD8 {
            return .jpeg
        }
        if head.count >= 8 && Array(head[0..<8]) == PNGAnalyzer.signature {
            return .png
        }
        if head.count >= 6, let magic = String(bytes: head[0..<6], encoding: .ascii),
           magic == "GIF87a" || magic == "GIF89a" {
            return .gif
        }
        if head.count >= 5 && Array(head[0..<5]) == PDFAnalyzer.signature {
            return .pdf
        }
        if StickerAnalyzer.isWebP(data: data) {
            return .webp
        }
        if head.count >= 8 && Array(head[0..<8]) == OfficeAnalyzer.ole2Signature {
            return .officeLegacy
        }
        if OfficeAnalyzer.isOOXMLZip(data: data) {
            return .office
        }
        if StickerAnalyzer.isGzip(data: data) && url.pathExtension.lowercased() == "tgs" {
            return .tgs
        }
        if AudioAnalyzer.isWAV(data: data) || AudioAnalyzer.isAU(data: data) ||
           AudioAnalyzer.isFLAC(data: data) || AudioAnalyzer.isAIFF(data: data) {
            return .audio
        }
        if VideoAnalyzer.isISOBMFF(data: data) {
            return VideoAnalyzer.isISOBMFFAudioBrand(data: data) ? .audio : .video
        }
        if VideoAnalyzer.isAVI(data: data) || VideoAnalyzer.isMKVOrWebM(data: data) {
            return .video
        }
        if AudioAnalyzer.isMP3(data: data) && url.pathExtension.lowercased() == "mp3" {
            return .audio
        }
        if looksLikeText(data: data, url: url) {
            return .text
        }
        return .unknown
    }

    private static func inferCategoryFromExtension(_ url: URL) -> FileCategory {
        switch url.pathExtension.lowercased() {
        case "jpg", "jpeg", "jpe":
            return .jpeg
        case "png", "apng":
            return .png
        case "gif":
            return .gif
        case "pdf":
            return .pdf
        case "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "dotx", "dotm", "xltx", "xltm":
            return .office
        case "doc", "xls", "ppt":
            return .officeLegacy
        case "webp":
            return .webp
        case "tgs":
            return .tgs
        case "wav", "au", "snd", "flac", "aiff", "aif", "mp3", "m4a", "m4b":
            return .audio
        case "mp4", "mov", "m4v", "avi", "mkv", "webm":
            return .video
        case "txt", "md", "csv", "json", "xml", "log", "swift", "py", "js", "ts", "html", "css", "yaml", "yml":
            return .text
        default:
            return .unknown
        }
    }

    private static func looksLikeText(data: Data, url: URL) -> Bool {
        if inferCategoryFromExtension(url) == .text {
            return String(data: data, encoding: .utf8) != nil || String(data: data, encoding: .utf16) != nil
        }
        guard !data.isEmpty, data.count <= 4 * 1024 * 1024 else { return false }
        let sample = data.prefix(8192)
        if sample.contains(0x00) { return false }
        return String(data: Data(sample), encoding: .utf8) != nil
    }
}
