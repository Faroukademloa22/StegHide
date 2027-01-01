import Foundation

public enum RiskLevel: String, Codable, Sendable, Comparable {
    case clean = "Clean"
    case low = "Low"
    case medium = "Medium"
    case high = "High"
    case confirmed = "Confirmed"

    private var rank: Int {
        switch self {
        case .clean: return 0
        case .low: return 1
        case .medium: return 2
        case .high: return 3
        case .confirmed: return 4
        }
    }

    public static func < (lhs: RiskLevel, rhs: RiskLevel) -> Bool {
        lhs.rank < rhs.rank
    }
}

public enum FileCategory: String, Codable, Sendable {
    case jpeg = "JPEG Image"
    case png = "PNG Image"
    case gif = "GIF Image"
    case pdf = "PDF Document"
    case office = "Microsoft Office Document"
    case officeLegacy = "Legacy Office (OLE2)"
    case webp = "WebP / Sticker Image"
    case tgs = "Telegram Sticker (.tgs)"
    case audio = "Audio File"
    case video = "Video File"
    case text = "Text File"
    case unknown = "Binary / Other"
}

public struct Finding: Identifiable, Codable, Sendable, Equatable {
    public let id: UUID
    public let severity: RiskLevel
    public let category: String
    public let title: String
    public let detail: String
    public let offset: Int64?

    public init(
        id: UUID = UUID(),
        severity: RiskLevel,
        category: String,
        title: String,
        detail: String,
        offset: Int64? = nil
    ) {
        self.id = id
        self.severity = severity
        self.category = category
        self.title = title
        self.detail = detail
        self.offset = offset
    }
}

public struct AnalysisReport: Codable, Sendable {
    public let fileName: String
    public let filePath: String
    public let fileSizeBytes: Int64
    public let sha256: String
    public let detectedCategory: FileCategory
    public let overallEntropy: Double
    public let riskLevel: RiskLevel
    public let findings: [Finding]
    public let scannedAt: Date
    public let notes: [String]

    public init(
        fileName: String,
        filePath: String,
        fileSizeBytes: Int64,
        sha256: String,
        detectedCategory: FileCategory,
        overallEntropy: Double,
        findings: [Finding],
        scannedAt: Date = Date(),
        notes: [String] = []
    ) {
        self.fileName = fileName
        self.filePath = filePath
        self.fileSizeBytes = fileSizeBytes
        self.sha256 = sha256
        self.detectedCategory = detectedCategory
        self.overallEntropy = overallEntropy
        self.findings = findings.sorted { $0.severity > $1.severity }
        self.riskLevel = findings.map(\.severity).max() ?? .clean
        self.scannedAt = scannedAt
        self.notes = notes
    }

    /// Exports the report as pretty-printed JSON.
    public func toJSON() throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(self)
        return String(data: data, encoding: .utf8) ?? "{}"
    }

    /// Exports the report as human-readable plain text.
    public func toText() -> String {
        var lines: [String] = []
        lines.append("StegHide Static Analysis Report")
        lines.append("================================")
        lines.append("File:      \(fileName)")
        lines.append("Type:      \(detectedCategory.rawValue)")
        lines.append("Size:      \(BinaryUtils.formatBytes(fileSizeBytes)) (\(fileSizeBytes) bytes)")
        lines.append("SHA-256:   \(sha256)")
        lines.append(String(format: "Entropy:   %.2f / 8.00 bits/byte", overallEntropy))
        lines.append("Risk:      \(riskLevel.rawValue.uppercased())")
        lines.append("Scanned:   \(ISO8601DateFormatter().string(from: scannedAt))")
        lines.append("")
        if findings.isEmpty {
            lines.append("Findings:  No structural or statistical anomalies detected.")
        } else {
            lines.append("Findings (\(findings.count)):")
            for (index, f) in findings.enumerated() {
                let offsetText = f.offset.map { String(format: " @ offset 0x%llX (%lld)", $0, $0) } ?? ""
                lines.append("  [\(index + 1)] [\(f.severity.rawValue.uppercased())] \(f.title)\(offsetText)")
                lines.append("      Category: \(f.category)")
                lines.append("      \(f.detail)")
            }
        }
        if !notes.isEmpty {
            lines.append("")
            lines.append("Notes:")
            for note in notes {
                lines.append("  - \(note)")
            }
        }
        return lines.joined(separator: "\n") + "\n"
    }
}
