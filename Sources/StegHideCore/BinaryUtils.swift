import Foundation
import CryptoKit

public enum BinaryUtils {
    /// Computes SHA-256 hex digest of a file using streaming 64 KB reads.
    public static func sha256Hex(of url: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        var hasher = SHA256()
        while let chunk = try handle.read(upToCount: 65_536), !chunk.isEmpty {
            hasher.update(data: chunk)
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    /// Computes Shannon entropy in bits per byte (0.0 to 8.0).
    public static func shannonEntropy(of data: Data) -> Double {
        guard !data.isEmpty else { return 0.0 }
        var counts = [Int](repeating: 0, count: 256)
        data.withUnsafeBytes { raw in
            for byte in raw {
                counts[Int(byte)] += 1
            }
        }
        let total = Double(data.count)
        var entropy = 0.0
        for count in counts where count > 0 {
            let p = Double(count) / total
            entropy -= p * log2(p)
        }
        return entropy
    }

    /// Computes Shannon entropy across a file (sampling up to maxBytes evenly if larger).
    public static func shannonEntropy(ofFile url: URL, maxSampleBytes: Int = 2 * 1024 * 1024) throws -> Double {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        let size = (attrs[.size] as? NSNumber)?.intValue ?? 0
        guard size > 0 else { return 0.0 }

        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }

        if size <= maxSampleBytes {
            var counts = [Int](repeating: 0, count: 256)
            var total = 0
            while let chunk = try handle.read(upToCount: 65_536), !chunk.isEmpty {
                chunk.withUnsafeBytes { raw in
                    for byte in raw { counts[Int(byte)] += 1 }
                }
                total += chunk.count
            }
            return entropyFromCounts(counts, total: total)
        }

        // Sample slices evenly across the file for huge files
        let sliceCount = 16
        let sliceSize = maxSampleBytes / sliceCount
        let stride = max(1, (size - sliceSize) / max(1, sliceCount - 1))
        var counts = [Int](repeating: 0, count: 256)
        var total = 0
        for i in 0..<sliceCount {
            let offset = UInt64(min(i * stride, max(0, size - sliceSize)))
            try handle.seek(toOffset: offset)
            if let chunk = try handle.read(upToCount: sliceSize) {
                chunk.withUnsafeBytes { raw in
                    for byte in raw { counts[Int(byte)] += 1 }
                }
                total += chunk.count
            }
        }
        return entropyFromCounts(counts, total: total)
    }

    private static func entropyFromCounts(_ counts: [Int], total: Int) -> Double {
        guard total > 0 else { return 0.0 }
        let n = Double(total)
        var h = 0.0
        for c in counts where c > 0 {
            let p = Double(c) / n
            h -= p * log2(p)
        }
        return h
    }

    /// Constant-time equality comparison for cryptographic tags/secrets.
    public static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count {
            diff |= a[a.index(a.startIndex, offsetBy: i)] ^ b[b.index(b.startIndex, offsetBy: i)]
        }
        return diff == 0
    }

    /// Validates a password using the same printable ASCII rules as Windows SteghideGUI 1.4.
    public static func validatePasswordASCII(_ password: String) -> Bool {
        for scalar in password.unicodeScalars {
            if scalar.value < 0x20 || scalar.value > 0x7E { return false }
            if scalar == "\"" || scalar == "\\" { return false }
        }
        return true
    }

    /// Formats a byte count in human-readable form (e.g., "1.42 MB").
    public static func formatBytes(_ bytes: Int64) -> String {
        let formatter = ByteCountFormatter()
        formatter.countStyle = .file
        return formatter.string(fromByteCount: bytes)
    }

    /// Known embedded file signatures for polyglot / appended payload identification.
    public struct EmbeddedSignature: Sendable {
        public let label: String
        public let offset: Int
    }

    private static let knownSignatures: [(name: String, bytes: [UInt8])] = [
        ("SteghideGUI Encrypted Attachment (SGUIJPG1)", Array("SGUIJPG1".utf8)),
        ("ZIP / Office OOXML archive (PK\\x03\\x04)", [0x50, 0x4B, 0x03, 0x04]),
        ("PDF document (%PDF-)", [0x25, 0x50, 0x44, 0x46, 0x2D]),
        ("PNG image", [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]),
        ("RAR archive (Rar!)", [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07]),
        ("7-Zip archive", [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]),
        ("GZIP stream", [0x1F, 0x8B, 0x08]),
        ("SQLite database", Array("SQLite format 3\0".utf8)),
        ("Windows PE executable (MZ)", [0x4D, 0x5A]),
        ("ELF executable", [0x7F, 0x45, 0x4C, 0x46]),
        ("GIF image (GIF8)", [0x47, 0x49, 0x46, 0x38]),
        ("JPEG image", [0xFF, 0xD8, 0xFF])
    ]

    /// Searches a data slice (e.g., trailing bytes after EOF) for known magic headers.
    public static func detectSignatures(in data: Data, baseOffset: Int = 0) -> [EmbeddedSignature] {
        guard !data.isEmpty else { return [] }
        let bytes = [UInt8](data)
        var results: [EmbeddedSignature] = []
        for sig in knownSignatures {
            // Skip tiny 2-byte MZ check if not at offset 0 of the trailing slice to reduce noise
            if sig.bytes.count == 2 {
                if bytes.starts(with: sig.bytes) {
                    results.append(EmbeddedSignature(label: sig.name, offset: baseOffset))
                }
                continue
            }
            if let idx = findSubsequence(sig.bytes, in: bytes) {
                results.append(EmbeddedSignature(label: sig.name, offset: baseOffset + idx))
            }
        }
        return results
    }

    public static func findSubsequence(_ needle: [UInt8], in haystack: [UInt8], startIndex: Int = 0) -> Int? {
        let nLen = needle.count
        guard nLen > 0, haystack.count >= startIndex + nLen else { return nil }
        let limit = haystack.count - nLen
        let first = needle[0]
        var i = startIndex
        while i <= limit {
            if haystack[i] == first {
                var matched = true
                for j in 1..<nLen where haystack[i + j] != needle[j] {
                    matched = false
                    break
                }
                if matched { return i }
            }
            i += 1
        }
        return nil
    }

    /// Creates an isolated temporary working directory. Caller removes it in `defer`.
    public static func makeTempDirectory() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("StegHide-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    /// Safely returns the file size in bytes.
    public static func fileSize(of url: URL) throws -> Int64 {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        return (attrs[.size] as? NSNumber)?.int64Value ?? 0
    }
}
