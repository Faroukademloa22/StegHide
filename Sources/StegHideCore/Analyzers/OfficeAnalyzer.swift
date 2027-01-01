import Foundation
import Compression

public enum OfficeAnalyzer {
    public static let zipSignature: [UInt8] = [0x50, 0x4B, 0x03, 0x04]
    public static let ole2Signature: [UInt8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]

    public struct ZipEntry: Sendable {
        public let name: String
        public let compressionMethod: UInt16
        public let compressedSize: Int
        public let uncompressedSize: Int
        public let localHeaderOffset: Int
    }

    public static func isOOXMLZip(data: Data) -> Bool {
        let bytes = [UInt8](data.prefix(4))
        guard bytes == zipSignature else { return false }
        let entries = parseZipCentralDirectory(bytes: [UInt8](data)).entries
        return entries.contains { $0.name == "[Content_Types].xml" }
    }

    public static func isOLE2(data: Data) -> Bool {
        let bytes = [UInt8](data.prefix(8))
        return bytes == ole2Signature
    }

    // MARK: - Modern OOXML (.docx, .xlsx, .pptx, .docm, .xlsm, .pptm)

    public static func analyzeOOXML(data: Data) -> [Finding] {
        var findings: [Finding] = []
        let bytes = [UInt8](data)
        let parsed = parseZipCentralDirectory(bytes: bytes)

        // 1. Trailing data after ZIP EOCD
        if let eocdEnd = parsed.eocdEndOffset, eocdEnd < bytes.count {
            let trailingCount = bytes.count - eocdEnd
            let trailingData = Data(bytes[eocdEnd..<bytes.count])
            let entropy = BinaryUtils.shannonEntropy(of: trailingData)
            findings.append(
                Finding(
                    severity: trailingCount >= 16 ? .high : .medium,
                    category: "Appended Data",
                    title: "Trailing data after Office ZIP container — \(BinaryUtils.formatBytes(Int64(trailingCount)))",
                    detail: String(format: "%d extra bytes found after the End-of-Central-Directory record (entropy: %.2f bits/byte).", trailingCount, entropy),
                    offset: Int64(eocdEnd)
                )
            )
            for sig in BinaryUtils.detectSignatures(in: trailingData, baseOffset: eocdEnd) {
                findings.append(
                    Finding(
                        severity: .high,
                        category: "Polyglot / Embedded File",
                        title: "Embedded file signature in trailing data: \(sig.label)",
                        detail: "A known file header was found past the end of the Office ZIP archive.",
                        offset: Int64(sig.offset)
                    )
                )
            }
        }

        // 2. Inspect ZIP entries for macros, embeddings, activeX, customXml, suspicious files
        var macroEntries: [ZipEntry] = []
        var embeddedEntries: [String] = []
        var activeXEntries: [String] = []
        var customXMLEntries: [String] = []
        var suspiciousBinaryEntries: [String] = []

        for entry in parsed.entries {
            let lower = entry.name.lowercased()
            if lower.contains("vbaproject.bin") || lower.contains("vbadata.xml") || lower.contains("xl/macrosheets/") {
                macroEntries.append(entry)
            } else if lower.contains("/embeddings/") {
                embeddedEntries.append(entry.name)
            } else if lower.contains("/activex/") {
                activeXEntries.append(entry.name)
            } else if lower.hasPrefix("customxml/") {
                customXMLEntries.append(entry.name)
            }

            let suspiciousExts = [".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".scr", ".jar", ".zip", ".sh"]
            if suspiciousExts.contains(where: { lower.hasSuffix($0) }) {
                suspiciousBinaryEntries.append(entry.name)
            }
        }

        if !macroEntries.isEmpty {
            let names = macroEntries.map(\.name).joined(separator: ", ")
            findings.append(
                Finding(
                    severity: .high,
                    category: "Macros",
                    title: "Office VBA macro container detected",
                    detail: "Found macro component(s): \(names). Static inspection only — macros are never executed."
                )
            )
            // Safely scan decompressed macro binary strings for auto-run / risky APIs
            var hits = Set<String>()
            let triggers = [
                "AutoOpen", "Auto_Open", "AutoExec", "Document_Open", "Workbook_Open",
                "WScript.Shell", "PowerShell", "cmd.exe", "URLDownloadToFile",
                "CreateObject", "Shell(", "ExecuteExcel4Macro", "XMLHTTP"
            ]
            for entry in macroEntries {
                if let content = extractEntryData(entry, from: bytes) {
                    let ascii = String(data: content, encoding: .isoLatin1) ?? ""
                    for trig in triggers where ascii.range(of: trig, options: .caseInsensitive) != nil {
                        hits.insert(trig)
                    }
                }
            }
            if !hits.isEmpty {
                findings.append(
                    Finding(
                        severity: .high,
                        category: "Macro Indicators",
                        title: "Suspicious auto-run / system macro strings found",
                        detail: "Matched indicators inside macro stream: \(hits.sorted().joined(separator: ", "))."
                    )
                )
            }
        }

        if !suspiciousBinaryEntries.isEmpty {
            findings.append(
                Finding(
                    severity: .high,
                    category: "Embedded Executable",
                    title: "Suspicious executable/script file inside Office archive",
                    detail: "Entries: \(suspiciousBinaryEntries.joined(separator: ", "))."
                )
            )
        }

        if !activeXEntries.isEmpty {
            findings.append(
                Finding(
                    severity: .medium,
                    category: "ActiveX",
                    title: "ActiveX control(s) inside document (\(activeXEntries.count))",
                    detail: "Entries: \(activeXEntries.prefix(5).joined(separator: ", ")). ActiveX controls can host executable code or hidden data."
                )
            )
        }

        if !embeddedEntries.isEmpty {
            findings.append(
                Finding(
                    severity: .medium,
                    category: "Embedded Objects",
                    title: "Embedded object(s) inside document (\(embeddedEntries.count))",
                    detail: "Entries: \(embeddedEntries.prefix(6).joined(separator: ", ")). Embedded OLE/binary files may contain hidden payloads."
                )
            )
        }

        if !customXMLEntries.isEmpty {
            findings.append(
                Finding(
                    severity: .low,
                    category: "Custom XML",
                    title: "Custom XML metadata present (\(customXMLEntries.count) entries)",
                    detail: "Custom XML parts can store hidden structured text or encoded payloads."
                )
            )
        }

        // 3. Scan *.rels for external relationships (remote template injection / tracking pixels)
        var externalTargets: [String] = []
        for entry in parsed.entries where entry.name.lowercased().hasSuffix(".rels") {
            if let relData = extractEntryData(entry, from: bytes),
               let xml = String(data: relData, encoding: .utf8) {
                if xml.contains("TargetMode=\"External\"") || xml.contains("TargetMode='External'") {
                    let targets = extractExternalTargets(from: xml)
                    externalTargets.append(contentsOf: targets)
                }
            }
        }
        if !externalTargets.isEmpty {
            findings.append(
                Finding(
                    severity: .medium,
                    category: "External Relationship",
                    title: "External remote reference(s) detected (\(externalTargets.count))",
                    detail: "Targets: \(externalTargets.prefix(5).joined(separator: ", ")). Remote templates/links can load external content or phone home."
                )
            )
        }

        // 4. Scan main XML files for hidden/vanished/white text or zero-width Unicode
        var foundHiddenTextXML = false
        var hiddenUnicodeTotal = 0
        for entry in parsed.entries {
            let lower = entry.name.lowercased()
            guard lower == "word/document.xml" || lower == "xl/sharedstrings.xml" || lower.hasPrefix("ppt/slides/slide") else {
                continue
            }
            guard let xmlData = extractEntryData(entry, from: bytes),
                  let xml = String(data: xmlData, encoding: .utf8) else {
                continue
            }
            if xml.contains("<w:vanish") || xml.contains("<w:webHidden") || xml.contains("w:val=\"FFFFFF\"") {
                foundHiddenTextXML = true
            }
            for scalar in xml.unicodeScalars {
                let v = scalar.value
                if v == 0x200B || v == 0x200C || v == 0x200D || v == 0x2060 || (v >= 0xE0000 && v <= 0xE007F) {
                    hiddenUnicodeTotal += 1
                }
            }
        }
        if foundHiddenTextXML {
            findings.append(
                Finding(
                    severity: .medium,
                    category: "Hidden Text",
                    title: "Hidden / white-colored text markup found in Office XML",
                    detail: "Detected <w:vanish>, <w:webHidden>, or white text formatting (FFFFFF) which can conceal invisible text inside the document."
                )
            )
        }
        if hiddenUnicodeTotal > 0 {
            findings.append(
                Finding(
                    severity: hiddenUnicodeTotal >= 8 ? .high : .medium,
                    category: "Invisible Unicode",
                    title: "Detected \(hiddenUnicodeTotal) invisible Unicode character(s) in Office XML",
                    detail: "Zero-width or Unicode tag characters inside document text can carry hidden messages."
                )
            )
        }

        return findings
    }

    // MARK: - Legacy Binary Office (.doc, .xls, .ppt — OLE2)

    public static func analyzeOLE2(data: Data) -> [Finding] {
        var findings: [Finding] = []
        let ascii = String(data: data, encoding: .isoLatin1) ?? ""
        let utf16Stripped = stripNullBytes(data)

        let combined = ascii + "\n" + utf16Stripped
        let macroMarkers = ["_VBA_PROJECT", "VBA_PROJECT_CUR", "Macros", "AutoOpen", "Auto_Open", "Document_Open", "Workbook_Open"]
        let matchedMacros = macroMarkers.filter { combined.range(of: $0, options: .caseInsensitive) != nil }

        if !matchedMacros.isEmpty {
            findings.append(
                Finding(
                    severity: .high,
                    category: "Macros (OLE2)",
                    title: "Legacy Office macro indicators detected",
                    detail: "Matched stream/string markers: \(matchedMacros.joined(separator: ", ")). Static inspection only — macros are never executed."
                )
            )
        }

        let execIndicators = ["WScript.Shell", "PowerShell", "cmd.exe", "URLDownloadToFile", "CreateObject"]
        let matchedExec = execIndicators.filter { combined.range(of: $0, options: .caseInsensitive) != nil }
        if !matchedExec.isEmpty {
            findings.append(
                Finding(
                    severity: .high,
                    category: "Macro Indicators",
                    title: "Suspicious execution strings in OLE2 binary",
                    detail: "Found strings: \(matchedExec.joined(separator: ", "))."
                )
            )
        }

        if combined.contains("ObjectPool") || combined.contains("Package") {
            findings.append(
                Finding(
                    severity: .medium,
                    category: "Embedded Objects",
                    title: "Potential embedded OLE object stream detected",
                    detail: "Found ObjectPool/Package indicator in legacy compound document."
                )
            )
        }

        return findings
    }

    // MARK: - Pure Swift Minimal ZIP Reader (uses built-in Compression framework)

    public static func parseZipCentralDirectory(bytes: [UInt8]) -> (entries: [ZipEntry], eocdEndOffset: Int?) {
        let eocdSig: [UInt8] = [0x50, 0x4B, 0x05, 0x06]
        let minSearch = max(0, bytes.count - 65_557)
        var eocdOffset: Int?
        var i = bytes.count - 22
        while i >= minSearch {
            if bytes[i] == eocdSig[0] && bytes[i + 1] == eocdSig[1] &&
               bytes[i + 2] == eocdSig[2] && bytes[i + 3] == eocdSig[3] {
                eocdOffset = i
                break
            }
            i -= 1
        }
        guard let eocd = eocdOffset, eocd + 22 <= bytes.count else {
            return ([], nil)
        }

        let totalEntries = Int(readUInt16LE(bytes, at: eocd + 10))
        let cdOffset = Int(readUInt32LE(bytes, at: eocd + 16))
        let commentLen = Int(readUInt16LE(bytes, at: eocd + 20))
        let eocdEnd = min(bytes.count, eocd + 22 + commentLen)

        var entries: [ZipEntry] = []
        var pos = cdOffset
        let cdSig: [UInt8] = [0x50, 0x4B, 0x01, 0x02]

        for _ in 0..<totalEntries {
            guard pos + 46 <= bytes.count,
                  Array(bytes[pos..<(pos + 4)]) == cdSig else { break }

            let method = readUInt16LE(bytes, at: pos + 10)
            let compSize = Int(readUInt32LE(bytes, at: pos + 20))
            let uncompSize = Int(readUInt32LE(bytes, at: pos + 24))
            let nameLen = Int(readUInt16LE(bytes, at: pos + 28))
            let extraLen = Int(readUInt16LE(bytes, at: pos + 30))
            let entryCommentLen = Int(readUInt16LE(bytes, at: pos + 32))
            let localOffset = Int(readUInt32LE(bytes, at: pos + 42))

            let nameStart = pos + 46
            guard nameStart + nameLen <= bytes.count else { break }
            let name = String(bytes: bytes[nameStart..<(nameStart + nameLen)], encoding: .utf8) ?? ""
            entries.append(ZipEntry(
                name: name,
                compressionMethod: method,
                compressedSize: compSize,
                uncompressedSize: uncompSize,
                localHeaderOffset: localOffset
            ))
            pos = nameStart + nameLen + extraLen + entryCommentLen
        }

        return (entries, eocdEnd)
    }

    private static func extractEntryData(_ entry: ZipEntry, from bytes: [UInt8], maxOutputBytes: Int = 4 * 1024 * 1024) -> Data? {
        let local = entry.localHeaderOffset
        guard local + 30 <= bytes.count,
              Array(bytes[local..<(local + 4)]) == zipSignature else { return nil }
        guard entry.uncompressedSize >= 0, entry.uncompressedSize <= maxOutputBytes else { return nil }

        let nameLen = Int(readUInt16LE(bytes, at: local + 26))
        let extraLen = Int(readUInt16LE(bytes, at: local + 28))
        let dataStart = local + 30 + nameLen + extraLen
        let dataEnd = dataStart + entry.compressedSize
        guard dataEnd <= bytes.count else { return nil }

        if entry.compressionMethod == 0 {
            return Data(bytes[dataStart..<dataEnd])
        } else if entry.compressionMethod == 8 {
            return inflateRawDeflate(Array(bytes[dataStart..<dataEnd]), expectedSize: max(entry.uncompressedSize, 4096), maxOutputBytes: maxOutputBytes)
        }
        return nil
    }

    public static func inflateRawDeflate(_ compressed: [UInt8], expectedSize: Int, maxOutputBytes: Int = 4 * 1024 * 1024) -> Data? {
        guard !compressed.isEmpty else { return Data() }
        var dstSize = min(max(expectedSize, 1024), maxOutputBytes)
        while dstSize <= maxOutputBytes {
            var dst = [UInt8](repeating: 0, count: dstSize)
            let decoded = compressed.withUnsafeBufferPointer { srcPtr in
                dst.withUnsafeMutableBufferPointer { dstPtr in
                    compression_decode_buffer(
                        dstPtr.baseAddress!,
                        dstSize,
                        srcPtr.baseAddress!,
                        compressed.count,
                        nil,
                        COMPRESSION_ZLIB
                    )
                }
            }
            if decoded > 0 && decoded < dstSize {
                return Data(dst[0..<decoded])
            }
            if dstSize == maxOutputBytes { break }
            dstSize = min(dstSize * 2, maxOutputBytes)
        }
        return nil
    }

    private static func extractExternalTargets(from xml: String) -> [String] {
        guard let regex = try? NSRegularExpression(pattern: "Target=\"([^\"]+)\"") else { return [] }
        let ns = xml as NSString
        var out: [String] = []
        for m in regex.matches(in: xml, range: NSRange(location: 0, length: ns.length)) {
            let target = ns.substring(with: m.range(at: 1))
            if target.hasPrefix("http") || target.hasPrefix("file:") || target.hasPrefix("\\\\") {
                out.append(target)
            }
        }
        return out
    }

    private static func stripNullBytes(_ data: Data) -> String {
        let filtered = data.filter { $0 != 0x00 }
        return String(data: Data(filtered), encoding: .isoLatin1) ?? ""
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
}
