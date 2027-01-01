import XCTest
@testable import StegHideCore

final class AnalyzerTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = try BinaryUtils.makeTempDirectory()
    }

    override func tearDownWithError() throws {
        if let dir = tempDir {
            try? FileManager.default.removeItem(at: dir)
        }
    }

    func testDetectsSGUIJPG1AttachmentInJPEG() throws {
        let cover = tempDir.appendingPathComponent("cover.jpg")
        let payload = tempDir.appendingPathComponent("secret.pdf")
        let carrier = tempDir.appendingPathComponent("carrier.jpg")

        let jpeg = Data([0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0x00, 0x00, 0xFF, 0xD9])
        try jpeg.write(to: cover)
        try Data("fake pdf content".utf8).write(to: payload)
        try SGUIJPG1.save(coverJPEGURL: cover, payloadURL: payload, outputURL: carrier, password: "AnalyzerPassword1")

        let report = try FileAnalyzer.analyze(url: carrier)
        XCTAssertEqual(report.detectedCategory, .jpeg)
        XCTAssertEqual(report.riskLevel, .confirmed)
        XCTAssertTrue(report.findings.contains { $0.category == "Encrypted Attachment" })
    }

    func testDetectsTrailingZIPInJPEG() throws {
        let file = tempDir.appendingPathComponent("polyglot.jpg")
        var data = Data([0xFF, 0xD8, 0xFF, 0xD9])
        data.append(contentsOf: [0x50, 0x4B, 0x03, 0x04]) // ZIP signature
        data.append(Data(repeating: 0x41, count: 64))
        try data.write(to: file)

        let report = try FileAnalyzer.analyze(url: file)
        XCTAssertEqual(report.detectedCategory, .jpeg)
        XCTAssertEqual(report.riskLevel, .high)
        XCTAssertTrue(report.findings.contains { $0.title.contains("ZIP") })
    }

    func testDetectsPNGTrailingDataAndUnknownChunk() throws {
        let file = tempDir.appendingPathComponent("weird.png")
        var png = Data(PNGAnalyzer.signature)
        // Minimal fake custom chunk "stEg" of length 4
        png.append(contentsOf: [0x00, 0x00, 0x00, 0x04])
        png.append(contentsOf: Array("stEg".utf8))
        png.append(contentsOf: [0x01, 0x02, 0x03, 0x04])
        png.append(contentsOf: [0x00, 0x00, 0x00, 0x00]) // CRC placeholder
        // IEND chunk
        png.append(contentsOf: [0x00, 0x00, 0x00, 0x00])
        png.append(contentsOf: Array("IEND".utf8))
        png.append(contentsOf: [0xAE, 0x42, 0x60, 0x82])
        // Trailing bytes
        png.append(Data("HIDDEN_PAYLOAD_AFTER_IEND".utf8))
        try png.write(to: file)

        let report = try FileAnalyzer.analyze(url: file)
        XCTAssertEqual(report.detectedCategory, .png)
        XCTAssertTrue(report.findings.contains { $0.title.contains("stEg") })
        XCTAssertTrue(report.findings.contains { $0.category == "Appended Data" })
    }

    func testDetectsGIFTrailingDataAndComment() throws {
        let file = tempDir.appendingPathComponent("test.gif")
        var gif = Data("GIF89a".utf8)
        // Logical Screen Descriptor (no GCT)
        gif.append(contentsOf: [0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00])
        // Comment extension
        gif.append(contentsOf: [0x21, 0xFE, 0x05])
        gif.append(Data("hello".utf8))
        gif.append(0x00)
        // Trailer
        gif.append(0x3B)
        // Trailing bytes
        gif.append(Data("EXTRA_BYTES_PAST_TRAILER".utf8))
        try gif.write(to: file)

        let report = try FileAnalyzer.analyze(url: file)
        XCTAssertEqual(report.detectedCategory, .gif)
        XCTAssertTrue(report.findings.contains { $0.category == "Metadata" })
        XCTAssertTrue(report.findings.contains { $0.category == "Appended Data" })
    }

    func testDetectsTextZeroWidthBidiWhitespaceAndHomoglyphs() throws {
        let file = tempDir.appendingPathComponent("suspicious.txt")
        let zw = "\u{200B}\u{200C}\u{200D}\u{200B}\u{200C}\u{200D}\u{200B}\u{200C}"
        let bidi = "\u{202E}"
        // Mix Cyrillic 'а' (U+0430) into Latin word "paypal"
        let homoglyph = "p\u{0430}ypal"
        let content = """
        Normal text \(zw) with hidden bits \(bidi) and \(homoglyph)
        line1 \t 
        line2\t  
        line3 \t\t 
        """
        try Data(content.utf8).write(to: file)

        let report = try FileAnalyzer.analyze(url: file)
        XCTAssertEqual(report.detectedCategory, .text)
        XCTAssertEqual(report.riskLevel, .high)
        XCTAssertTrue(report.findings.contains { $0.category == "Invisible Unicode" })
        XCTAssertTrue(report.findings.contains { $0.category == "Bidi Override" })
        XCTAssertTrue(report.findings.contains { $0.category == "Homoglyphs" })
        XCTAssertTrue(report.findings.contains { $0.category == "Whitespace Stego" })
    }

    func testCleanTextReportsNoAnomalies() throws {
        let file = tempDir.appendingPathComponent("clean.txt")
        try Data("Hello world. This is a completely normal text file.\nSecond line.\n".utf8).write(to: file)

        let report = try FileAnalyzer.analyze(url: file)
        XCTAssertEqual(report.detectedCategory, .text)
        XCTAssertEqual(report.riskLevel, .clean)
        XCTAssertTrue(report.findings.isEmpty)
    }

    func testDetectsExtensionMismatch() throws {
        let file = tempDir.appendingPathComponent("disguised.txt")
        let png = Data(PNGAnalyzer.signature) + Data([0x00, 0x00, 0x00, 0x00]) + Data("IEND".utf8) + Data([0xAE, 0x42, 0x60, 0x82])
        try png.write(to: file)

        let report = try FileAnalyzer.analyze(url: file)
        XCTAssertEqual(report.detectedCategory, .png)
        XCTAssertTrue(report.findings.contains { $0.category == "Extension Mismatch" })
    }

    func testDetectsPDFJavaScriptObfuscationAndTrailingData() throws {
        let file = tempDir.appendingPathComponent("risky.pdf")
        var pdf = Data("%PDF-1.7\n1 0 obj << /OpenAction << /S /J#61vaScript >> /EmbeddedFile 2 0 R >> endobj\n%%EOF\n".utf8)
        pdf.append(Data("EXTRA_DATA_PAST_PDF_EOF_123456".utf8))
        try pdf.write(to: file)

        let report = try FileAnalyzer.analyze(url: file)
        XCTAssertEqual(report.detectedCategory, .pdf)
        XCTAssertEqual(report.riskLevel, .high)
        XCTAssertTrue(report.findings.contains { $0.category == "Obfuscation" })
        XCTAssertTrue(report.findings.contains { $0.title.contains("JavaScript") })
        XCTAssertTrue(report.findings.contains { $0.category == "Appended Data" })
    }

    func testDetectsOfficeOLE2MacroIndicators() throws {
        let file = tempDir.appendingPathComponent("invoice.doc")
        var doc = Data(OfficeAnalyzer.ole2Signature)
        doc.append(Data("_VBA_PROJECT AutoOpen WScript.Shell ObjectPool".utf8))
        try doc.write(to: file)

        let report = try FileAnalyzer.analyze(url: file)
        XCTAssertEqual(report.detectedCategory, .officeLegacy)
        XCTAssertEqual(report.riskLevel, .high)
        XCTAssertTrue(report.findings.contains { $0.category == "Macros (OLE2)" })
        XCTAssertTrue(report.findings.contains { $0.category == "Macro Indicators" })
    }

    func testDetectsWebPUnknownChunkAndTrailingData() throws {
        let file = tempDir.appendingPathComponent("sticker.webp")
        // RIFF size = 4 ("WEBP") + 8 (chunk hdr) + 4 (chunk data) = 16
        var webp = Data("RIFF".utf8)
        webp.append(contentsOf: [16, 0, 0, 0])
        webp.append(Data("WEBP".utf8))
        webp.append(Data("STEG".utf8))
        webp.append(contentsOf: [4, 0, 0, 0, 1, 2, 3, 4])
        webp.append(Data("TRAILING_WEBP_SECRET_DATA".utf8))
        try webp.write(to: file)

        let report = try FileAnalyzer.analyze(url: file)
        XCTAssertEqual(report.detectedCategory, .webp)
        XCTAssertEqual(report.riskLevel, .high)
        XCTAssertTrue(report.findings.contains { $0.title.contains("STEG") })
        XCTAssertTrue(report.findings.contains { $0.category == "Appended Data" })
    }

    func testDetectsWAVUnknownChunkAndTrailingData() throws {
        let file = tempDir.appendingPathComponent("clip.wav")
        // RIFF payload = 4 ("WAVE") + 8 ("HIDE" hdr) + 4 = 16
        var wav = Data("RIFF".utf8)
        wav.append(contentsOf: [16, 0, 0, 0])
        wav.append(Data("WAVE".utf8))
        wav.append(Data("HIDE".utf8))
        wav.append(contentsOf: [4, 0, 0, 0, 1, 2, 3, 4])
        wav.append(Data("TRAILING_WAV_SECRET_12345".utf8))
        try wav.write(to: file)

        let report = try FileAnalyzer.analyze(url: file)
        XCTAssertEqual(report.detectedCategory, .audio)
        XCTAssertEqual(report.riskLevel, .high)
        XCTAssertTrue(report.findings.contains { $0.title.contains("HIDE") })
        XCTAssertTrue(report.findings.contains { $0.category == "Appended Data" })
    }

    func testDetectsMP4UnknownAtomAndTrailingData() throws {
        let file = tempDir.appendingPathComponent("clip.mp4")
        var mp4 = Data()
        // ftyp box (16 bytes)
        mp4.append(contentsOf: [0, 0, 0, 16])
        mp4.append(Data("ftyp".utf8))
        mp4.append(Data("isom".utf8))
        mp4.append(contentsOf: [0, 0, 0, 0])
        // unknown atom 'steg' (16 bytes)
        mp4.append(contentsOf: [0, 0, 0, 16])
        mp4.append(Data("steg".utf8))
        mp4.append(Data(repeating: 0x42, count: 8))
        // trailing non-atom bytes
        mp4.append(Data("EXTRA_DATA_AFTER_MP4_BOXES".utf8))
        try mp4.write(to: file)

        let report = try FileAnalyzer.analyze(url: file)
        XCTAssertEqual(report.detectedCategory, .video)
        XCTAssertEqual(report.riskLevel, .high)
        XCTAssertTrue(report.findings.contains { $0.title.contains("steg") })
        XCTAssertTrue(report.findings.contains { $0.category == "Appended Data" })
    }
}
