import XCTest
import CoreGraphics
import ImageIO
@testable import StegHideCore

final class SGUIJPG1Tests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = try BinaryUtils.makeTempDirectory()
    }

    override func tearDownWithError() throws {
        if let dir = tempDir {
            try? FileManager.default.removeItem(at: dir)
        }
    }

    private func makeMinimalJPEG(at url: URL) throws {
        // Minimal valid JPEG SOI + APP0 + EOI bytes
        var jpeg = Data([0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10])
        jpeg.append(contentsOf: Array("JFIF\0".utf8))
        jpeg.append(contentsOf: [0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00])
        jpeg.append(contentsOf: [0xFF, 0xD9])
        try jpeg.write(to: url)
    }

    func testRoundTripMatchesOriginalBytesAndFilename() throws {
        let cover = tempDir.appendingPathComponent("cover.jpg")
        let payload = tempDir.appendingPathComponent("secret_note.txt")
        let carrier = tempDir.appendingPathComponent("carrier.jpg")
        let extracted = tempDir.appendingPathComponent("extracted.bin")

        try makeMinimalJPEG(at: cover)
        let originalData = Data("Top secret payload 1234567890!@#\n".repeating(times: 25).utf8)
        try originalData.write(to: payload)

        let suggested = try SGUIJPG1.save(
            coverJPEGURL: cover,
            payloadURL: payload,
            outputURL: carrier,
            password: "CorrectPassword123!"
        )
        XCTAssertEqual(suggested, "cover_adjunto.jpg")
        XCTAssertTrue(SGUIJPG1.hasSignature(at: carrier))

        // Verify exact cover prefix preserved untouched
        let coverBytes = try Data(contentsOf: cover)
        let carrierBytes = try Data(contentsOf: carrier)
        XCTAssertEqual(carrierBytes.prefix(coverBytes.count), coverBytes)
        XCTAssertEqual(carrierBytes.suffix(8), Data("SGUIJPG1".utf8))

        let recoveredName = try SGUIJPG1.read(
            sourceURL: carrier,
            outputURL: extracted,
            password: "CorrectPassword123!"
        )
        XCTAssertEqual(recoveredName, "secret_note.txt")
        XCTAssertEqual(try Data(contentsOf: extracted), originalData)
    }

    func testWrongPasswordThrowsAndLeavesNoValidPayload() throws {
        let cover = tempDir.appendingPathComponent("cover.jpg")
        let payload = tempDir.appendingPathComponent("data.bin")
        let carrier = tempDir.appendingPathComponent("carrier.jpg")
        let extracted = tempDir.appendingPathComponent("extracted.bin")

        try makeMinimalJPEG(at: cover)
        try Data("hello world".utf8).write(to: payload)

        try SGUIJPG1.save(coverJPEGURL: cover, payloadURL: payload, outputURL: carrier, password: "StrongPassword123")

        XCTAssertThrowsError(try SGUIJPG1.read(sourceURL: carrier, outputURL: extracted, password: "WrongPassword123")) { error in
            XCTAssertEqual(error as? SGUIJPG1.FormatError, .wrongPasswordOrModified)
        }
    }

    func testTamperedByteFailsHMAC() throws {
        let cover = tempDir.appendingPathComponent("cover.jpg")
        let payload = tempDir.appendingPathComponent("data.bin")
        let carrier = tempDir.appendingPathComponent("carrier.jpg")
        let extracted = tempDir.appendingPathComponent("extracted.bin")

        try makeMinimalJPEG(at: cover)
        try Data("tamper test payload".utf8).write(to: payload)

        try SGUIJPG1.save(coverJPEGURL: cover, payloadURL: payload, outputURL: carrier, password: "ValidPassword999")

        var bytes = try Data(contentsOf: carrier)
        bytes[0] = bytes[0] ^ 0x01 // Flip one bit in cover JPEG
        try bytes.write(to: carrier)

        XCTAssertThrowsError(try SGUIJPG1.read(sourceURL: carrier, outputURL: extracted, password: "ValidPassword999")) { error in
            XCTAssertEqual(error as? SGUIJPG1.FormatError, .wrongPasswordOrModified)
        }
    }

    func testRejectsShortPasswordAndNonASCII() throws {
        let cover = tempDir.appendingPathComponent("cover.jpg")
        let payload = tempDir.appendingPathComponent("data.bin")
        let carrier = tempDir.appendingPathComponent("carrier.jpg")
        try makeMinimalJPEG(at: cover)
        try Data("x".utf8).write(to: payload)

        XCTAssertThrowsError(try SGUIJPG1.save(coverJPEGURL: cover, payloadURL: payload, outputURL: carrier, password: "short")) { err in
            XCTAssertEqual(err as? SGUIJPG1.FormatError, .invalidPasswordLength)
        }
        XCTAssertThrowsError(try SGUIJPG1.save(coverJPEGURL: cover, payloadURL: payload, outputURL: carrier, password: "Bad\"Password123")) { err in
            XCTAssertEqual(err as? SGUIJPG1.FormatError, .invalidPasswordCharacters)
        }
        XCTAssertThrowsError(try SGUIJPG1.save(coverJPEGURL: cover, payloadURL: payload, outputURL: carrier, password: "Contraseña123")) { err in
            XCTAssertEqual(err as? SGUIJPG1.FormatError, .invalidPasswordCharacters)
        }
    }

    func testReturnsNilWhenNoSignaturePresent() throws {
        let cover = tempDir.appendingPathComponent("plain.jpg")
        let extracted = tempDir.appendingPathComponent("out.bin")
        try makeMinimalJPEG(at: cover)
        XCTAssertFalse(SGUIJPG1.hasSignature(at: cover))
        XCTAssertNil(try SGUIJPG1.read(sourceURL: cover, outputURL: extracted, password: "AnyPassword123"))
    }

    func testConvertNonJPEGImageToJPEGAndRoundTrip() throws {
        let pngURL = tempDir.appendingPathComponent("cover.png")
        let jpgURL = tempDir.appendingPathComponent("converted.jpg")
        let payload = tempDir.appendingPathComponent("doc.txt")
        let carrier = tempDir.appendingPathComponent("carrier.jpg")
        let out = tempDir.appendingPathComponent("out.txt")

        // Create a real 32x32 RGBA PNG via CoreGraphics
        let ctx = CGContext(
            data: nil,
            width: 32,
            height: 32,
            bitsPerComponent: 8,
            bytesPerRow: 0,
            space: CGColorSpaceCreateDeviceRGB(),
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        )!
        ctx.setFillColor(CGColor(red: 0.1, green: 0.7, blue: 0.6, alpha: 0.8))
        ctx.fill(CGRect(x: 4, y: 4, width: 24, height: 24))
        let img = ctx.makeImage()!
        let dest = CGImageDestinationCreateWithURL(pngURL as CFURL, "public.png" as CFString, 1, nil)!
        CGImageDestinationAddImage(dest, img, nil)
        XCTAssertTrue(CGImageDestinationFinalize(dest))
        XCTAssertFalse(SGUIJPG1.isJPEG(at: pngURL))

        try SGUIJPG1.convertImageToJPEG(sourceURL: pngURL, destinationURL: jpgURL)
        XCTAssertTrue(SGUIJPG1.isJPEG(at: jpgURL))

        try Data("from non-jpg cover".utf8).write(to: payload)
        try SGUIJPG1.save(coverJPEGURL: jpgURL, payloadURL: payload, outputURL: carrier, password: "ConvertPassword123")
        let name = try SGUIJPG1.read(sourceURL: carrier, outputURL: out, password: "ConvertPassword123")
        XCTAssertEqual(name, "doc.txt")
        XCTAssertEqual(try Data(contentsOf: out), Data("from non-jpg cover".utf8))
    }

    func testPasswordlessRoundTripWhenExplicitlyAllowed() throws {
        let cover = tempDir.appendingPathComponent("cover.jpg")
        let payload = tempDir.appendingPathComponent("open_secret.txt")
        let carrier = tempDir.appendingPathComponent("carrier.jpg")
        let out = tempDir.appendingPathComponent("out.txt")

        try makeMinimalJPEG(at: cover)
        let bytes = Data("Hidden without a password!".utf8)
        try bytes.write(to: payload)

        // Default call must still reject empty password
        XCTAssertThrowsError(try SGUIJPG1.save(coverJPEGURL: cover, payloadURL: payload, outputURL: carrier, password: ""))

        // Explicit allowEmptyPassword succeeds and extracts with blank password
        try SGUIJPG1.save(coverJPEGURL: cover, payloadURL: payload, outputURL: carrier, password: "", allowEmptyPassword: true)
        XCTAssertTrue(SGUIJPG1.hasSignature(at: carrier))
        let name = try SGUIJPG1.read(sourceURL: carrier, outputURL: out, password: "")
        XCTAssertEqual(name, "open_secret.txt")
        XCTAssertEqual(try Data(contentsOf: out), bytes)
    }
}

private extension String {
    func repeating(times: Int) -> String {
        String(repeating: self, count: times)
    }
}
