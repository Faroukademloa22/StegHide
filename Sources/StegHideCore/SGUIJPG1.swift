import Foundation
import CommonCrypto
import CryptoKit
import Security
import CoreGraphics
import ImageIO
import UniformTypeIdentifiers

/// Exact Swift implementation of the Windows SteghideGUI 1.4 `SGUIJPG1` encrypted JPG attachment format.
///
/// Layout:
///   [original JPG bytes (starts with FF D8)]
///   [salt: 16 bytes]            <- offset `start`
///   [iv: 16 bytes]
///   [ciphertext: AES-256-CBC-PKCS7(Int32LE(nameUTF8Len) || nameUTF8 || payloadBytes)]
///   [start: Int64LE (8 bytes)]
///   [tag: HMAC-SHA256(macKey, bytes[0..<endOfStartField] || "SGUIJPG1") (32 bytes)]
///   [magic: "SGUIJPG1" (8 bytes)]
///
/// Key derivation:
///   PBKDF2-HMAC-SHA256(passwordUTF8, salt, iterations = 600_000, dkLen = 64)
///   aesKey = derived[0..<32], macKey = derived[32..<64]
public enum SGUIJPG1 {
    public static let magic = Data("SGUIJPG1".utf8) // 8 bytes
    public static let pbkdf2Iterations: UInt32 = 600_000
    public static let saltLength = 16
    public static let ivLength = 16
    public static let keyLength = 32
    public static let tagLength = 32
    public static let minimumPasswordLength = 10
    private static let minimumFileSize: Int64 = 96
    private static let chunkSize = 65_536

    public enum FormatError: LocalizedError, Equatable {
        case invalidJPEG
        case invalidPasswordLength
        case invalidPasswordCharacters
        case corruptedCopy
        case wrongPasswordOrModified
        case invalidEmbeddedFilename
        case cryptoFailure(String)
        case ioFailure(String)

        public var errorDescription: String? {
            switch self {
            case .invalidJPEG:
                return "The cover file must be a valid JPG image."
            case .invalidPasswordLength:
                return "For an encrypted JPG attachment, use a password of at least 10 characters."
            case .invalidPasswordCharacters:
                return "Use printable ASCII characters only (no accents, ñ, double quotes, or backslashes)."
            case .corruptedCopy:
                return "The encrypted JPG copy appears damaged or truncated."
            case .wrongPasswordOrModified:
                return "Incorrect password or the file has been modified."
            case .invalidEmbeddedFilename:
                return "The embedded filename inside the payload is invalid."
            case .cryptoFailure(let msg):
                return "Cryptography error: \(msg)"
            case .ioFailure(let msg):
                return "File error: \(msg)"
            }
        }
    }

    /// Quickly checks whether the file ends with the `SGUIJPG1` trailer magic.
    public static func hasSignature(at url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        guard let size = try? BinaryUtils.fileSize(of: url), size >= Int64(magic.count) else {
            return false
        }
        do {
            try handle.seek(toOffset: UInt64(size - Int64(magic.count)))
            guard let tail = try handle.read(upToCount: magic.count) else { return false }
            return tail == magic
        } catch {
            return false
        }
    }

    /// Reads the `start` offset of an `SGUIJPG1` trailer if valid, without decrypting.
    public static func inspectHeader(at url: URL) -> (startOffset: Int64, payloadCipherLength: Int64, fileSize: Int64)? {
        guard let size = try? BinaryUtils.fileSize(of: url), size >= minimumFileSize else {
            return nil
        }
        guard hasSignature(at: url), let handle = try? FileHandle(forReadingFrom: url) else {
            return nil
        }
        defer { try? handle.close() }
        do {
            try handle.seek(toOffset: UInt64(size - 48))
            guard let startBytes = try handle.read(upToCount: 8), startBytes.count == 8 else { return nil }
            let start = readInt64LE(startBytes)
            let cipherLen = size - 48 - start - 32
            guard start >= 2, start <= size - 96, cipherLen >= 16, cipherLen % 16 == 0 else {
                return nil
            }
            return (start, cipherLen, size)
        } catch {
            return nil
        }
    }

    /// Returns true if the file starts with JPEG SOI magic bytes (`FF D8`).
    public static func isJPEG(at url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        guard let header = try? handle.read(upToCount: 2), header.count == 2 else { return false }
        return header[0] == 0xFF && header[1] == 0xD8
    }

    /// Converts any macOS-supported image (PNG, HEIC, WebP, GIF, TIFF, BMP, etc.) into a high-quality JPEG copy.
    /// Flattens alpha transparency onto white so transparent PNG/WebP images don't turn black.
    /// Respects EXIF orientation so rotated phone photos stay upright.
    public static func convertImageToJPEG(sourceURL: URL, destinationURL: URL, quality: CGFloat = 0.95) throws {
        guard let src = CGImageSourceCreateWithURL(sourceURL as CFURL, nil) else {
            throw FormatError.invalidJPEG
        }
        let maxDim: Int = {
            if let props = CGImageSourceCopyPropertiesAtIndex(src, 0, nil) as? [CFString: Any] {
                let w = props[kCGImagePropertyPixelWidth] as? Int ?? 0
                let h = props[kCGImagePropertyPixelHeight] as? Int ?? 0
                let m = max(w, h)
                if m > 0 { return m }
            }
            return 8192
        }()

        let thumbOptions: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceShouldCacheImmediately: true,
            kCGImageSourceThumbnailMaxPixelSize: maxDim
        ]
        guard let cgImage = CGImageSourceCreateThumbnailAtIndex(src, 0, thumbOptions as CFDictionary)
                ?? CGImageSourceCreateImageAtIndex(src, 0, nil) else {
            throw FormatError.invalidJPEG
        }

        // Flatten alpha channel onto white if image has transparency
        let finalImage: CGImage
        let alpha = cgImage.alphaInfo
        let hasAlpha = (alpha == .first || alpha == .last || alpha == .premultipliedFirst || alpha == .premultipliedLast)
        if hasAlpha {
            let colorSpace = CGColorSpaceCreateDeviceRGB()
            guard let ctx = CGContext(
                data: nil,
                width: cgImage.width,
                height: cgImage.height,
                bitsPerComponent: 8,
                bytesPerRow: 0,
                space: colorSpace,
                bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue
            ) else {
                throw FormatError.cryptoFailure("Could not allocate RGB context for image conversion.")
            }
            ctx.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 1))
            ctx.fill(CGRect(x: 0, y: 0, width: cgImage.width, height: cgImage.height))
            ctx.draw(cgImage, in: CGRect(x: 0, y: 0, width: cgImage.width, height: cgImage.height))
            guard let flattened = ctx.makeImage() else {
                throw FormatError.cryptoFailure("Could not flatten transparent image.")
            }
            finalImage = flattened
        } else {
            finalImage = cgImage
        }

        guard let dest = CGImageDestinationCreateWithURL(
            destinationURL as CFURL,
            UTType.jpeg.identifier as CFString,
            1,
            nil
        ) else {
            throw FormatError.ioFailure("Could not create temporary JPEG destination.")
        }
        let destOptions: [CFString: Any] = [
            kCGImageDestinationLossyCompressionQuality: quality
        ]
        CGImageDestinationAddImage(dest, finalImage, destOptions as CFDictionary)
        guard CGImageDestinationFinalize(dest) else {
            throw FormatError.ioFailure("Failed to encode converted image as JPEG.")
        }
    }

    /// Encrypts `payloadURL` and appends it to a copy of `coverJPEGURL`, writing to `outputURL`.
    /// When `allowEmptyPassword` is `true` and `password` is `""`, the payload is still wrapped in the exact
    /// `SGUIJPG1` container with HMAC integrity (compatible with Windows SteghideGUI extract with a blank password),
    /// though anyone using StegHide can extract it without a secret.
    /// Returns the suggested output filename (e.g., `photo_adjunto.jpg`).
    @discardableResult
    public static func save(
        coverJPEGURL: URL,
        payloadURL: URL,
        outputURL: URL,
        password: String,
        allowEmptyPassword: Bool = false
    ) throws -> String {
        if password.isEmpty {
            guard allowEmptyPassword else {
                throw FormatError.invalidPasswordLength
            }
        } else {
            guard password.count >= minimumPasswordLength else {
                throw FormatError.invalidPasswordLength
            }
            guard BinaryUtils.validatePasswordASCII(password) else {
                throw FormatError.invalidPasswordCharacters
            }
        }

        let coverReader = try FileHandle(forReadingFrom: coverJPEGURL)
        defer { try? coverReader.close() }

        guard let header = try coverReader.read(upToCount: 2),
              header.count == 2,
              header[0] == 0xFF,
              header[1] == 0xD8 else {
            throw FormatError.invalidJPEG
        }
        try coverReader.seek(toOffset: 0)

        let salt = try randomBytes(count: saltLength)
        let iv = try randomBytes(count: ivLength)
        let (aesKey, macKey) = try deriveKeys(password: password, salt: salt)

        // Create output file for ReadWrite so we can compute the streaming HMAC after writing ciphertext
        FileManager.default.createFile(atPath: outputURL.path, contents: nil)
        let outHandle = try FileHandle(forUpdating: outputURL)
        defer { try? outHandle.close() }

        // 1. Copy original JPG verbatim
        while let chunk = try coverReader.read(upToCount: chunkSize), !chunk.isEmpty {
            try outHandle.write(contentsOf: chunk)
        }

        // 2. Record `start` offset and write salt + IV
        let startOffset = Int64(try outHandle.offset())
        try outHandle.write(contentsOf: salt)
        try outHandle.write(contentsOf: iv)

        // 3. Stream-encrypt: Int32LE(nameUTF8.count) || nameUTF8 || payload bytes
        var cryptorRef: CCCryptorRef?
        let createStatus = aesKey.withUnsafeBytes { keyPtr in
            iv.withUnsafeBytes { ivPtr in
                CCCryptorCreate(
                    CCOperation(kCCEncrypt),
                    CCAlgorithm(kCCAlgorithmAES),
                    CCOptions(kCCOptionPKCS7Padding),
                    keyPtr.baseAddress,
                    keyLength,
                    ivPtr.baseAddress,
                    &cryptorRef
                )
            }
        }
        guard createStatus == kCCSuccess, let cryptor = cryptorRef else {
            throw FormatError.cryptoFailure("Unable to initialize AES-256-CBC encryptor (\(createStatus)).")
        }
        defer { CCCryptorRelease(cryptor) }

        let filename = payloadURL.lastPathComponent
        let nameBytes = Data(filename.utf8)
        guard nameBytes.count >= 1, nameBytes.count <= 1024 else {
            throw FormatError.invalidEmbeddedFilename
        }
        try encryptAndWrite(data: int32LE(Int32(nameBytes.count)), cryptor: cryptor, to: outHandle)
        try encryptAndWrite(data: nameBytes, cryptor: cryptor, to: outHandle)

        let payloadReader = try FileHandle(forReadingFrom: payloadURL)
        defer { try? payloadReader.close() }
        while let chunk = try payloadReader.read(upToCount: chunkSize), !chunk.isEmpty {
            try encryptAndWrite(data: chunk, cryptor: cryptor, to: outHandle)
        }
        try finalizeEncrypt(cryptor: cryptor, to: outHandle)

        // 4. Write start offset (Int64LE, 8 bytes)
        try outHandle.write(contentsOf: int64LE(startOffset))

        // 5. Compute HMAC-SHA256 over bytes[0..<endOfStartField] || Magic
        let endOfStartField = Int64(try outHandle.offset())
        try outHandle.synchronize()
        let tag = try computeTag(fileHandle: outHandle, macKey: macKey, count: endOfStartField)

        // 6. Append tag (32 bytes) + Magic (8 bytes)
        try outHandle.seek(toOffset: UInt64(endOfStartField))
        try outHandle.write(contentsOf: tag)
        try outHandle.write(contentsOf: magic)
        try outHandle.synchronize()

        let base = coverJPEGURL.deletingPathExtension().lastPathComponent
        let ext = coverJPEGURL.pathExtension
        return ext.isEmpty ? "\(base)_adjunto.jpg" : "\(base)_adjunto.\(ext)"
    }

    /// Attempts to read an `SGUIJPG1` attachment from `sourceURL` and write the decrypted payload to `outputURL`.
    /// Returns `nil` if the file does **not** carry the `SGUIJPG1` signature (matching Windows `Adjunto.Read`).
    /// Returns the original embedded filename on success.
    public static func read(
        sourceURL: URL,
        outputURL: URL,
        password: String
    ) throws -> String? {
        let fileSize = try BinaryUtils.fileSize(of: sourceURL)
        guard fileSize >= minimumFileSize else { return nil }

        let file = try FileHandle(forReadingFrom: sourceURL)
        defer { try? file.close() }

        // Check trailing magic
        try file.seek(toOffset: UInt64(fileSize - Int64(magic.count)))
        guard let fileMagic = try file.read(upToCount: magic.count), fileMagic == magic else {
            return nil
        }

        // Read start offset & stored tag
        try file.seek(toOffset: UInt64(fileSize - 48))
        guard let startData = try file.read(upToCount: 8), startData.count == 8 else {
            throw FormatError.corruptedCopy
        }
        let start = readInt64LE(startData)
        let cipherLen = fileSize - 48 - start - 32
        guard start >= 2, start <= fileSize - 96, cipherLen >= 16, cipherLen % 16 == 0 else {
            throw FormatError.corruptedCopy
        }
        guard let storedTag = try file.read(upToCount: tagLength), storedTag.count == tagLength else {
            throw FormatError.corruptedCopy
        }

        // Read salt & IV
        try file.seek(toOffset: UInt64(start))
        guard let salt = try file.read(upToCount: saltLength), salt.count == saltLength,
              let iv = try file.read(upToCount: ivLength), iv.count == ivLength else {
            throw FormatError.corruptedCopy
        }

        let (aesKey, macKey) = try deriveKeys(password: password, salt: salt)

        // Verify HMAC-SHA256 before decrypting (Encrypt-then-MAC)
        let computedTag = try computeTag(fileHandle: file, macKey: macKey, count: fileSize - 40)
        guard BinaryUtils.constantTimeEqual(computedTag, storedTag) else {
            throw FormatError.wrongPasswordOrModified
        }

        // Stream-decrypt payload
        var cryptorRef: CCCryptorRef?
        let createStatus = aesKey.withUnsafeBytes { keyPtr in
            iv.withUnsafeBytes { ivPtr in
                CCCryptorCreate(
                    CCOperation(kCCDecrypt),
                    CCAlgorithm(kCCAlgorithmAES),
                    CCOptions(kCCOptionPKCS7Padding),
                    keyPtr.baseAddress,
                    keyLength,
                    ivPtr.baseAddress,
                    &cryptorRef
                )
            }
        }
        guard createStatus == kCCSuccess, let cryptor = cryptorRef else {
            throw FormatError.cryptoFailure("Unable to initialize AES-256-CBC decryptor (\(createStatus)).")
        }
        defer { CCCryptorRelease(cryptor) }

        try file.seek(toOffset: UInt64(start + Int64(saltLength + ivLength)))

        FileManager.default.createFile(atPath: outputURL.path, contents: nil)
        let outHandle = try FileHandle(forWritingTo: outputURL)
        defer { try? outHandle.close() }

        var remaining = cipherLen
        var headerBuffer = Data()
        var expectedNameLength: Int?
        var recoveredFilename: String?

        func handlePlaintext(_ plaintext: Data) throws {
            guard !plaintext.isEmpty else { return }
            if recoveredFilename != nil {
                try outHandle.write(contentsOf: plaintext)
                return
            }
            headerBuffer.append(plaintext)
            if expectedNameLength == nil, headerBuffer.count >= 4 {
                let n = Int(readInt32LE(headerBuffer.prefix(4)))
                guard n >= 1, n <= 1024 else {
                    throw FormatError.invalidEmbeddedFilename
                }
                expectedNameLength = n
            }
            if let nameLen = expectedNameLength, headerBuffer.count >= 4 + nameLen {
                let nameSlice = headerBuffer[headerBuffer.index(headerBuffer.startIndex, offsetBy: 4) ..< headerBuffer.index(headerBuffer.startIndex, offsetBy: 4 + nameLen)]
                guard let name = String(data: Data(nameSlice), encoding: .utf8),
                      isSafeFilename(name) else {
                    throw FormatError.invalidEmbeddedFilename
                }
                recoveredFilename = name
                let restStart = headerBuffer.index(headerBuffer.startIndex, offsetBy: 4 + nameLen)
                if restStart < headerBuffer.endIndex {
                    try outHandle.write(contentsOf: Data(headerBuffer[restStart...]))
                }
                headerBuffer.removeAll(keepingCapacity: false)
            }
        }

        while remaining > 0 {
            let toRead = Int(min(Int64(chunkSize), remaining))
            guard let chunk = try file.read(upToCount: toRead), !chunk.isEmpty else {
                throw FormatError.corruptedCopy
            }
            remaining -= Int64(chunk.count)
            let out = try cryptorUpdate(cryptor: cryptor, input: chunk)
            try handlePlaintext(out)
        }
        let finalOut = try cryptorFinal(cryptor: cryptor)
        try handlePlaintext(finalOut)

        guard let filename = recoveredFilename else {
            throw FormatError.corruptedCopy
        }
        try outHandle.synchronize()
        return filename
    }

    // MARK: - Helpers

    private static func randomBytes(count: Int) throws -> Data {
        var data = Data(count: count)
        let status = data.withUnsafeMutableBytes { ptr in
            SecRandomCopyBytes(kSecRandomDefault, count, ptr.baseAddress!)
        }
        guard status == errSecSuccess else {
            throw FormatError.cryptoFailure("SecRandomCopyBytes failed (\(status)).")
        }
        return data
    }

    private static func deriveKeys(password: String, salt: Data) throws -> (aesKey: Data, macKey: Data) {
        let passwordData = Data(password.utf8)
        let totalLen = keyLength * 2
        var derived = Data(count: totalLen)
        let status = passwordData.withUnsafeBytes { passPtr in
            salt.withUnsafeBytes { saltPtr in
                derived.withUnsafeMutableBytes { outPtr in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passPtr.baseAddress?.assumingMemoryBound(to: Int8.self),
                        passwordData.count,
                        saltPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        pbkdf2Iterations,
                        outPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        totalLen
                    )
                }
            }
        }
        guard status == kCCSuccess else {
            throw FormatError.cryptoFailure("PBKDF2 key derivation failed (\(status)).")
        }
        return (Data(derived[0..<keyLength]), Data(derived[keyLength..<totalLen]))
    }

    private static func computeTag(fileHandle: FileHandle, macKey: Data, count: Int64) throws -> Data {
        try fileHandle.seek(toOffset: 0)
        var hmac = HMAC<SHA256>(key: SymmetricKey(data: macKey))
        var left = count
        while left > 0 {
            let toRead = Int(min(Int64(chunkSize), left))
            guard let chunk = try fileHandle.read(upToCount: toRead), !chunk.isEmpty else {
                throw FormatError.corruptedCopy
            }
            hmac.update(data: chunk)
            left -= Int64(chunk.count)
        }
        hmac.update(data: magic)
        return Data(hmac.finalize())
    }

    private static func encryptAndWrite(data: Data, cryptor: CCCryptorRef, to handle: FileHandle) throws {
        guard !data.isEmpty else { return }
        let out = try cryptorUpdate(cryptor: cryptor, input: data)
        if !out.isEmpty {
            try handle.write(contentsOf: out)
        }
    }

    private static func finalizeEncrypt(cryptor: CCCryptorRef, to handle: FileHandle) throws {
        let out = try cryptorFinal(cryptor: cryptor)
        if !out.isEmpty {
            try handle.write(contentsOf: out)
        }
    }

    private static func cryptorUpdate(cryptor: CCCryptorRef, input: Data) throws -> Data {
        let cap = CCCryptorGetOutputLength(cryptor, input.count, false)
        var output = Data(count: cap)
        var moved = 0
        let status = input.withUnsafeBytes { inPtr in
            output.withUnsafeMutableBytes { outPtr in
                CCCryptorUpdate(
                    cryptor,
                    inPtr.baseAddress,
                    input.count,
                    outPtr.baseAddress,
                    cap,
                    &moved
                )
            }
        }
        guard status == kCCSuccess else {
            throw FormatError.cryptoFailure("AES update failed (\(status)).")
        }
        output.count = moved
        return output
    }

    private static func cryptorFinal(cryptor: CCCryptorRef) throws -> Data {
        let cap = CCCryptorGetOutputLength(cryptor, 0, true)
        var output = Data(count: cap)
        var moved = 0
        let status = output.withUnsafeMutableBytes { outPtr in
            CCCryptorFinal(cryptor, outPtr.baseAddress, cap, &moved)
        }
        guard status == kCCSuccess else {
            throw FormatError.cryptoFailure("AES final failed (\(status)).")
        }
        output.count = moved
        return output
    }

    private static func isSafeFilename(_ name: String) -> Bool {
        if name.isEmpty || name == "." || name == ".." { return false }
        for scalar in name.unicodeScalars {
            // Disallow path separators and control characters
            if scalar == "/" || scalar == "\\" || scalar == ":" { return false }
            if scalar.value < 0x20 || scalar.value == 0x7F { return false }
        }
        return true
    }

    private static func int32LE(_ value: Int32) -> Data {
        var le = value.littleEndian
        return Data(bytes: &le, count: 4)
    }

    private static func int64LE(_ value: Int64) -> Data {
        var le = value.littleEndian
        return Data(bytes: &le, count: 8)
    }

    private static func readInt32LE<D: DataProtocol>(_ data: D) -> Int32 {
        var value: Int32 = 0
        _ = withUnsafeMutableBytes(of: &value) { dest in
            data.copyBytes(to: dest)
        }
        return Int32(littleEndian: value)
    }

    private static func readInt64LE<D: DataProtocol>(_ data: D) -> Int64 {
        var value: Int64 = 0
        _ = withUnsafeMutableBytes(of: &value) { dest in
            data.copyBytes(to: dest)
        }
        return Int64(littleEndian: value)
    }
}
