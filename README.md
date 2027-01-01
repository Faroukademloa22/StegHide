# StegHide for macOS

A native, 100% offline **SwiftUI** macOS app for **encrypted file hiding (`SGUIJPG1`, compatible with Windows [SteghideGUI 1.4](https://github.com/kobasky17/Steghide-GUI))** and **static read-only steganography inspection**.

- **Zero third-party dependencies** — built strictly on Apple system frameworks (`SwiftUI`, `AppKit`, `CommonCrypto`, `CryptoKit`, `ImageIO`).
- **Zero network access, zero accounts, zero telemetry.**
- **EN / ES interface toggle** built right into the header.
- **No full Xcode required** — builds cleanly with Swift Package Manager + Apple Command Line Tools.

---

## Features (Complete Full-Stack Analyzer + Encrypted JPG Mode)

### 1. Hide File (`SGUIJPG1` Encrypted Attachment)
- Encrypts any file (PDF, ZIP, TXT, etc.) and its original filename with:
  - `PBKDF2-HMAC-SHA256` (600,000 iterations, 16-byte random salt)
  - `AES-256-CBC` (PKCS7 padding, 16-byte random IV)
  - `HMAC-SHA256` integrity tag (Encrypt-then-MAC)
- Appends the encrypted bundle to a **new copy** of a JPG image — the original photo is never modified.
- **100% cross-compatible** with Windows `SteghideGUI.exe` (1.4).

### 2. Extract File
- Automatically detects the `SGUIJPG1` signature and shows file size.
- Verifies integrity before decrypting and restores the original filename.
- Supports Finder **Open With → StegHide** (auto-jumps to Extract if `SGUIJPG1` is found, or Analyze otherwise).

### 3. Analyze (Static Read-Only Inspector)
Reports **evidence + risk level (`Clean / Low / Medium / High / Confirmed`)** with SHA-256 hash, entropy meter, byte offsets, and JSON/TXT report export:
- **JPEG:** `SGUIJPG1` detection, proper marker walk to real `FF D9` EOI, trailing data, polyglot signatures (ZIP/PDF/PNG/RAR/7z/GZIP/PE/ELF), COM comments, oversized APP segments.
- **PNG / APNG:** Chunk audit, unknown/custom chunks, oversized/high-entropy text chunks (`tEXt`/`zTXt`/`iTXt`), trailing bytes after `IEND`, RGB LSB uniformity heuristic.
- **GIF:** Trailing data past `0x3B` trailer, comment extensions, oversized application extensions.
- **PDF:** Hex-name obfuscation (`/J#61vaScript`), `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/SubmitForm`, `/EmbeddedFile`, `/Filespec`, `/RichMedia`, `/XFA`, `/Encrypt`, incremental updates (`%%EOF`), trailing data & polyglots, safe `PDFKit` annotation check.
- **Microsoft Office & Macros:**
  - Modern OOXML (`.docx`, `.xlsx`, `.pptx`, `.docm`, `.xlsm`, `.pptm`) via pure-Swift ZIP parser + Apple `Compression`: `vbaProject.bin` / macro auto-run indicators, embedded executables/scripts, ActiveX, embedded objects, external remote relationships (`TargetMode="External"`), custom XML, hidden/white text XML, invisible Unicode, and trailing ZIP data.
  - Legacy binary OLE2 (`.doc`, `.xls`, `.ppt`): static macro stream & risky string scan (`_VBA_PROJECT`, `AutoOpen`, `PowerShell`, `WScript.Shell`, `ObjectPool`).
- **Sticker files:** WebP (`RIFF`/`WEBP` chunk audit, unknown chunks, oversized `EXIF`/`XMP `, trailing data) and Telegram animated stickers (`.tgs` GZIP-compressed Lottie JSON key/Unicode/Base64/URL scan).
- **Audio:** WAV (RIFF chunk audit, unknown chunks, oversized `JUNK`/`PAD`/`id3`, trailing data, 16-bit PCM LSB heuristic), AU (annotation header & trailing data), FLAC (`APPLICATION`/`PADDING` blocks), AIFF (trailing data), MP3 (ID3v2 size & trailing polyglot scan), M4A (ISOBMFF boxes + `AVFoundation` tracks).
- **Video:** MP4/MOV/M4V (ISOBMFF top-level box/atom walk including 64-bit largesize and streaming support for >64 MB files, unknown/oversized `free`/`skip`/`uuid` atoms, trailing data, extra audio/subtitle/data tracks via `AVFoundation`), AVI (RIFF trailing data), MKV/WebM (EBML trailing polyglot scan).
- **Text:** Zero-width & invisible Unicode, Unicode Tag characters, bidi overrides (Trojan Source), trailing whitespace stego (SNOW-style), mixed-script homoglyphs, Base64 blobs.
- **Generic:** Magic-byte sniffing & extension mismatch detection.

---

## Requirements
- macOS 13+
- Swift 6 (Command Line Tools or Xcode)

## Build & Run Locally
```bash
chmod +x build.sh
./build.sh
open dist/StegHide.app
```

## Run Tests
```bash
swift test
```

## Security & Privacy Notes
- All analysis is strictly **read-only static inspection** — macros, scripts, and embedded payloads are never executed.
- Passwords remain in memory only during encrypt/decrypt and are cleared afterward.
- Temporary processing files are created in macOS's temp folder and deleted immediately in `defer`.
- **Important:** `SGUIJPG1` attachments are detectable by file size or trailing bytes. Send copies as **files/documents** (not compressed chat photos) so messaging apps don't strip the hidden payload.
- No tool can guarantee 100% absence of subtle encrypted steganography.

---

## Working with Google AI Studio
See [AI_STUDIO.md](AI_STUDIO.md) for architecture notes, module boundaries, and the exact `SGUIJPG1` binary specification.
