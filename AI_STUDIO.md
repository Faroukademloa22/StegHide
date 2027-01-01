# AI Studio Guide — StegHide (macOS)

This repository is structured as a **clean Swift Package Manager (`Package.swift`) project** with no `.xcodeproj` XML and zero external dependencies so it can be easily read, reviewed, and modified in **Google AI Studio** or any AI coding tool.

> **Note:** Google AI Studio cannot compile or preview native macOS SwiftUI apps in the browser. Workflow:
> 1. Review / edit `.swift` files via GitHub & Google AI Studio.
> 2. Commit & push changes to `main`.
> 3. Build either locally with `./build.sh` on macOS, or automatically via GitHub Actions (`.github/workflows/macos.yml`), which runs `swift test` and uploads `StegHide.app` as an artifact.

## Layout
- `Package.swift` — SwiftPM manifest (macOS 13+, zero third-party deps).
- `build.sh` — Builds release binary and packages `dist/StegHide.app` with local ad-hoc code signing.
- `Resources/Info.plist` — Bundle metadata & Finder document associations.
- `Sources/StegHideCore/` — Platform-agnostic core library (crypto, utils, static analyzers):
  - `SGUIJPG1.swift` — Exact streaming Swift port of Windows SteghideGUI 1.4 `Adjunto.cs`.
  - `BinaryUtils.swift` — Streaming SHA-256, Shannon entropy, magic signature scanner, password ASCII validator.
  - `AnalysisModels.swift` — `RiskLevel`, `FileCategory`, `Finding`, `AnalysisReport` (+ JSON/TXT exporters).
  - `Analyzers/FileAnalyzer.swift` — Magic-byte router & extension mismatch detector.
  - `Analyzers/JPEGAnalyzer.swift` — Marker walk to real `FF D9` EOI, `SGUIJPG1`, trailing data, COM/APP checks.
  - `Analyzers/PNGAnalyzer.swift` — Chunk audit, trailing `IEND`, text chunks, RGB LSB heuristic.
  - `Analyzers/GIFAnalyzer.swift` — Block walk to `0x3B` trailer, comments, app extensions.
  - `Analyzers/PDFAnalyzer.swift` — Hex-name obfuscation, active PDF tokens, `%%EOF` trailing data, safe `PDFKit` annotation check.
  - `Analyzers/OfficeAnalyzer.swift` — Pure-Swift ZIP reader (OOXML + Apple `Compression`) & OLE2 macro/indicator scanner.
  - `Analyzers/StickerAnalyzer.swift` — WebP RIFF chunk audit & Telegram `.tgs` GZIP Lottie JSON inspector.
  - `Analyzers/AudioAnalyzer.swift` — WAV/AU/FLAC/AIFF/MP3/M4A container, metadata, trailing data, and PCM LSB heuristic checks.
  - `Analyzers/VideoAnalyzer.swift` — MP4/MOV/M4V ISOBMFF box walk (with >64 MB streaming mode), AVI/MKV/WebM trailing checks, and `AVFoundation` track inspection.
  - `Analyzers/TextAnalyzer.swift` — Zero-width Unicode, tag chars, bidi overrides, trailing whitespace, homoglyphs, Base64 blobs.
- `Sources/StegHideApp/` — Native SwiftUI + AppKit desktop shell:
  - `main.swift` — `NSApplication` entry point, Finder Open-With handling, busy close guard.
  - `Localization.swift` — Lightweight EN/ES strings.
  - `AppViewModel.swift` — Async Hide, Extract, Analyze workflows & native `NSOpenPanel`/`NSSavePanel`.
  - `ContentView.swift` — Tabbed macOS UI, drag-and-drop fields, Report view, Help sheet.
- `Resources/AppIcon.icns` — Native macOS app icon.
- `Tests/StegHideCoreTests/` — XCTest unit tests for `SGUIJPG1` and all Phase 1–3 analyzers.

## Invariants to Preserve When Editing
1. **Binary compatibility (`SGUIJPG1`):**
   - Layout: `[original JPG][salt 16B][iv 16B][AES-256-CBC-PKCS7(Int32LE(nameLen) || nameUTF8 || payload)][startOffset Int64LE 8B][HMAC-SHA256 32B]["SGUIJPG1" 8B]`.
   - KDF: `PBKDF2-HMAC-SHA256(passwordUTF8, salt, 600_000, dkLen=64)` → `aesKey = [0..<32]`, `macKey = [32..<64]`.
   - HMAC covers `bytes[0..<endOfStartOffset] || "SGUIJPG1"`.
2. **Zero external dependencies & 100% offline** — use only Apple system frameworks.
3. **Read-only static analysis** — never execute scripts, macros, or embedded files.
4. **Never overwrite user files** — always save new copies and delete temporary directories in `defer`.
