import Foundation
import AppKit
import SwiftUI
import UniformTypeIdentifiers
import StegHideCore

enum AppTab: String, CaseIterable, Identifiable {
    case hide
    case extract
    case analyze
    var id: String { rawValue }
}

@MainActor
final class AppViewModel: ObservableObject {
    @Published var language: AppLanguage = .en
    @Published var activeTab: AppTab = .hide

    @Published var sourceURL: URL?
    @Published var payloadURL: URL?
    @Published var analyzeURL: URL?

    @Published var password: String = ""
    @Published var repeatPassword: String = ""
    @Published var useNoPassword: Bool = false

    @Published var isBusy: Bool = false
    @Published var statusMessage: String = ""
    @Published var statusIsError: Bool = false
    @Published var signatureHint: String?

    @Published var analysisReport: AnalysisReport?
    @Published var showHelp: Bool = false
    @Published var copiedHash: Bool = false

    var t: L10n { L10n(lang: language) }

    func switchTab(_ tab: AppTab) {
        guard !isBusy else { return }
        activeTab = tab
        clearPasswords()
        statusMessage = ""
        statusIsError = false
        updateSignatureHint()
    }

    func clearPasswords() {
        password = ""
        repeatPassword = ""
    }

    func selectSource(_ url: URL) {
        sourceURL = url
        statusMessage = url.lastPathComponent
        statusIsError = false
        updateSignatureHint()
    }

    func selectPayload(_ url: URL) {
        payloadURL = url
        statusMessage = url.lastPathComponent
        statusIsError = false
    }

    func selectAnalyzeFile(_ url: URL) {
        analyzeURL = url
        analysisReport = nil
        statusMessage = url.lastPathComponent
        statusIsError = false
    }

    func clearSource() {
        sourceURL = nil
        signatureHint = nil
        statusMessage = ""
        statusIsError = false
    }

    func clearPayload() {
        payloadURL = nil
        statusMessage = ""
        statusIsError = false
    }

    func clearAnalyzeFile() {
        analyzeURL = nil
        analysisReport = nil
        statusMessage = ""
        statusIsError = false
    }

    /// Handles files opened from Finder ("Open With" or double-click).
    func handleIncomingFile(_ url: URL) {
        guard FileManager.default.fileExists(atPath: url.path) else { return }
        if SGUIJPG1.hasSignature(at: url) {
            activeTab = .extract
            sourceURL = url
            clearPasswords()
            updateSignatureHint()
        } else {
            activeTab = .analyze
            analyzeURL = url
            runAnalyze()
        }
    }

    func updateSignatureHint() {
        guard activeTab == .extract, let url = sourceURL else {
            signatureHint = nil
            return
        }
        let sizeText = (try? BinaryUtils.fileSize(of: url)).map { BinaryUtils.formatBytes($0) } ?? "—"
        if SGUIJPG1.hasSignature(at: url) {
            signatureHint = t.sigDetected(size: sizeText)
        } else {
            signatureHint = t.sigMissing(size: sizeText)
        }
    }

    var coverNeedsConversion: Bool {
        guard activeTab == .hide, let url = sourceURL else { return false }
        return !SGUIJPG1.isJPEG(at: url)
    }

    var extractHasSignature: Bool {
        guard activeTab == .extract, let url = sourceURL else { return false }
        return SGUIJPG1.hasSignature(at: url)
    }

    var extractMissingSignature: Bool {
        guard activeTab == .extract, let url = sourceURL else { return false }
        return !SGUIJPG1.hasSignature(at: url)
    }

    func openSourceInAnalyze() {
        guard let url = sourceURL else { return }
        activeTab = .analyze
        analyzeURL = url
        analysisReport = nil
        runAnalyze()
    }

    func openAnalyzedInExtract() {
        guard let url = analyzeURL else { return }
        activeTab = .extract
        sourceURL = url
        clearPasswords()
        updateSignatureHint()
    }

    // MARK: - Open Panels

    func browseSource() {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.canChooseFiles = true
        if activeTab == .hide {
            panel.allowedContentTypes = [.image]
        }
        if panel.runModal() == .OK, let url = panel.url {
            selectSource(url)
        }
    }

    func browsePayload() {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.canChooseFiles = true
        if panel.runModal() == .OK, let url = panel.url {
            selectPayload(url)
        }
    }

    func browseAnalyzeFile() {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.canChooseFiles = true
        if panel.runModal() == .OK, let url = panel.url {
            selectAnalyzeFile(url)
        }
    }

    // MARK: - Hide Workflow

    func runHide() {
        guard !isBusy else { return }
        guard let src = sourceURL, let data = payloadURL else {
            say(t.selectFilesErr, error: true)
            return
        }
        if src.standardizedFileURL == data.standardizedFileURL {
            say(t.sameFileErr, error: true)
            return
        }
        if !useNoPassword {
            if password.count < SGUIJPG1.minimumPasswordLength {
                say(SGUIJPG1.FormatError.invalidPasswordLength.localizedDescription, error: true)
                return
            }
            if password != repeatPassword {
                say(t.passwordMismatchErr, error: true)
                return
            }
            if !BinaryUtils.validatePasswordASCII(password) {
                say(SGUIJPG1.FormatError.invalidPasswordCharacters.localizedDescription, error: true)
                return
            }
        }

        let capturedPassword = useNoPassword ? "" : password
        let allowEmpty = useNoPassword
        isBusy = true
        say(t.encrypting, error: false)

        Task {
            var tempDir: URL?
            defer {
                if let dir = tempDir {
                    try? FileManager.default.removeItem(at: dir)
                }
                self.isBusy = false
            }

            do {
                let dir = try BinaryUtils.makeTempDirectory()
                tempDir = dir
                let tempOutput = dir.appendingPathComponent("result")
                let needsConvert = !SGUIJPG1.isJPEG(at: src)

                let suggestedName = try await Task.detached(priority: .userInitiated) {
                    let effectiveCover: URL
                    if needsConvert {
                        let converted = dir.appendingPathComponent("cover_converted.jpg")
                        try SGUIJPG1.convertImageToJPEG(sourceURL: src, destinationURL: converted, quality: 0.95)
                        effectiveCover = converted
                    } else {
                        effectiveCover = src
                    }
                    _ = try SGUIJPG1.save(
                        coverJPEGURL: effectiveCover,
                        payloadURL: data,
                        outputURL: tempOutput,
                        password: capturedPassword,
                        allowEmptyPassword: allowEmpty
                    )
                    let base = src.deletingPathExtension().lastPathComponent
                    let outExt = needsConvert ? "jpg" : (src.pathExtension.isEmpty ? "jpg" : src.pathExtension)
                    return "\(base)_adjunto.\(outExt)"
                }.value

                let saveExt = needsConvert ? "jpg" : (src.pathExtension.isEmpty ? "jpg" : src.pathExtension)
                guard let destination = promptSave(
                    suggestedName: suggestedName,
                    initialDirectory: src.deletingLastPathComponent(),
                    allowedExtension: saveExt
                ) else {
                    say(t.cancelled, error: false)
                    return
                }

                try FileManager.default.copyItem(at: tempOutput, to: destination)
                clearPasswords()
                let successText = (language == .en ? "Saved encrypted copy to: " : "Copia cifrada guardada en: ") + destination.lastPathComponent
                activeTab = .extract
                sourceURL = destination
                updateSignatureHint()
                say(successText, error: false)
            } catch {
                say(error.localizedDescription, error: true)
            }
        }
    }

    // MARK: - Extract Workflow

    func runExtract() {
        guard !isBusy else { return }
        guard let src = sourceURL else {
            say(t.selectFilesErr, error: true)
            return
        }
        guard SGUIJPG1.hasSignature(at: src) else {
            say(t.noSignatureErr, error: true)
            return
        }

        let capturedPassword = useNoPassword ? "" : password
        isBusy = true
        say(t.decrypting, error: false)

        Task {
            var tempDir: URL?
            defer {
                if let dir = tempDir {
                    try? FileManager.default.removeItem(at: dir)
                }
                self.isBusy = false
            }

            do {
                let dir = try BinaryUtils.makeTempDirectory()
                tempDir = dir
                let tempOutput = dir.appendingPathComponent("result")

                let recoveredName = try await Task.detached(priority: .userInitiated) {
                    try SGUIJPG1.read(
                        sourceURL: src,
                        outputURL: tempOutput,
                        password: capturedPassword
                    )
                }.value

                guard let filename = recoveredName else {
                    say(t.noSignatureErr, error: true)
                    return
                }

                guard let destination = promptSave(
                    suggestedName: filename,
                    initialDirectory: src.deletingLastPathComponent(),
                    allowedExtension: nil
                ) else {
                    say(t.cancelled, error: false)
                    return
                }

                try FileManager.default.copyItem(at: tempOutput, to: destination)
                clearPasswords()
                let successText = (language == .en ? "Extracted file saved to: " : "Archivo extraído guardado en: ") + destination.lastPathComponent
                say(successText, error: false)
            } catch SGUIJPG1.FormatError.wrongPasswordOrModified where capturedPassword.isEmpty {
                say(t.passwordRequiredForExtractErr, error: true)
            } catch {
                say(error.localizedDescription, error: true)
            }
        }
    }

    // MARK: - Analyze Workflow

    func runAnalyze() {
        guard !isBusy else { return }
        guard let url = analyzeURL else {
            say(t.selectFilesErr, error: true)
            return
        }

        isBusy = true
        analysisReport = nil
        say(t.scanning, error: false)

        Task {
            defer { self.isBusy = false }
            do {
                let report = try await Task.detached(priority: .userInitiated) {
                    try FileAnalyzer.analyze(url: url)
                }.value
                self.analysisReport = report
                let summary = language == .en
                    ? "Scan complete — Risk: \(report.riskLevel.rawValue) (\(report.findings.count) finding(s))."
                    : "Análisis completo — Riesgo: \(report.riskLevel.rawValue) (\(report.findings.count) hallazgo(s))."
                say(summary, error: false)
            } catch {
                say(error.localizedDescription, error: true)
            }
        }
    }

    func exportReport() {
        guard let report = analysisReport else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "\(report.fileName)_steghide_report.json"
        panel.allowedContentTypes = [.json, .plainText]
        panel.allowsOtherFileTypes = true
        guard panel.runModal() == .OK, let dest = panel.url else { return }

        do {
            let content: String
            if dest.pathExtension.lowercased() == "txt" {
                content = report.toText()
            } else {
                content = try report.toJSON()
            }
            try content.write(to: dest, atomically: true, encoding: .utf8)
            say((language == .en ? "Report saved: " : "Informe guardado: ") + dest.lastPathComponent, error: false)
        } catch {
            say(error.localizedDescription, error: true)
        }
    }

    func copySHA256() {
        guard let hash = analysisReport?.sha256 else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(hash, forType: .string)
        copiedHash = true
        Task {
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            self.copiedHash = false
        }
    }

    // MARK: - Helpers

    private func say(_ message: String, error: Bool) {
        statusMessage = message
        statusIsError = error
    }

    private func promptSave(suggestedName: String, initialDirectory: URL, allowedExtension: String?) -> URL? {
        while true {
            let panel = NSSavePanel()
            panel.nameFieldStringValue = suggestedName
            panel.directoryURL = initialDirectory
            panel.canCreateDirectories = true
            if let ext = allowedExtension, let ut = UTType(filenameExtension: ext) {
                panel.allowedContentTypes = [ut]
            }
            guard panel.runModal() == .OK, let url = panel.url else {
                return nil
            }
            if FileManager.default.fileExists(atPath: url.path) {
                let alert = NSAlert()
                alert.messageText = language == .en ? "Choose a new filename" : "Elige un nombre nuevo"
                alert.informativeText = t.overwriteAlert
                alert.alertStyle = .warning
                alert.runModal()
                continue
            }
            return url
        }
    }
}
