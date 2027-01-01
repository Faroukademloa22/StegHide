import SwiftUI
import UniformTypeIdentifiers
import StegHideCore

private enum Brand {
    static let navy = Color(red: 16 / 255, green: 44 / 255, blue: 65 / 255)
    static let teal = Color(red: 35 / 255, green: 196 / 255, blue: 172 / 255)
    static let action = Color(red: 0 / 255, green: 120 / 255, blue: 111 / 255)
}

struct ContentView: View {
    @ObservedObject var vm: AppViewModel

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    tabSelector
                    hintBanner
                    mainCard
                    primaryActionButton
                    if !vm.statusMessage.isEmpty {
                        statusBar
                    }
                    if vm.activeTab == .analyze, let report = vm.analysisReport {
                        ReportView(report: report, vm: vm)
                    }
                }
                .padding(24)
            }
        }
        .frame(minWidth: 620, minHeight: 640)
        .background(Color(nsColor: .windowBackgroundColor))
        .sheet(isPresented: $vm.showHelp) {
            helpSheet
        }
    }

    // MARK: - Header

    private var headerBar: some View {
        HStack(spacing: 14) {
            ZStack {
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(Brand.teal)
                    .frame(width: 44, height: 44)
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 21, weight: .semibold))
                    .foregroundColor(Brand.navy)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text("StegHide")
                    .font(.system(size: 22, weight: .bold))
                    .foregroundColor(.white)
                Text(vm.t.subtitle)
                    .font(.system(size: 12))
                    .foregroundColor(.white.opacity(0.78))
            }
            Spacer()
            Picker("", selection: $vm.language) {
                ForEach(AppLanguage.allCases) { lang in
                    Text(lang.rawValue).tag(lang)
                }
            }
            .pickerStyle(.segmented)
            .frame(width: 82)
            .onChange(of: vm.language) { _ in vm.updateSignatureHint() }

            Button(vm.t.helpButton) {
                vm.showHelp = true
            }
            .buttonStyle(.bordered)
            .tint(.white)
            .foregroundColor(.white)
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 16)
        .background(Brand.navy)
    }

    // MARK: - Tabs

    private var tabSelector: some View {
        HStack(spacing: 8) {
            tabButton(.hide, title: vm.t.tabHide, icon: "lock.doc")
            tabButton(.extract, title: vm.t.tabExtract, icon: "lock.open")
            tabButton(.analyze, title: vm.t.tabAnalyze, icon: "magnifyingglass.circle")
        }
        .disabled(vm.isBusy)
    }

    private func tabButton(_ tab: AppTab, title: String, icon: String) -> some View {
        let isActive = vm.activeTab == tab
        return Button {
            vm.switchTab(tab)
        } label: {
            Label(title, systemImage: icon)
                .font(.system(size: 13, weight: .semibold))
                .frame(maxWidth: .infinity)
                .padding(.vertical, 9)
                .background(isActive ? Brand.navy : Color.secondary.opacity(0.12))
                .foregroundColor(isActive ? .white : .primary)
                .cornerRadius(8)
        }
        .buttonStyle(.plain)
    }

    // MARK: - Hint

    private var hintBanner: some View {
        let text: String
        switch vm.activeTab {
        case .hide: text = vm.t.hideHint
        case .extract: text = vm.signatureHint ?? vm.t.extractHint
        case .analyze: text = vm.t.analyzeHint
        }
        return Text(text)
            .font(.system(size: 13))
            .foregroundColor(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }

    // MARK: - Main Card

    private var mainCard: some View {
        VStack(alignment: .leading, spacing: 16) {
            switch vm.activeTab {
            case .hide:
                filePickerField(
                    label: vm.t.coverImageLabel,
                    url: vm.sourceURL,
                    browse: vm.browseSource,
                    clear: vm.clearSource,
                    onDropURL: { vm.selectSource($0) }
                )
                if vm.coverNeedsConversion {
                    HStack(spacing: 6) {
                        Image(systemName: "arrow.triangle.2.circlepath")
                            .foregroundColor(Brand.action)
                        Text(vm.t.convertingCoverNote)
                            .font(.system(size: 11))
                            .foregroundColor(.secondary)
                    }
                    .padding(.top, -8)
                }
                filePickerField(
                    label: vm.t.payloadLabel,
                    url: vm.payloadURL,
                    browse: vm.browsePayload,
                    clear: vm.clearPayload,
                    onDropURL: { vm.selectPayload($0) }
                )
                Toggle(isOn: $vm.useNoPassword) {
                    Text(vm.t.noPasswordToggle)
                        .font(.system(size: 13, weight: .semibold))
                }
                .onChange(of: vm.useNoPassword) { isOn in
                    if isOn { vm.clearPasswords() }
                }
                if vm.useNoPassword {
                    HStack(alignment: .top, spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundColor(.orange)
                        Text(vm.t.noPasswordWarning)
                            .font(.system(size: 11))
                            .foregroundColor(.secondary)
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.orange.opacity(0.1))
                    .cornerRadius(8)
                } else {
                    passwordFields(showRepeat: true, note: vm.t.passwordNoteHide)
                }

            case .extract:
                filePickerField(
                    label: vm.t.sourceExtractLabel,
                    url: vm.sourceURL,
                    browse: vm.browseSource,
                    clear: vm.clearSource,
                    onDropURL: { vm.selectSource($0) }
                )
                if vm.extractMissingSignature {
                    HStack(spacing: 8) {
                        Image(systemName: "magnifyingglass")
                            .foregroundColor(Brand.action)
                        Text(vm.signatureHint ?? vm.t.extractHint)
                            .font(.system(size: 11))
                            .foregroundColor(.secondary)
                        Spacer()
                        Button(vm.t.openInAnalyze) {
                            vm.openSourceInAnalyze()
                        }
                        .controlSize(.small)
                    }
                    .padding(.top, -6)
                }
                Toggle(isOn: $vm.useNoPassword) {
                    Text(vm.t.noPasswordToggleExtract)
                        .font(.system(size: 13, weight: .semibold))
                }
                .onChange(of: vm.useNoPassword) { isOn in
                    if isOn { vm.clearPasswords() }
                }
                if vm.useNoPassword {
                    HStack(alignment: .top, spacing: 8) {
                        Image(systemName: "info.circle.fill")
                            .foregroundColor(Brand.action)
                        Text(vm.t.noPasswordWarningExtract)
                            .font(.system(size: 11))
                            .foregroundColor(.secondary)
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Brand.action.opacity(0.08))
                    .cornerRadius(8)
                } else {
                    passwordFields(showRepeat: false, note: vm.t.passwordNoteExtract)
                }

            case .analyze:
                filePickerField(
                    label: vm.t.analyzeFileLabel,
                    url: vm.analyzeURL,
                    browse: vm.browseAnalyzeFile,
                    clear: vm.clearAnalyzeFile,
                    onDropURL: { vm.selectAnalyzeFile($0) }
                )
            }
        }
        .padding(20)
        .background(Color(nsColor: .controlBackgroundColor))
        .cornerRadius(12)
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(Color.secondary.opacity(0.2), lineWidth: 1)
        )
        .disabled(vm.isBusy)
    }

    private func filePickerField(
        label: String,
        url: URL?,
        browse: @escaping () -> Void,
        clear: @escaping () -> Void,
        onDropURL: @escaping (URL) -> Void
    ) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(label)
                .font(.system(size: 13, weight: .semibold))
            HStack(spacing: 10) {
                HStack(spacing: 8) {
                    Image(systemName: url == nil ? "arrow.down.doc" : "doc.fill")
                        .foregroundColor(url == nil ? .secondary : Brand.action)
                    Text(url?.path ?? vm.t.dropHint)
                        .font(.system(size: 12, design: url == nil ? .default : .monospaced))
                        .foregroundColor(url == nil ? .secondary : .primary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Spacer()
                    if url != nil {
                        Button(action: clear) {
                            Image(systemName: "xmark.circle.fill")
                                .font(.system(size: 14))
                                .foregroundColor(.secondary)
                        }
                        .buttonStyle(.plain)
                        .help(vm.t.clearButton)
                        .accessibilityLabel(vm.t.clearButton)
                    }
                }
                .padding(.horizontal, 10)
                .frame(height: 36)
                .background(Color(nsColor: .textBackgroundColor))
                .cornerRadius(7)
                .overlay(
                    RoundedRectangle(cornerRadius: 7)
                        .stroke(Color.secondary.opacity(0.3), lineWidth: 1)
                )
                .onDrop(of: [.fileURL], isTargeted: nil) { providers in
                    handleFileDrop(providers: providers, onURL: onDropURL)
                }

                Button(vm.t.chooseButton, action: browse)
                    .controlSize(.large)
            }
        }
    }

    private func passwordFields(showRepeat: Bool, note: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 14) {
                VStack(alignment: .leading, spacing: 6) {
                    Text(vm.t.passwordLabel)
                        .font(.system(size: 13, weight: .semibold))
                    RevealablePasswordField(
                        text: $vm.password,
                        showLabel: vm.t.showPassword,
                        hideLabel: vm.t.hidePassword
                    )
                }
                if showRepeat {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(vm.t.repeatPasswordLabel)
                            .font(.system(size: 13, weight: .semibold))
                        RevealablePasswordField(
                            text: $vm.repeatPassword,
                            showLabel: vm.t.showPassword,
                            hideLabel: vm.t.hidePassword
                        )
                    }
                }
            }
            Text(note)
                .font(.system(size: 11))
                .foregroundColor(.secondary)
        }
    }

    // MARK: - Action & Status

    private var primaryActionButton: some View {
        let title: String
        let action: () -> Void
        switch vm.activeTab {
        case .hide:
            title = vm.t.runHide
            action = vm.runHide
        case .extract:
            title = vm.t.runExtract
            action = vm.runExtract
        case .analyze:
            title = vm.t.runAnalyze
            action = vm.runAnalyze
        }

        return Button(action: action) {
            HStack(spacing: 10) {
                if vm.isBusy {
                    ProgressView()
                        .scaleEffect(0.7)
                        .tint(.white)
                }
                Text(vm.isBusy ? vm.t.processing : title)
                    .font(.system(size: 15, weight: .semibold))
            }
            .frame(maxWidth: .infinity)
            .frame(height: 44)
            .background(vm.isBusy ? Brand.action.opacity(0.6) : Brand.action)
            .foregroundColor(.white)
            .cornerRadius(9)
        }
        .buttonStyle(.plain)
        .disabled(vm.isBusy)
        .keyboardShortcut(.defaultAction)
    }

    private var statusBar: some View {
        HStack(spacing: 8) {
            Image(systemName: vm.statusIsError ? "exclamationmark.triangle.fill" : "info.circle.fill")
                .foregroundColor(vm.statusIsError ? .red : Brand.action)
            Text(vm.statusMessage)
                .font(.system(size: 12))
                .foregroundColor(vm.statusIsError ? .red : .secondary)
                .textSelection(.enabled)
        }
    }

    // MARK: - Help Sheet

    private var helpSheet: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text(vm.t.helpTitle)
                    .font(.headline)
                Spacer()
                Button(vm.t.closeButton) { vm.showHelp = false }
                    .keyboardShortcut(.cancelAction)
            }
            Divider()
            ScrollView {
                Text(vm.t.helpBody)
                    .font(.system(size: 13))
                    .lineSpacing(4)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
            }
        }
        .padding(20)
        .frame(width: 520, height: 420)
    }

    // MARK: - Drop Helper

    private func handleFileDrop(providers: [NSItemProvider], onURL: @escaping (URL) -> Void) -> Bool {
        guard let provider = providers.first(where: { $0.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) }) else {
            return false
        }
        provider.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
            guard let data = item as? Data,
                  let url = URL(dataRepresentation: data, relativeTo: nil) else {
                return
            }
            DispatchQueue.main.async {
                onURL(url)
            }
        }
        return true
    }
}

// MARK: - Report View

struct ReportView: View {
    let report: AnalysisReport
    @ObservedObject var vm: AppViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text(vm.t.reportSummary)
                    .font(.system(size: 15, weight: .bold))
                riskBadge(report.riskLevel)
                Spacer()
                if report.findings.contains(where: { $0.category == "Encrypted Attachment" }) {
                    Button {
                        vm.openAnalyzedInExtract()
                    } label: {
                        Label(vm.t.openInExtract, systemImage: "lock.open")
                    }
                }
                Button {
                    vm.exportReport()
                } label: {
                    Label(vm.t.exportReport, systemImage: "square.and.arrow.up")
                }
            }

            // Metadata grid
            VStack(alignment: .leading, spacing: 8) {
                metaRow("File", report.fileName)
                metaRow("Type", report.detectedCategory.rawValue)
                metaRow("Size", "\(BinaryUtils.formatBytes(report.fileSizeBytes)) (\(report.fileSizeBytes) B)")
                HStack(spacing: 8) {
                    Text("Entropy")
                        .font(.system(size: 12, weight: .semibold))
                        .frame(width: 72, alignment: .leading)
                    ProgressView(value: min(max(report.overallEntropy, 0), 8), total: 8)
                        .frame(width: 140)
                    Text(String(format: "%.2f / 8.00 bits/byte", report.overallEntropy))
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundColor(.secondary)
                }
                HStack(spacing: 8) {
                    Text("SHA-256")
                        .font(.system(size: 12, weight: .semibold))
                        .frame(width: 72, alignment: .leading)
                    Text(report.sha256)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .textSelection(.enabled)
                    Button(vm.copiedHash ? vm.t.copied : vm.t.copyHash) {
                        vm.copySHA256()
                    }
                    .controlSize(.small)
                }
            }

            Divider()

            Text("\(vm.t.findingsTitle) (\(report.findings.count))")
                .font(.system(size: 14, weight: .semibold))

            if report.findings.isEmpty {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.shield.fill")
                        .foregroundColor(.green)
                    Text(vm.t.noAnomalies)
                        .font(.system(size: 13))
                        .foregroundColor(.secondary)
                }
                .padding(.vertical, 6)
            } else {
                ForEach(report.findings) { finding in
                    VStack(alignment: .leading, spacing: 5) {
                        HStack(spacing: 8) {
                            riskBadge(finding.severity)
                            Text(finding.title)
                                .font(.system(size: 13, weight: .semibold))
                            Spacer()
                            if let offset = finding.offset {
                                Text(String(format: "@ 0x%llX", offset))
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundColor(.secondary)
                            }
                        }
                        Text(finding.category)
                            .font(.system(size: 11, weight: .medium))
                            .foregroundColor(.secondary)
                        Text(finding.detail)
                            .font(.system(size: 12))
                            .foregroundColor(.primary.opacity(0.9))
                            .textSelection(.enabled)
                    }
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color(nsColor: .textBackgroundColor))
                    .cornerRadius(8)
                    .overlay(
                        RoundedRectangle(cornerRadius: 8)
                            .stroke(badgeColor(finding.severity).opacity(0.35), lineWidth: 1)
                    )
                }
            }

            if !report.notes.isEmpty {
                Divider()
                Text(vm.t.notesTitle)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(.secondary)
                ForEach(report.notes, id: \.self) { note in
                    Text("• \(note)")
                        .font(.system(size: 11))
                        .foregroundColor(.secondary)
                }
            }
        }
        .padding(18)
        .background(Color(nsColor: .controlBackgroundColor))
        .cornerRadius(12)
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(Color.secondary.opacity(0.2), lineWidth: 1)
        )
    }

    private func metaRow(_ label: String, _ value: String) -> some View {
        HStack(spacing: 8) {
            Text(label)
                .font(.system(size: 12, weight: .semibold))
                .frame(width: 72, alignment: .leading)
            Text(value)
                .font(.system(size: 12, design: .monospaced))
                .foregroundColor(.secondary)
                .textSelection(.enabled)
        }
    }

    private func riskBadge(_ level: RiskLevel) -> some View {
        Text(level.rawValue.uppercased())
            .font(.system(size: 10, weight: .bold))
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(badgeColor(level).opacity(0.18))
            .foregroundColor(badgeColor(level))
            .cornerRadius(5)
    }

    private func badgeColor(_ level: RiskLevel) -> Color {
        switch level {
        case .clean: return .green
        case .low: return .blue
        case .medium: return .orange
        case .high: return .red
        case .confirmed: return .purple
        }
    }
}

// MARK: - Revealable Password Field

private struct RevealablePasswordField: View {
    @Binding var text: String
    let showLabel: String
    let hideLabel: String
    @State private var isRevealed: Bool = false

    var body: some View {
        HStack(spacing: 6) {
            Group {
                if isRevealed {
                    TextField("", text: $text)
                } else {
                    SecureField("", text: $text)
                }
            }
            .textFieldStyle(.plain)
            .font(.system(size: 13))

            Button {
                isRevealed.toggle()
            } label: {
                Image(systemName: isRevealed ? "eye.slash" : "eye")
                    .font(.system(size: 13))
                    .foregroundColor(.secondary)
                    .frame(width: 22, height: 22)
            }
            .buttonStyle(.plain)
            .help(isRevealed ? hideLabel : showLabel)
            .accessibilityLabel(isRevealed ? hideLabel : showLabel)
        }
        .padding(.horizontal, 10)
        .frame(height: 36)
        .background(Color(nsColor: .textBackgroundColor))
        .cornerRadius(7)
        .overlay(
            RoundedRectangle(cornerRadius: 7)
                .stroke(Color.secondary.opacity(0.3), lineWidth: 1)
        )
    }
}
