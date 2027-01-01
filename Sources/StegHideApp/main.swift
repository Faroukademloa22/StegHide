import AppKit
import SwiftUI

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    private var window: NSWindow?
    let viewModel = AppViewModel()

    func applicationDidFinishLaunching(_ notification: Notification) {
        let contentView = ContentView(vm: viewModel)
        let hostingController = NSHostingController(rootView: contentView)

        let win = NSWindow(contentViewController: hostingController)
        win.title = "StegHide"
        win.setContentSize(NSSize(width: 660, height: 700))
        win.minSize = NSSize(width: 620, height: 600)
        win.center()
        win.delegate = self
        win.makeKeyAndOrderFront(nil)
        self.window = win

        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)

        // Support launching with a file argument from CLI (e.g., StegHide path/to/file.jpg)
        let args = CommandLine.arguments.dropFirst()
        if let first = args.first, FileManager.default.fileExists(atPath: first) {
            viewModel.handleIncomingFile(URL(fileURLWithPath: first))
        }
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        guard let first = urls.first else { return }
        viewModel.handleIncomingFile(first)
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if viewModel.isBusy {
            let alert = NSAlert()
            alert.messageText = viewModel.t.cannotCloseBusy
            alert.alertStyle = .informational
            alert.runModal()
            return false
        }
        return true
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }
}

MainActor.assumeIsolated {
    let app = NSApplication.shared
    let delegate = AppDelegate()
    app.delegate = delegate
    app.run()
}
