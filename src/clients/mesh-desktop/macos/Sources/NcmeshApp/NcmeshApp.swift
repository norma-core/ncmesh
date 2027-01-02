import AppKit
import NcmeshCore
import SwiftUI

@MainActor
final class NcmeshAppDelegate: NSObject, NSApplicationDelegate {
    var openDashboardWindow: (() -> Void)?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleWindowWillCloseNotification(_:)),
            name: NSWindow.willCloseNotification,
            object: nil
        )
    }

    @objc private func handleWindowWillCloseNotification(_ note: Notification) {
        handleWindowWillClose(note.object as? NSWindow)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showDashboard()
        return true
    }

    func showDashboard() {
        NSApp.setActivationPolicy(.regular)
        if let existing = regularDashboardWindows().first {
            existing.makeKeyAndOrderFront(nil)
        } else {
            openDashboardWindow?()
        }
        NSApp.activate(ignoringOtherApps: true)
    }

    private func handleWindowWillClose(_ closingWindow: NSWindow?) {
        guard let closingWindow,
              closingWindow.canBecomeMain,
              !(closingWindow is NSPanel),
              closingWindow.identifier?.rawValue.contains("dashboard") == true
        else {
            return
        }
        let remaining = regularDashboardWindows(excluding: closingWindow)
        if remaining.isEmpty {
            NSApp.setActivationPolicy(.accessory)
        }
    }

    private func regularDashboardWindows(excluding: NSWindow? = nil) -> [NSWindow] {
        NSApp.windows.filter { window in
            window != excluding
                && window.isVisible
                && window.canBecomeMain
                && !(window is NSPanel)
                && window.identifier?.rawValue.contains("dashboard") == true
        }
    }
}

@main
struct NcmeshAppEntrypoint {
    static func main() {
        let args = CommandLine.arguments
        if args.contains("--mcp-stdio") {
            var explicitURL: String? = nil
            var discoveryURL: URL? = nil
            if let idx = args.firstIndex(of: "--mcp-url"), idx + 1 < args.count {
                explicitURL = args[idx + 1]
            }
            if let idx = args.firstIndex(of: "--mcp-discovery"), idx + 1 < args.count {
                discoveryURL = URL(fileURLWithPath: args[idx + 1])
            }
            let code = LocalMcpStdioBridge.run(discoveryFileURL: discoveryURL, explicitURL: explicitURL)
            Foundation.exit(code)
        }
        MainActor.assumeIsolated {
            NcmeshApp.main()
        }
    }
}

struct NcmeshApp: App {
    @NSApplicationDelegateAdaptor(NcmeshAppDelegate.self) private var appDelegate
    @State private var store = VpnStore()

    var body: some Scene {
        Window("ncmesh", id: "dashboard") {
            DashboardSceneRoot(store: store, appDelegate: appDelegate)
                .frame(
                    minWidth: DS.windowMinWidth,
                    minHeight: DS.windowMinHeight
                )
        }
        .defaultSize(width: DS.windowDefaultWidth, height: DS.windowDefaultHeight)
        .windowToolbarStyle(.unified(showsTitle: true))
        .commands {
            CommandGroup(replacing: .newItem) {}
        }

        MenuBarExtra {
            MenuBarPopoverView(store: store, appDelegate: appDelegate)
        } label: {
            MenuBarStatusIcon(
                tone: store.connectionStatusTone,
                status: store.connectionStatus
            )
        }
        .menuBarExtraStyle(.window)
    }
}

private struct DashboardSceneRoot: View {
    @Bindable var store: VpnStore
    let appDelegate: NcmeshAppDelegate
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        MainWindowView(store: store)
            .onAppear {
                NSApp.setActivationPolicy(.regular)
                appDelegate.openDashboardWindow = {
                    openWindow(id: "dashboard")
                }
            }
    }
}

// MARK: - Menu Bar Icon

private struct MenuBarStatusIcon: View {
    let tone: SemanticTone
    let status: ConnectionStatus

    var body: some View {
        HStack(spacing: 4) {
            Image(systemName: symbolName)
                .symbolRenderingMode(.hierarchical)
            Circle()
                .fill(tone.color)
                .frame(width: 6, height: 6)
        }
        .accessibilityLabel(accessibilityStatusLabel)
    }

    private var accessibilityStatusLabel: String {
        switch status {
        case .connected:
            return "ncmesh Connected"
        case .reconnecting:
            return "ncmesh Reconnecting"
        case .offline:
            return "ncmesh Offline"
        }
    }

    private var symbolName: String {
        switch tone {
        case .ok, .primary:
            return "point.3.connected.trianglepath.dotted"
        case .warn:
            return "exclamationmark.triangle"
        case .error:
            return "xmark.circle"
        case .neutral:
            return "network.slash"
        }
    }
}
