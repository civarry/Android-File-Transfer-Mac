import AppKit
import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        switch LaunchOptions.current.forcedAppearance {
        case "light":
            NSApp.appearance = NSAppearance(named: .aqua)
        case "dark":
            NSApp.appearance = NSAppearance(named: .darkAqua)
        default:
            break
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }
}

@main
struct AndroidFileManagerApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    @State private var showHiddenFiles = false
    @State private var triggerNewFolder = false
    @State private var triggerSendToPhone = false
    @State private var triggerRefresh = false
    @State private var triggerGoToPath = false
    @State private var triggerOpenApps = false
    @State private var triggerOpenWireless = false
    @State private var triggerOpenQuickDrop = false
    @State private var triggerSelectAll = false
    @State private var triggerDeselectAll = false

    var body: some Scene {
        WindowGroup("Android File Transfer") {
            MainView(
                showHiddenFiles: $showHiddenFiles,
                triggerNewFolder: $triggerNewFolder,
                triggerSendToPhone: $triggerSendToPhone,
                triggerRefresh: $triggerRefresh,
                triggerGoToPath: $triggerGoToPath,
                triggerOpenApps: $triggerOpenApps,
                triggerOpenWireless: $triggerOpenWireless,
                triggerOpenQuickDrop: $triggerOpenQuickDrop,
                triggerSelectAll: $triggerSelectAll,
                triggerDeselectAll: $triggerDeselectAll
            )
            .frame(minWidth: 880, minHeight: 600)
        }
        .defaultSize(width: 980, height: 660)
        .windowStyle(.hiddenTitleBar)
        .commands {
            CommandGroup(after: .newItem) {
                Button("New Folder...") {
                    triggerNewFolder = true
                }
                .keyboardShortcut("n", modifiers: [.command, .shift])

                Button("Send to Phone...") {
                    triggerSendToPhone = true
                }
                .keyboardShortcut("u", modifiers: .command)
            }

            CommandGroup(after: .pasteboard) {
                Divider()

                Button("Select All") {
                    if let textView = NSApp.keyWindow?.firstResponder as? NSTextView {
                        textView.selectAll(nil)
                    } else {
                        triggerSelectAll = true
                    }
                }
                .keyboardShortcut("a", modifiers: .command)

                Button("Deselect All") {
                    triggerDeselectAll = true
                }
                .keyboardShortcut("d", modifiers: [.command, .shift])
            }

            CommandMenu("Phone") {
                Button("Refresh Folder") {
                    triggerRefresh = true
                }
                .keyboardShortcut("r", modifiers: .command)

                Button("Go to Path...") {
                    triggerGoToPath = true
                }
                .keyboardShortcut("g", modifiers: [.command, .shift])

                Divider()

                Toggle("Show Hidden Files", isOn: $showHiddenFiles)
                    .keyboardShortcut(".", modifiers: [.command, .shift])

                Divider()

                Button("Connect over Wi-Fi (QR)...") {
                    triggerOpenWireless = true
                }
                .keyboardShortcut("w", modifiers: [.command, .shift])

                Button("Quick Wi-Fi Drop (Camera QR)...") {
                    triggerOpenQuickDrop = true
                }
                .keyboardShortcut("k", modifiers: [.command, .shift])

                Divider()

                Button("Apps & APK Tools...") {
                    triggerOpenApps = true
                }
                .keyboardShortcut("a", modifiers: [.command, .shift])
            }
        }
    }
}
