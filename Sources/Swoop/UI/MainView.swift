import AppKit
import SwiftUI

struct MainView: View {
    @StateObject private var adbManager = ADBManager()
    @StateObject private var dropServer = LocalDropServer()

    @State private var selectedDeviceID: String?
    @State private var currentPath: String = "/storage/emulated/0/DCIM/Camera"
    @State private var cameraBasePath: String = "/storage/emulated/0/DCIM/Camera"
    @State private var hasInitializedDevicePath: String?
    @State private var isAppsSheetPresented: Bool = false
    @State private var wirelessSheetTab: ConnectionTab?
    @State private var didApplyLaunchSheet: Bool = false

    @Binding var showHiddenFiles: Bool
    @Binding var triggerNewFolder: Bool
    @Binding var triggerSendToPhone: Bool
    @Binding var triggerRefresh: Bool
    @Binding var triggerGoToPath: Bool
    @Binding var triggerOpenApps: Bool
    @Binding var triggerOpenWireless: Bool
    @Binding var triggerOpenQuickDrop: Bool
    @Binding var triggerSelectAll: Bool
    @Binding var triggerDeselectAll: Bool

    private let launchOptions = LaunchOptions.current

    private var authorizedDevices: [Device] {
        adbManager.connectedDevices.filter(\.isAuthorized)
    }

    private var activeDevice: Device? {
        if launchOptions.previewState != nil {
            return nil
        }
        if launchOptions.previewDemoDirectory != nil {
            return Device(
                id: "__preview_demo__",
                state: "device",
                friendlyName: "Pixel 8 Pro",
                storage: DeviceStorage(
                    totalBytes: 117_742_587_904,
                    usedBytes: 83_393_589_248,
                    availableBytes: 34_348_998_656
                )
            )
        }
        if let id = selectedDeviceID, let match = authorizedDevices.first(where: { $0.id == id }) {
            return match
        }
        return authorizedDevices.first
    }

    private var helperMode: ConnectionHelperView.HelperMode {
        if let forced = launchOptions.previewState {
            return forced == .unauthorized ? .unauthorized : .unplugged
        }
        if adbManager.connectedDevices.contains(where: \.isUnauthorized) {
            return .unauthorized
        }
        return .unplugged
    }

    private var helperInitialTab: ConnectionTab {
        switch launchOptions.previewState {
        case .wifi: return .wifiQR
        case .drop: return .quickDrop
        case .unplugged, .unauthorized: return .usb
        case nil:
            return helperMode == .unauthorized ? .usb : .quickDrop
        }
    }

    private var forcedColorScheme: ColorScheme? {
        switch launchOptions.forcedAppearance {
        case "light": return .light
        case "dark": return .dark
        default: return nil
        }
    }

    var body: some View {
        Group {
            if let device = activeDevice {
                HStack(spacing: 0) {
                    SidebarView(
                        activeDevice: device,
                        authorizedDevices: authorizedDevices,
                        selectedPlace: PhonePlace.matching(path: currentPath, cameraBasePath: cameraBasePath),
                        onSelectDevice: { chosen in
                            selectedDeviceID = chosen.id
                        },
                        onDisconnectWireless: { wirelessDev in
                            Task {
                                _ = try? await adbManager.disconnectWireless(deviceId: wirelessDev.id)
                                await adbManager.refreshDevices(forceMetadataRefresh: true)
                            }
                        },
                        onSelectPlace: { place in
                            Task {
                                let resolved = await adbManager.resolvePlacePath(place, deviceId: device.id)
                                if place == .cameraPhotos {
                                    cameraBasePath = resolved
                                }
                                currentPath = resolved
                            }
                        },
                        onOpenWireless: {
                            wirelessSheetTab = .quickDrop
                        },
                        isQuickDropConnected: dropServer.isPhoneConnected,
                        onOpenApps: {
                            isAppsSheetPresented = true
                        }
                    )

                    Rectangle()
                        .fill(WarmTheme.border)
                        .frame(width: 1)
                        .ignoresSafeArea()

                    FileBrowserView(
                        adbManager: adbManager,
                        device: device,
                        currentPath: $currentPath,
                        cameraBasePath: cameraBasePath,
                        showHiddenFiles: $showHiddenFiles,
                        triggerNewFolder: $triggerNewFolder,
                        triggerSendToPhone: $triggerSendToPhone,
                        triggerRefresh: $triggerRefresh,
                        triggerGoToPath: $triggerGoToPath,
                        triggerSelectAll: $triggerSelectAll,
                        triggerDeselectAll: $triggerDeselectAll
                    )
                    .frame(minWidth: 0, maxWidth: .infinity, maxHeight: .infinity)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .sheet(isPresented: $isAppsSheetPresented) {
                    AppManagerSheet(adbManager: adbManager, device: device)
                }
                .sheet(item: $wirelessSheetTab) { tab in
                    WirelessConnectSheet(adbManager: adbManager, dropServer: dropServer, initialTab: tab)
                }
                .task(id: device.id) {
                    guard hasInitializedDevicePath != device.id else { return }
                    hasInitializedDevicePath = device.id
                    if device.id == "__preview_demo__" {
                        cameraBasePath = "/storage/emulated/0/DCIM/Camera"
                        currentPath = launchOptions.initialPathOverride ?? "/storage/emulated/0/DCIM/Camera"
                    } else {
                        let initial = await adbManager.resolveInitialFolder(deviceId: device.id)
                        cameraBasePath = initial.cameraPath
                        currentPath = launchOptions.initialPathOverride ?? initial.path
                    }

                    if launchOptions.openAppsSheetOnLaunch && !didApplyLaunchSheet {
                        didApplyLaunchSheet = true
                        try? await Task.sleep(nanoseconds: 400_000_000)
                        isAppsSheetPresented = true
                    }
                }
            } else {
                ConnectionHelperView(
                    adbManager: adbManager,
                    dropServer: dropServer,
                    mode: helperMode,
                    isADBReady: adbManager.isADBReady,
                    isChecking: adbManager.isCheckingDevices,
                    initialTab: helperInitialTab,
                    onCheckAgain: {
                        Task { await adbManager.refreshDevices(forceMetadataRefresh: true) }
                    }
                )
            }
        }
        .ignoresSafeArea(.container, edges: .top)
        .background(WindowConfigurator(forcedAppearance: launchOptions.forcedAppearance))
        .preferredColorScheme(forcedColorScheme)
        .onChange(of: adbManager.connectedDevices) { devices in
            syncActiveDeviceSelection(devices)
        }
        .onChange(of: triggerOpenApps) { flag in
            if flag {
                triggerOpenApps = false
                if activeDevice != nil {
                    isAppsSheetPresented = true
                }
            }
        }
        .onChange(of: triggerOpenWireless) { flag in
            if flag {
                triggerOpenWireless = false
                if activeDevice != nil {
                    wirelessSheetTab = .wifiQR
                }
            }
        }
        .onChange(of: triggerOpenQuickDrop) { flag in
            if flag {
                triggerOpenQuickDrop = false
                if activeDevice != nil {
                    wirelessSheetTab = .quickDrop
                }
            }
        }
    }

    private func syncActiveDeviceSelection(_ devices: [Device]) {
        let authorized = devices.filter(\.isAuthorized)
        if let currentID = selectedDeviceID, authorized.contains(where: { $0.id == currentID }) {
            return
        }
        selectedDeviceID = authorized.first?.id
        if selectedDeviceID == nil {
            hasInitializedDevicePath = nil
        }
    }
}

/// Configures the hosting NSWindow for full-size warm content under macOS traffic lights
/// and applies optional CLI appearance/snapshot overrides cleanly.
private struct WindowConfigurator: NSViewRepresentable {
    let forcedAppearance: String?

    final class Coordinator {
        var didScheduleSnapshot = false
        var didApplyForcedSize = false
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeNSView(context: Context) -> NSView {
        let view = NSView()
        DispatchQueue.main.async {
            apply(to: view.window, coordinator: context.coordinator)
        }
        return view
    }

    func updateNSView(_ nsView: NSView, context: Context) {
        DispatchQueue.main.async {
            apply(to: nsView.window, coordinator: context.coordinator)
        }
    }

    private func apply(to window: NSWindow?, coordinator: Coordinator) {
        guard let window else { return }
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.isMovableByWindowBackground = false
        if !window.styleMask.contains(.fullSizeContentView) {
            window.styleMask.insert(.fullSizeContentView)
        }
        if forcedAppearance == "light" {
            window.appearance = NSAppearance(named: .aqua)
            NSApp.appearance = NSAppearance(named: .aqua)
        } else if forcedAppearance == "dark" {
            window.appearance = NSAppearance(named: .darkAqua)
            NSApp.appearance = NSAppearance(named: .darkAqua)
        }
        if let size = LaunchOptions.current.forcedWindowSize, !coordinator.didApplyForcedSize {
            coordinator.didApplyForcedSize = true
            window.setContentSize(size)
        }
        if let path = LaunchOptions.current.snapshotOutputPath, !coordinator.didScheduleSnapshot {
            coordinator.didScheduleSnapshot = true
            DispatchQueue.main.asyncAfter(deadline: .now() + 2.4) {
                guard let rootView = window.contentView?.superview ?? window.contentView else {
                    NSApp.terminate(nil)
                    return
                }
                rootView.layoutSubtreeIfNeeded()
                let bounds = rootView.bounds
                if let rep = rootView.bitmapImageRepForCachingDisplay(in: bounds) {
                    rootView.cacheDisplay(in: bounds, to: rep)
                    if let png = rep.representation(using: .png, properties: [:]) {
                        try? png.write(to: URL(fileURLWithPath: path), options: .atomic)
                    }
                }
                NSApp.terminate(nil)
            }
        }
    }
}
