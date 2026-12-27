import AppKit
import SwiftUI
import UniformTypeIdentifiers

enum ConnectionTab: String, CaseIterable, Identifiable {
    case usb = "USB"
    case quickDrop = "Camera QR"
    case wifiQR = "Wireless ADB"

    var id: String { rawValue }
}

struct ConnectionHelperView: View {
    @ObservedObject var adbManager: ADBManager
    @ObservedObject var dropServer: LocalDropServer
    let mode: HelperMode
    let isADBReady: Bool
    let isChecking: Bool
    let initialTab: ConnectionTab
    let onCheckAgain: () -> Void

    @StateObject private var wirelessManager = WirelessPairingManager()

    @State private var activeTab: ConnectionTab
    @State private var showHelpSteps = false
    @State private var showManualCode = false
    @State private var manualHostPort = ""
    @State private var manualPairingCode = ""
    @State private var manualConnectHostPort = ""
    @State private var copiedURL = false
    @State private var isDropTargeted = false
    @State private var forceShowDropQR = false

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    enum HelperMode: Equatable {
        case unplugged
        case unauthorized
    }

    init(
        adbManager: ADBManager,
        dropServer: LocalDropServer,
        mode: HelperMode,
        isADBReady: Bool,
        isChecking: Bool,
        initialTab: ConnectionTab = .usb,
        onCheckAgain: @escaping () -> Void
    ) {
        self.adbManager = adbManager
        self.dropServer = dropServer
        self.mode = mode
        self.isADBReady = isADBReady
        self.isChecking = isChecking
        self.initialTab = initialTab
        self.onCheckAgain = onCheckAgain
        _activeTab = State(initialValue: initialTab)
    }

    var body: some View {
        ZStack(alignment: .top) {
            WarmTheme.windowBackground
                .ignoresSafeArea()

            WindowDragRegion()
                .frame(height: WarmTheme.titlebarSafeInset)

            GeometryReader { geo in
                ScrollView {
                    VStack(spacing: 0) {
                        Spacer(minLength: 24)

                        VStack(alignment: .leading, spacing: 20) {
                            headerBar

                            if !isADBReady && activeTab != .quickDrop {
                                missingADBCard
                            } else {
                                switch activeTab {
                                case .usb:
                                    usbContent
                                case .wifiQR:
                                    wifiQRContent
                                case .quickDrop:
                                    quickDropContent
                                }
                            }
                        }
                        .padding(26)
                        .frame(maxWidth: 710)
                        .background(
                            RoundedRectangle(cornerRadius: 16, style: .continuous)
                                .fill(WarmTheme.cardBackground)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 16, style: .continuous)
                                .stroke(
                                    (activeTab == .quickDrop && isDropTargeted) ? WarmTheme.accent : WarmTheme.border,
                                    lineWidth: (activeTab == .quickDrop && isDropTargeted) ? 2 : 1
                                )
                        )
                        .shadow(color: Color.black.opacity(0.06), radius: 18, x: 0, y: 6)
                        .onDrop(of: [.fileURL], isTargeted: $isDropTargeted) { providers in
                            guard activeTab == .quickDrop else { return false }
                            return handleDroppedProviders(providers)
                        }

                        Spacer(minLength: 32)
                    }
                    .padding(.horizontal, 32)
                    .padding(.top, WarmTheme.titlebarSafeInset)
                    .frame(maxWidth: .infinity, minHeight: geo.size.height)
                }
            }
        }
        .onAppear {
            syncServicesForActiveTab(activeTab)
        }
        .onDisappear {
            wirelessManager.stop()
            // Keep dropServer alive if a phone is already connected or files are queued
            // so switching tabs or closing/reopening the sheet never breaks the phone's Wi-Fi session.
            if !dropServer.isPhoneConnected && dropServer.activeTransfers.isEmpty && dropServer.sharedFiles.isEmpty {
                dropServer.stop()
            }
        }
        .onChange(of: activeTab) { newTab in
            showHelpSteps = false
            showManualCode = false
            syncServicesForActiveTab(newTab)
        }
        .onChange(of: mode) { newMode in
            showHelpSteps = false
            if newMode == .unauthorized {
                activeTab = .usb
            }
        }
    }

    private func syncServicesForActiveTab(_ tab: ConnectionTab) {
        switch tab {
        case .usb:
            wirelessManager.stop()
        case .wifiQR:
            wirelessManager.start(adbManager: adbManager)
        case .quickDrop:
            wirelessManager.stop()
            dropServer.start()
        }
    }

    // MARK: - Header & Mode Switcher

    private var headerBar: some View {
        HStack(alignment: .center, spacing: 14) {
            HStack(spacing: 13) {
                ZStack {
                    Circle()
                        .fill(headerIconTint.background)
                        .frame(width: 44, height: 44)

                    Image(systemName: headerIconName)
                        .font(.system(size: 19, weight: .semibold))
                        .foregroundColor(headerIconTint.foreground)
                }

                VStack(alignment: .leading, spacing: 3) {
                    Text(headerTitle)
                        .font(.system(size: 19, weight: .bold))
                        .foregroundColor(WarmTheme.inkPrimary)
                        .lineLimit(1)

                    Text(headerSubtitle)
                        .font(.system(size: 13))
                        .foregroundColor(WarmTheme.inkSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            Spacer(minLength: 8)

            modeSwitcher
        }
    }

    private var headerIconName: String {
        switch activeTab {
        case .usb:
            return mode == .unauthorized ? "hand.tap.fill" : "cable.connector"
        case .wifiQR:
            return "wifi"
        case .quickDrop:
            return "camera.viewfinder"
        }
    }

    private var headerIconTint: (background: Color, foreground: Color) {
        switch activeTab {
        case .usb:
            return mode == .unauthorized
                ? (WarmTheme.accentSoft, WarmTheme.accent)
                : (WarmTheme.tealSoft, WarmTheme.teal)
        case .wifiQR:
            return (WarmTheme.accentSoft, WarmTheme.accent)
        case .quickDrop:
            return (WarmTheme.tealSoft, WarmTheme.teal)
        }
    }

    private var headerTitle: String {
        switch activeTab {
        case .usb:
            return mode == .unauthorized ? "Tap Allow on your phone" : "Connect your Android phone"
        case .wifiQR:
            return "Connect over Wi-Fi"
        case .quickDrop:
            return "Quick Wi-Fi Drop"
        }
    }

    private var headerSubtitle: String {
        switch activeTab {
        case .usb:
            return mode == .unauthorized
                ? "Your phone is plugged in and waiting for permission to share files."
                : "Plug in with a USB cable, or switch to Camera QR if you do not have a cable."
        case .wifiQR:
            return "Full wireless folder access. Scan inside Settings > Wireless Debugging (not the Camera app)."
        case .quickDrop:
            return "Scan with your normal phone Camera app to send or receive files. No setup needed."
        }
    }

    private var modeSwitcher: some View {
        HStack(spacing: 2) {
            ForEach(ConnectionTab.allCases) { tab in
                let isSelected = activeTab == tab
                Button {
                    withAnimation(reduceMotion ? nil : .easeOut(duration: 0.14)) {
                        activeTab = tab
                    }
                } label: {
                    Text(tab.rawValue)
                        .font(.system(size: 12, weight: isSelected ? .semibold : .medium))
                        .foregroundColor(isSelected ? WarmTheme.accent : WarmTheme.inkSecondary)
                        .lineLimit(1)
                        .fixedSize()
                        .padding(.horizontal, 10)
                        .frame(height: 26)
                        .background(
                            RoundedRectangle(cornerRadius: 6.5, style: .continuous)
                                .fill(isSelected ? WarmTheme.accentSoft : Color.clear)
                        )
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
        }
        .padding(3)
        .background(
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .fill(WarmTheme.windowBackground)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .stroke(WarmTheme.border, lineWidth: 1)
        )
        .fixedSize()
    }

    // MARK: - Tab 1: USB Cable

    private var usbContent: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack(alignment: .top, spacing: 14) {
                if mode == .unauthorized {
                    StepCard(
                        stepNumber: 1,
                        isDone: true,
                        isHighlighted: false,
                        title: "Cable plugged in",
                        description: "We see your phone connected by USB. Keep your phone screen unlocked."
                    )

                    StepCard(
                        stepNumber: 2,
                        isDone: false,
                        isHighlighted: true,
                        title: "Tap \"Allow\" on your phone screen",
                        description: "A popup appeared on your phone asking to allow this Mac. Tap Allow to open your files."
                    )
                } else {
                    StepCard(
                        stepNumber: 1,
                        isDone: false,
                        isHighlighted: true,
                        title: "Plug your Android phone into this Mac",
                        description: "Connect your phone directly to your Mac using a USB cable that transfers data."
                    )

                    StepCard(
                        stepNumber: 2,
                        isDone: false,
                        isHighlighted: false,
                        title: "Unlock your phone screen",
                        description: "Once plugged in and unlocked, your phone folders will open here automatically."
                    )
                }
            }

            disclosureCard(
                title: mode == .unauthorized
                    ? "Don't see the popup on your phone?"
                    : "Phone plugged in, but nothing happening?",
                isExpanded: $showHelpSteps
            ) {
                if mode == .unauthorized {
                    helpLine(number: "1", text: "Unlock your phone and look for an \"Allow USB debugging?\" message.")
                    helpLine(number: "2", text: "Check \"Always allow from this computer\" so you only have to tap Allow once.")
                    helpLine(number: "3", text: "If no popup appears, unplug the USB cable for 2 seconds and plug it back in.")
                } else {
                    Text("Turn on USB file access once on your Android phone:")
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundColor(WarmTheme.inkSecondary)
                        .padding(.bottom, 2)

                    helpLine(number: "1", text: "Open Settings on your phone and tap About Phone.")
                    helpLine(number: "2", text: "Tap Build Number 7 times until your phone says Developer Options is turned on.")
                    helpLine(number: "3", text: "Go back to Settings > System > Developer Options and turn on USB Debugging.")
                }
            }

            HStack(spacing: 12) {
                HStack(spacing: 8) {
                    Circle()
                        .fill(mode == .unauthorized ? WarmTheme.accent : WarmTheme.teal)
                        .frame(width: 8, height: 8)

                    Text(
                        isChecking
                            ? "Checking USB connection..."
                            : (mode == .unauthorized
                               ? "Waiting for you to tap Allow on your phone"
                               : "Listening for a USB phone automatically")
                    )
                    .font(.system(size: 12.5))
                    .foregroundColor(WarmTheme.inkSecondary)
                }

                Spacer()

                Button(action: onCheckAgain) {
                    HStack(spacing: 6) {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 12, weight: .semibold))
                        Text("Check Again")
                    }
                }
                .buttonStyle(WarmSecondaryButtonStyle(height: 33, horizontalPadding: 13))
                .disabled(isChecking)
            }
        }
    }

    // MARK: - Tab 2: Wi-Fi QR (Android 11+ Wireless Debugging)

    private var wifiQRContent: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .center, spacing: 20) {
                qrCodeBox(
                    image: wirelessManager.qrImage,
                    caption: "Settings scanner only (not Camera)"
                )

                VStack(alignment: .leading, spacing: 12) {
                    numberedStep(
                        number: "1",
                        tint: WarmTheme.accentSoft,
                        ink: WarmTheme.accent,
                        title: "Connect to the same Wi-Fi",
                        detail: "Make sure this Mac and your Android phone are on the same home Wi-Fi network."
                    )

                    numberedStep(
                        number: "2",
                        tint: WarmTheme.accentSoft,
                        ink: WarmTheme.accent,
                        title: "Open Wireless Debugging on your phone",
                        detail: "Go to Settings > Developer Options > Wireless Debugging and turn it on."
                    )

                    numberedStep(
                        number: "3",
                        tint: WarmTheme.accentSoft,
                        ink: WarmTheme.accent,
                        title: "Tap \"Pair device with QR code\" inside Settings",
                        detail: "Use that built-in scanner (not your normal Camera app) to scan this QR. Next time it reconnects automatically."
                    )
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            if case .error(let msg) = wirelessManager.state {
                HStack(alignment: .top, spacing: 9) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 13))
                        .foregroundColor(WarmTheme.danger)
                        .padding(.top, 1)
                    Text(msg)
                        .font(.system(size: 12.5))
                        .foregroundColor(WarmTheme.inkPrimary)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 0)
                }
                .padding(11)
                .background(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(WarmTheme.dangerSoft)
                )
            }

            disclosureCard(
                title: "Prefer typing a 6-digit pairing code instead?",
                isExpanded: $showManualCode
            ) {
                VStack(alignment: .leading, spacing: 10) {
                    Text("On your phone, tap \"Pair device with pairing code\" under Wireless Debugging:")
                        .font(.system(size: 12.5))
                        .foregroundColor(WarmTheme.inkSecondary)

                    HStack(spacing: 8) {
                        TextField("IP address & port (e.g. 192.168.1.24:37421)", text: $manualHostPort)
                            .textFieldStyle(.plain)
                            .font(.system(size: 12.5).monospacedDigit())
                            .padding(.horizontal, 10)
                            .frame(height: 32)
                            .background(RoundedRectangle(cornerRadius: 7).fill(WarmTheme.cardBackground))
                            .overlay(RoundedRectangle(cornerRadius: 7).stroke(WarmTheme.borderStrong, lineWidth: 1))

                        TextField("6-digit code", text: $manualPairingCode)
                            .textFieldStyle(.plain)
                            .font(.system(size: 12.5).monospacedDigit())
                            .padding(.horizontal, 10)
                            .frame(width: 112, height: 32)
                            .background(RoundedRectangle(cornerRadius: 7).fill(WarmTheme.cardBackground))
                            .overlay(RoundedRectangle(cornerRadius: 7).stroke(WarmTheme.borderStrong, lineWidth: 1))

                        Button("Pair") {
                            Task {
                                await wirelessManager.pairWithCode(
                                    hostPort: manualHostPort,
                                    pairingCode: manualPairingCode,
                                    connectHostPort: manualConnectHostPort
                                )
                            }
                        }
                        .buttonStyle(WarmPrimaryButtonStyle(height: 32, horizontalPadding: 14))
                    }
                }
            }

            HStack(spacing: 12) {
                HStack(spacing: 8) {
                    Circle()
                        .fill(wifiStatusDotColor)
                        .frame(width: 8, height: 8)

                    Text(wifiStatusLabel)
                        .font(.system(size: 12.5))
                        .foregroundColor(WarmTheme.inkSecondary)
                }

                Spacer()

                Button {
                    wirelessManager.regenerateQRCode()
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 12, weight: .semibold))
                        Text("New QR Code")
                    }
                }
                .buttonStyle(WarmSecondaryButtonStyle(height: 33, horizontalPadding: 13))
            }
        }
    }

    private var wifiStatusDotColor: Color {
        switch wirelessManager.state {
        case .error: return WarmTheme.danger
        case .pairing, .waitingForConnect, .connecting: return WarmTheme.accent
        default: return WarmTheme.teal
        }
    }

    private var wifiStatusLabel: String {
        switch wirelessManager.state {
        case .idle, .listening:
            return "Waiting for your phone to scan this QR code..."
        case .pairing(let msg), .waitingForConnect(let msg), .connecting(let msg), .connected(let msg):
            return msg
        case .error:
            return "Scan again or tap New QR Code"
        }
    }

    // MARK: - Tab 3: Camera QR (LocalSend-Style Two-Way Wi-Fi Drop)

    private var shouldShowConnectedDropStage: Bool {
        guard !forceShowDropQR else { return false }
        return dropServer.isPhoneConnected
            || !dropServer.activeTransfers.isEmpty
            || !dropServer.receivedItems.isEmpty
            || !dropServer.sharedFiles.isEmpty
    }

    private var quickDropContent: some View {
        VStack(alignment: .leading, spacing: 16) {
            if shouldShowConnectedDropStage {
                connectedDropStage
                    .transition(reduceMotion ? .opacity : .opacity.combined(with: .scale(scale: 0.985)))
            } else {
                qrSetupDropStage
                    .transition(reduceMotion ? .opacity : .opacity.combined(with: .scale(scale: 0.985)))
            }

            if let err = dropServer.statusError {
                Text(err)
                    .font(.system(size: 12.5))
                    .foregroundColor(WarmTheme.danger)
            }
        }
        .animation(reduceMotion ? .easeOut(duration: 0.12) : .spring(response: 0.28, dampingFraction: 0.85), value: shouldShowConnectedDropStage)
        .onChange(of: dropServer.isPhoneConnected) { connected in
            if connected {
                forceShowDropQR = false
            }
        }
    }

    private var qrSetupDropStage: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .center, spacing: 20) {
                qrCodeBox(
                    image: dropServer.qrImage,
                    caption: "Scan with Phone Camera"
                )

                VStack(alignment: .leading, spacing: 12) {
                    numberedStep(
                        number: "1",
                        tint: WarmTheme.tealSoft,
                        ink: WarmTheme.teal,
                        title: "Point your phone's Camera at this QR",
                        detail: "Tap the link that pops up. Both screens switch automatically once your phone connects."
                    )

                    numberedStep(
                        number: "2",
                        tint: WarmTheme.tealSoft,
                        ink: WarmTheme.teal,
                        title: "Send photos, videos, or any file both ways",
                        detail: "Photos from your phone save straight into Mac Downloads. Drop files here anytime to send to your phone."
                    )

                    HStack(spacing: 8) {
                        if !dropServer.shareURLString.isEmpty {
                            copyableLinkPill
                        }

                        if dropServer.isPhoneConnected || !dropServer.receivedItems.isEmpty || !dropServer.sharedFiles.isEmpty {
                            Button("Back to Transfers") {
                                forceShowDropQR = false
                            }
                            .buttonStyle(WarmSecondaryButtonStyle(height: 28, horizontalPadding: 10))
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            HStack(spacing: 12) {
                HStack(spacing: 8) {
                    Circle()
                        .fill(dropServer.isRunning ? WarmTheme.teal : WarmTheme.inkTertiary)
                        .frame(width: 8, height: 8)

                    Text(
                        dropServer.isRunning
                            ? "Ready on \(dropServer.macDisplayName) (local Wi-Fi only)"
                            : "Starting local Wi-Fi transfer..."
                    )
                    .font(.system(size: 12.5))
                    .foregroundColor(WarmTheme.inkSecondary)
                }

                Spacer()

                Button {
                    promptShareFilesToPhone()
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "arrow.up.doc")
                            .font(.system(size: 12, weight: .semibold))
                        Text("Send Files to Phone...")
                    }
                }
                .buttonStyle(WarmSecondaryButtonStyle(height: 33, horizontalPadding: 13))
            }
        }
    }

    private var connectedDropStage: some View {
        VStack(alignment: .leading, spacing: 14) {
            // Live presence header pill
            HStack(spacing: 10) {
                Circle()
                    .fill(dropServer.isPhoneConnected ? WarmTheme.teal : WarmTheme.accent)
                    .frame(width: 9, height: 9)

                VStack(alignment: .leading, spacing: 1) {
                    Text(
                        dropServer.isPhoneConnected
                            ? "\(dropServer.connectedPhoneName ?? "Phone") connected on Wi-Fi"
                            : "Waiting for phone to stay on transfer page"
                    )
                    .font(.system(size: 13.5, weight: .bold))
                    .foregroundColor(WarmTheme.inkPrimary)

                    Text("Files sent from your phone save automatically to your Mac Downloads folder.")
                        .font(.system(size: 12))
                        .foregroundColor(WarmTheme.inkSecondary)
                }

                Spacer(minLength: 8)

                Button {
                    forceShowDropQR = true
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "qrcode")
                            .font(.system(size: 11.5, weight: .semibold))
                        Text("Show QR")
                    }
                }
                .buttonStyle(WarmSecondaryButtonStyle(height: 30, horizontalPadding: 11))
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 11)
            .background(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(dropServer.isPhoneConnected ? WarmTheme.tealSoft : WarmTheme.windowBackground)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(dropServer.isPhoneConnected ? WarmTheme.teal.opacity(0.35) : WarmTheme.border, lineWidth: 1)
            )

            // Active incoming upload progress rows
            if !dropServer.activeTransfers.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Receiving from phone")
                        .font(.system(size: 12, weight: .bold))
                        .foregroundColor(WarmTheme.accent)

                    ForEach(dropServer.activeTransfers) { transfer in
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text(transfer.name)
                                    .font(.system(size: 13, weight: .semibold))
                                    .foregroundColor(WarmTheme.inkPrimary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Spacer()
                                Text(transfer.percentText)
                                    .font(.system(size: 12.5, weight: .bold).monospacedDigit())
                                    .foregroundColor(WarmTheme.accent)
                                    .contentTransition(.numericText())
                            }

                            GeometryReader { barGeo in
                                ZStack(alignment: .leading) {
                                    Capsule().fill(WarmTheme.border)
                                    Capsule()
                                        .fill(WarmTheme.accent)
                                        .frame(width: max(barGeo.size.width * transfer.fraction, 6))
                                }
                            }
                            .frame(height: 5)

                            Text(transfer.progressSummary)
                                .font(.system(size: 11.5).monospacedDigit())
                                .foregroundColor(WarmTheme.inkSecondary)
                        }
                        .padding(12)
                        .background(RoundedRectangle(cornerRadius: 11).fill(WarmTheme.windowBackground))
                        .overlay(RoundedRectangle(cornerRadius: 11).stroke(WarmTheme.rowSelectedBorder, lineWidth: 1))
                    }
                }
            }

            // Send to Phone drop zone & shared list
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("Send to Phone")
                        .font(.system(size: 12.5, weight: .bold))
                        .foregroundColor(WarmTheme.inkPrimary)
                    Spacer()
                    if !dropServer.sharedFiles.isEmpty {
                        Button("Clear List") {
                            dropServer.clearSharedFiles()
                        }
                        .buttonStyle(.plain)
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundColor(WarmTheme.inkSecondary)
                    }
                }

                HStack(spacing: 12) {
                    Image(systemName: "arrow.up.circle.fill")
                        .font(.system(size: 22))
                        .foregroundColor(isDropTargeted ? WarmTheme.accent : WarmTheme.inkTertiary)

                    VStack(alignment: .leading, spacing: 2) {
                        Text(isDropTargeted ? "Release to share with your phone" : "Drop files or folders from your Mac here")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundColor(WarmTheme.inkPrimary)
                        Text("They appear immediately under the From Mac tab on your phone.")
                            .font(.system(size: 12))
                            .foregroundColor(WarmTheme.inkSecondary)
                    }

                    Spacer()

                    Button("Choose Files...") {
                        promptShareFilesToPhone()
                    }
                    .buttonStyle(WarmPrimaryButtonStyle(height: 31, horizontalPadding: 13))
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 12)
                .background(
                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                        .fill(isDropTargeted ? WarmTheme.accentSoft : WarmTheme.windowBackground)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                        .strokeBorder(
                            style: StrokeStyle(lineWidth: 1.5, dash: [6, 4])
                        )
                        .foregroundColor(isDropTargeted ? WarmTheme.accent : WarmTheme.borderStrong)
                )

                if !dropServer.sharedFiles.isEmpty {
                    VStack(spacing: 6) {
                        ForEach(dropServer.sharedFiles) { file in
                            HStack(spacing: 10) {
                                LocalFileMiniThumb(url: file.url, isImage: file.isImage, label: file.fileExtensionLabel)

                                VStack(alignment: .leading, spacing: 1) {
                                    Text(file.name)
                                        .font(.system(size: 13, weight: .semibold))
                                        .foregroundColor(WarmTheme.inkPrimary)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                    Text(file.formattedSize)
                                        .font(.system(size: 11.5).monospacedDigit())
                                        .foregroundColor(WarmTheme.inkSecondary)
                                }

                                Spacer()

                                if file.downloadCount > 0 {
                                    Text("Saved on phone")
                                        .font(.system(size: 11, weight: .semibold))
                                        .foregroundColor(WarmTheme.teal)
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 3)
                                        .background(Capsule().fill(WarmTheme.tealSoft))
                                }

                                Button {
                                    dropServer.removeSharedFile(file)
                                } label: {
                                    Image(systemName: "xmark")
                                        .font(.system(size: 10, weight: .bold))
                                        .foregroundColor(WarmTheme.inkTertiary)
                                        .frame(width: 24, height: 24)
                                }
                                .buttonStyle(.plain)
                                .help("Remove file")
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 7)
                            .background(RoundedRectangle(cornerRadius: 9).fill(WarmTheme.windowBackground))
                            .overlay(RoundedRectangle(cornerRadius: 9).stroke(WarmTheme.border, lineWidth: 1))
                        }
                    }
                }
            }

            // Received from Phone list
            if !dropServer.receivedItems.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text("Saved to Mac Downloads (\(dropServer.receivedItems.count))")
                            .font(.system(size: 12.5, weight: .bold).monospacedDigit())
                            .foregroundColor(WarmTheme.teal)
                        Spacer()
                        Button("Clear") {
                            dropServer.clearReceivedItems()
                        }
                        .buttonStyle(.plain)
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundColor(WarmTheme.inkSecondary)
                    }

                    VStack(spacing: 6) {
                        ForEach(dropServer.receivedItems.prefix(5)) { item in
                            HStack(spacing: 10) {
                                LocalFileMiniThumb(
                                    url: item.savedURL,
                                    isImage: item.isImage,
                                    label: item.savedURL.pathExtension.uppercased()
                                )

                                VStack(alignment: .leading, spacing: 1) {
                                    Text(item.name)
                                        .font(.system(size: 13, weight: .semibold))
                                        .foregroundColor(WarmTheme.inkPrimary)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                    Text(item.formattedSize)
                                        .font(.system(size: 11.5).monospacedDigit())
                                        .foregroundColor(WarmTheme.inkSecondary)
                                }

                                Spacer()

                                Button("Open") {
                                    NSWorkspace.shared.open(item.savedURL)
                                }
                                .buttonStyle(WarmSecondaryButtonStyle(height: 27, horizontalPadding: 10))

                                Button("Show in Finder") {
                                    NSWorkspace.shared.activateFileViewerSelecting([item.savedURL])
                                }
                                .buttonStyle(WarmSecondaryButtonStyle(height: 27, horizontalPadding: 10))
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 7)
                            .background(RoundedRectangle(cornerRadius: 9).fill(WarmTheme.windowBackground))
                            .overlay(RoundedRectangle(cornerRadius: 9).stroke(WarmTheme.teal.opacity(0.32), lineWidth: 1))
                        }
                    }
                }
            }
        }
    }

    private var copyableLinkPill: some View {
        Button {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(dropServer.shareURLString, forType: .string)
            withAnimation(reduceMotion ? nil : .easeOut(duration: 0.16)) {
                copiedURL = true
            }
            Task {
                try? await Task.sleep(nanoseconds: 1_800_000_000)
                await MainActor.run {
                    withAnimation(reduceMotion ? nil : .easeOut(duration: 0.16)) {
                        copiedURL = false
                    }
                }
            }
        } label: {
            HStack(spacing: 6) {
                Image(systemName: copiedURL ? "checkmark" : "doc.on.doc")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(copiedURL ? WarmTheme.teal : WarmTheme.inkSecondary)
                Text(copiedURL ? "Link copied" : shortDisplayURL)
                    .font(.system(size: 11.5, design: .monospaced))
                    .foregroundColor(copiedURL ? WarmTheme.teal : WarmTheme.inkSecondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            .padding(.horizontal, 10)
            .frame(height: 28)
            .background(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .fill(WarmTheme.windowBackground)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .stroke(WarmTheme.border, lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
        .help("Copy transfer link")
    }

    private var shortDisplayURL: String {
        if let qIdx = dropServer.shareURLString.firstIndex(of: "?") {
            return String(dropServer.shareURLString[..<qIdx])
        }
        return dropServer.shareURLString
    }

    private func promptShareFilesToPhone() {
        let panel = NSOpenPanel()
        panel.title = "Choose files to make available to your phone"
        panel.prompt = "Share to Phone"
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = true

        if panel.runModal() == .OK, !panel.urls.isEmpty {
            dropServer.addSharedFiles(panel.urls)
        }
    }

    private func handleDroppedProviders(_ providers: [NSItemProvider]) -> Bool {
        guard !providers.isEmpty else { return false }
        let group = DispatchGroup()
        var urls: [URL] = []
        let lock = NSLock()

        for provider in providers {
            if provider.canLoadObject(ofClass: URL.self) {
                group.enter()
                _ = provider.loadObject(ofClass: URL.self) { url, _ in
                    if let url, url.isFileURL {
                        lock.lock()
                        urls.append(url)
                        lock.unlock()
                    }
                    group.leave()
                }
            }
        }

        group.notify(queue: .main) {
            if !urls.isEmpty {
                dropServer.addSharedFiles(urls)
            }
        }
        return true
    }

    // MARK: - Shared Building Blocks

    private func qrCodeBox(image: NSImage?, caption: String) -> some View {
        VStack(spacing: 8) {
            ZStack {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(Color.white)

                if let image {
                    Image(nsImage: image)
                        .interpolation(.none)
                        .resizable()
                        .scaledToFit()
                        .padding(10)
                } else {
                    ProgressView()
                }
            }
            .frame(width: 170, height: 170)

            Text(caption)
                .font(.system(size: 11.5, weight: .semibold))
                .foregroundColor(Color(red: 0.33, green: 0.35, blue: 0.40))
                .lineLimit(1)
        }
        .padding(12)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(Color.white)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .stroke(WarmTheme.border, lineWidth: 1)
        )
    }

    private func numberedStep(
        number: String,
        tint: Color,
        ink: Color,
        title: String,
        detail: String
    ) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Text(number)
                .font(.system(size: 11.5, weight: .bold).monospacedDigit())
                .foregroundColor(ink)
                .frame(width: 22, height: 22)
                .background(Circle().fill(tint))
                .padding(.top, 1)

            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundColor(WarmTheme.inkPrimary)
                    .fixedSize(horizontal: false, vertical: true)

                Text(detail)
                    .font(.system(size: 12.5))
                    .foregroundColor(WarmTheme.inkSecondary)
                    .lineSpacing(1.5)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func disclosureCard<Content: View>(
        title: String,
        isExpanded: Binding<Bool>,
        @ViewBuilder content: () -> Content
    ) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Button {
                withAnimation(reduceMotion ? .easeOut(duration: 0.12) : .spring(response: 0.28, dampingFraction: 0.84)) {
                    isExpanded.wrappedValue.toggle()
                }
            } label: {
                HStack(spacing: 8) {
                    Image(systemName: "questionmark.circle")
                        .font(.system(size: 13.5, weight: .semibold))
                        .foregroundColor(WarmTheme.inkSecondary)

                    Text(title)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundColor(WarmTheme.inkPrimary)

                    Spacer()

                    Image(systemName: "chevron.right")
                        .font(.system(size: 11, weight: .bold))
                        .foregroundColor(WarmTheme.inkTertiary)
                        .rotationEffect(.degrees(isExpanded.wrappedValue ? 90 : 0))
                }
                .padding(.horizontal, 13)
                .padding(.vertical, 10)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if isExpanded.wrappedValue {
                Divider()
                    .background(WarmTheme.border)
                    .padding(.horizontal, 13)

                VStack(alignment: .leading, spacing: 9) {
                    content()
                }
                .padding(.horizontal, 13)
                .padding(.vertical, 11)
                .transition(.opacity.combined(with: .move(edge: .top)))
            }
        }
        .background(
            RoundedRectangle(cornerRadius: WarmTheme.cardRadius, style: .continuous)
                .fill(WarmTheme.windowBackground)
        )
        .overlay(
            RoundedRectangle(cornerRadius: WarmTheme.cardRadius, style: .continuous)
                .stroke(WarmTheme.border, lineWidth: 1)
        )
    }

    private func helpLine(number: String, text: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Text(number)
                .font(.system(size: 11.5, weight: .bold).monospacedDigit())
                .foregroundColor(WarmTheme.accentInk)
                .frame(width: 20, height: 20)
                .background(Circle().fill(WarmTheme.accentSoft))

            Text(text)
                .font(.system(size: 12.5))
                .foregroundColor(WarmTheme.inkPrimary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var missingADBCard: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 18))
                .foregroundColor(WarmTheme.danger)

            VStack(alignment: .leading, spacing: 4) {
                Text("Built-in connector missing")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundColor(WarmTheme.inkPrimary)
                Text("Run ./build.sh in the project folder to bundle ADB with this app, or use Quick Drop.")
                    .font(.system(size: 13))
                    .foregroundColor(WarmTheme.inkSecondary)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: WarmTheme.cardRadius, style: .continuous)
                .fill(WarmTheme.dangerSoft)
        )
    }
}

/// Modal wrapper so users can open Wi-Fi QR or Quick Drop even while another phone is connected.
struct WirelessConnectSheet: View {
    @ObservedObject var adbManager: ADBManager
    @ObservedObject var dropServer: LocalDropServer
    let initialTab: ConnectionTab
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text(initialTab == .quickDrop ? "Quick Wi-Fi Drop" : "Connect Another Phone Wirelessly")
                    .font(.system(size: 15, weight: .bold))
                    .foregroundColor(WarmTheme.inkPrimary)
                Spacer()
                Button("Done") { dismiss() }
                    .buttonStyle(WarmSecondaryButtonStyle(height: 30, horizontalPadding: 12))
                    .keyboardShortcut(.cancelAction)
            }
            .padding(.horizontal, WarmTheme.panePadding)
            .padding(.vertical, 12)
            .background(WarmTheme.cardBackground)

            Rectangle().fill(WarmTheme.border).frame(height: 1)

            ConnectionHelperView(
                adbManager: adbManager,
                dropServer: dropServer,
                mode: .unplugged,
                isADBReady: adbManager.isADBReady,
                isChecking: adbManager.isCheckingDevices,
                initialTab: initialTab,
                onCheckAgain: {
                    Task { await adbManager.refreshDevices(forceMetadataRefresh: true) }
                }
            )
        }
        .frame(width: 780, height: 590)
        .background(WarmTheme.windowBackground)
    }
}

private struct LocalFileMiniThumb: View {
    let url: URL
    let isImage: Bool
    let label: String
    @State private var thumb: NSImage?

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 7, style: .continuous)
                .fill(WarmTheme.accentSoft)

            if let thumb {
                Color.clear
                    .overlay(
                        Image(nsImage: thumb)
                            .resizable()
                            .scaledToFill()
                    )
                    .clipped()
            } else {
                Text(label.isEmpty ? "FILE" : String(label.prefix(4)))
                    .font(.system(size: 9.5, weight: .bold))
                    .foregroundColor(WarmTheme.accent)
            }
        }
        .frame(width: 34, height: 34)
        .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
        .task(id: url.path) {
            guard isImage else { return }
            let target = url
            let cgImage: CGImage? = await Task.detached(priority: .utility) {
                guard let src = CGImageSourceCreateWithURL(target as CFURL, nil) else { return nil }
                let opts: [CFString: Any] = [
                    kCGImageSourceCreateThumbnailFromImageIfAbsent: true,
                    kCGImageSourceCreateThumbnailWithTransform: true,
                    kCGImageSourceThumbnailMaxPixelSize: 96
                ]
                return CGImageSourceCreateThumbnailAtIndex(src, 0, opts as CFDictionary)
            }.value
            if !Task.isCancelled, let cgImage {
                thumb = NSImage(cgImage: cgImage, size: NSSize(width: cgImage.width, height: cgImage.height))
            }
        }
    }
}

private struct StepCard: View {
    let stepNumber: Int
    let isDone: Bool
    let isHighlighted: Bool
    let title: String
    let description: String

    var body: some View {
        HStack(alignment: .top, spacing: 11) {
            ZStack {
                Circle()
                    .fill(isDone ? WarmTheme.teal : (isHighlighted ? WarmTheme.accent : WarmTheme.borderStrong))
                    .frame(width: 24, height: 24)

                if isDone {
                    CheckmarkShape()
                        .stroke(Color.white, style: StrokeStyle(lineWidth: 2.2, lineCap: .round, lineJoin: .round))
                        .frame(width: 12, height: 12)
                } else {
                    Text("\(stepNumber)")
                        .font(.system(size: 12, weight: .bold).monospacedDigit())
                        .foregroundColor(isHighlighted ? .white : WarmTheme.inkPrimary)
                }
            }
            .padding(.top, 1)

            VStack(alignment: .leading, spacing: 4) {
                Text(title)
                    .font(.system(size: 13.5, weight: .bold))
                    .foregroundColor(WarmTheme.inkPrimary)
                    .fixedSize(horizontal: false, vertical: true)

                Text(description)
                    .font(.system(size: 12.5))
                    .foregroundColor(WarmTheme.inkSecondary)
                    .lineSpacing(2)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, minHeight: 108, alignment: .topLeading)
        .background(
            RoundedRectangle(cornerRadius: WarmTheme.cardRadius, style: .continuous)
                .fill(isHighlighted ? WarmTheme.rowSelected : WarmTheme.windowBackground)
        )
        .overlay(
            RoundedRectangle(cornerRadius: WarmTheme.cardRadius, style: .continuous)
                .stroke(isHighlighted ? WarmTheme.rowSelectedBorder : WarmTheme.border, lineWidth: 1)
        )
    }
}
