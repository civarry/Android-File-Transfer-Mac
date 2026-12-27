import AppKit
import SwiftUI
import UniformTypeIdentifiers

struct AppManagerSheet: View {
    @ObservedObject var adbManager: ADBManager
    let device: Device

    @Environment(\.dismiss) private var dismiss
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var packages: [AppPackage] = []
    @State private var searchQuery: String = ""
    @State private var isLoading: Bool = false
    @State private var isWorking: Bool = false
    @State private var statusBanner: AppBannerState?
    @State private var errorMessage: String?
    @State private var pendingInstallURL: URL?
    @State private var isInstallConfirmPresented: Bool = false

    enum AppBannerState: Equatable {
        case working(String)
        case success(String, [URL])
        case error(String)
    }

    private var filteredPackages: [AppPackage] {
        let query = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return packages }
        return packages.filter {
            $0.friendlyName.localizedCaseInsensitiveContains(query)
                || $0.packageName.localizedCaseInsensitiveContains(query)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            header
            Rectangle().fill(WarmTheme.border).frame(height: 1)
            searchBar
            Rectangle().fill(WarmTheme.border).frame(height: 1)

            if let banner = statusBanner {
                bannerView(banner)
                    .padding(.horizontal, WarmTheme.panePadding)
                    .padding(.top, 12)
                    .transition(.opacity.combined(with: .move(edge: .top)))
            }

            contentList
        }
        .frame(width: 600, height: 540)
        .background(WarmTheme.windowBackground)
        .task {
            await loadPackages()
        }
        .alert(
            "Install \"\(pendingInstallURL?.lastPathComponent ?? "APK")\" on \(device.displayName)?",
            isPresented: $isInstallConfirmPresented
        ) {
            Button("Cancel", role: .cancel) {
                pendingInstallURL = nil
            }
            Button("Install on Phone") {
                if let url = pendingInstallURL {
                    pendingInstallURL = nil
                    Task { await installAPK(url: url) }
                }
            }
        } message: {
            Text("Only install APK files from sources you trust. If this app is already on your phone, installing will update or replace it.")
        }
    }

    private var header: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Apps & APK Tools")
                    .font(.system(size: 17, weight: .bold))
                    .foregroundColor(WarmTheme.inkPrimary)

                Text("Installed apps on \(device.displayName)")
                    .font(.system(size: 12.5))
                    .foregroundColor(WarmTheme.inkSecondary)
            }

            Spacer()

            Button {
                promptInstallAPK()
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "plus.app")
                        .font(.system(size: 12.5, weight: .semibold))
                    Text("Install APK from Mac...")
                }
            }
            .buttonStyle(WarmPrimaryButtonStyle(height: 33, horizontalPadding: 13))
            .disabled(isWorking)

            Button("Done") {
                dismiss()
            }
            .buttonStyle(WarmSecondaryButtonStyle(height: 33, horizontalPadding: 13))
            .keyboardShortcut(.cancelAction)
        }
        .padding(.horizontal, WarmTheme.panePadding)
        .padding(.vertical, 14)
        .background(WarmTheme.cardBackground)
    }

    private var searchBar: some View {
        HStack(spacing: 10) {
            HStack(spacing: 7) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 12.5))
                    .foregroundColor(WarmTheme.inkTertiary)

                TextField("Search installed apps...", text: $searchQuery)
                    .textFieldStyle(.plain)
                    .font(.system(size: 13))
                    .foregroundColor(WarmTheme.inkPrimary)

                if !searchQuery.isEmpty {
                    Button {
                        searchQuery = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 13))
                            .foregroundColor(WarmTheme.inkTertiary)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 10)
            .frame(height: 31)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(WarmTheme.cardBackground)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .stroke(WarmTheme.border, lineWidth: 1)
            )

            Text("\(filteredPackages.count) apps")
                .font(.system(size: 12, weight: .medium).monospacedDigit())
                .foregroundColor(WarmTheme.inkSecondary)
                .contentTransition(.numericText())

            Button {
                Task { await loadPackages() }
            } label: {
                Image(systemName: "arrow.clockwise")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(WarmTheme.inkSecondary)
                    .frame(width: 30, height: 30)
                    .background(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .fill(WarmTheme.cardBackground)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .stroke(WarmTheme.border, lineWidth: 1)
                    )
            }
            .buttonStyle(.plain)
            .disabled(isLoading)
            .help("Refresh app list")
        }
        .padding(.horizontal, WarmTheme.panePadding)
        .padding(.vertical, 10)
    }

    @ViewBuilder
    private var contentList: some View {
        if isLoading && packages.isEmpty {
            VStack(spacing: 12) {
                ProgressView()
                Text("Loading installed apps...")
                    .font(.system(size: 13))
                    .foregroundColor(WarmTheme.inkSecondary)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if let error = errorMessage {
            VStack(spacing: 12) {
                Text(error)
                    .font(.system(size: 13))
                    .foregroundColor(WarmTheme.danger)
                    .multilineTextAlignment(.center)
                Button("Try Again") {
                    Task { await loadPackages() }
                }
                .buttonStyle(WarmSecondaryButtonStyle())
            }
            .padding(24)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if filteredPackages.isEmpty {
            VStack(spacing: 8) {
                Text(searchQuery.isEmpty ? "No user-installed apps found" : "No apps match \"\(searchQuery)\"")
                    .font(.system(size: 14.5, weight: .semibold))
                    .foregroundColor(WarmTheme.inkPrimary)
                if !searchQuery.isEmpty {
                    Button("Clear Search") { searchQuery = "" }
                        .buttonStyle(WarmSecondaryButtonStyle(height: 30))
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            ScrollView {
                LazyVStack(spacing: 6) {
                    ForEach(filteredPackages) { pkg in
                        AppPackageRow(
                            package: pkg,
                            isDisabled: isWorking,
                            onSaveAPK: {
                                promptSaveAPK(package: pkg)
                            }
                        )
                    }
                }
                .padding(.horizontal, WarmTheme.panePadding)
                .padding(.vertical, 14)
            }
        }
    }

    private func bannerView(_ banner: AppBannerState) -> some View {
        HStack(spacing: 10) {
            switch banner {
            case .working(let message):
                ProgressView()
                    .controlSize(.small)
                Text(message)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundColor(WarmTheme.inkPrimary)
                Spacer()
            case .success(let message, let urls):
                AnimatedSuccessCheckCircle(size: 26)
                Text(message)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundColor(WarmTheme.inkPrimary)
                    .lineLimit(1)
                Spacer()
                if !urls.isEmpty {
                    Button("Show in Finder") {
                        NSWorkspace.shared.activateFileViewerSelecting(urls)
                    }
                    .buttonStyle(WarmSecondaryButtonStyle(height: 28, horizontalPadding: 10))
                }
                Button {
                    statusBanner = nil
                } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 10, weight: .bold))
                        .foregroundColor(WarmTheme.inkTertiary)
                }
                .buttonStyle(.plain)
            case .error(let message):
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundColor(WarmTheme.danger)
                Text(message)
                    .font(.system(size: 12.5))
                    .foregroundColor(WarmTheme.inkPrimary)
                    .lineLimit(2)
                Spacer()
                Button {
                    statusBanner = nil
                } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 10, weight: .bold))
                        .foregroundColor(WarmTheme.inkTertiary)
                }
                .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(WarmTheme.cardBackground)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .stroke(WarmTheme.borderStrong, lineWidth: 1)
        )
    }

    // MARK: - Actions

    private func loadPackages() async {
        isLoading = true
        errorMessage = nil
        do {
            packages = try await adbManager.listInstalledPackages(deviceId: device.id)
            isLoading = false
        } catch {
            errorMessage = error.localizedDescription
            isLoading = false
        }
    }

    private func promptInstallAPK() {
        let panel = NSOpenPanel()
        panel.title = "Choose an APK to install on \(device.displayName)"
        panel.prompt = "Install APK"
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.canChooseFiles = true
        if let apkType = UTType(filenameExtension: "apk") {
            panel.allowedContentTypes = [apkType]
        }

        if panel.runModal() == .OK, let url = panel.url {
            pendingInstallURL = url
            isInstallConfirmPresented = true
        }
    }

    private func installAPK(url: URL) async {
        isWorking = true
        statusBanner = .working("Installing \(url.lastPathComponent) onto \(device.displayName)...")
        do {
            try await adbManager.installAPK(deviceId: device.id, localPath: url.path)
            await loadPackages()
            statusBanner = .success("Installed \(url.lastPathComponent)", [])
        } catch {
            statusBanner = .error("Could not install APK: \(error.localizedDescription)")
        }
        isWorking = false
    }

    private func promptSaveAPK(package: AppPackage) {
        let panel = NSSavePanel()
        panel.title = "Save APK to Mac"
        panel.prompt = "Save APK"
        panel.nameFieldStringValue = "\(package.packageName).apk"

        if panel.runModal() == .OK, let url = panel.url {
            Task { await saveAPK(package: package, localURL: url) }
        }
    }

    private func saveAPK(package: AppPackage, localURL: URL) async {
        isWorking = true
        statusBanner = .working("Saving \(package.friendlyName) APK to your Mac...")
        do {
            let apkPaths = try await adbManager.getAPKPaths(deviceId: device.id, packageName: package.packageName)
            var savedURLs: [URL] = []

            if apkPaths.count == 1, let singlePath = apkPaths.first {
                try await adbManager.pullFile(
                    deviceId: device.id,
                    androidPath: singlePath,
                    localPath: localURL.path
                )
                savedURLs.append(localURL)
            } else {
                let destinationFolder = localURL.deletingPathExtension()
                try FileManager.default.createDirectory(at: destinationFolder, withIntermediateDirectories: true)
                for remotePath in apkPaths {
                    let filename = URL(fileURLWithPath: remotePath).lastPathComponent
                    let dest = destinationFolder.appendingPathComponent(filename)
                    try await adbManager.pullFile(
                        deviceId: device.id,
                        androidPath: remotePath,
                        localPath: dest.path
                    )
                }
                savedURLs.append(destinationFolder)
            }
            statusBanner = .success("Saved \(package.friendlyName) APK", savedURLs)
        } catch {
            statusBanner = .error("Could not save APK: \(error.localizedDescription)")
        }
        isWorking = false
    }
}

private struct AppPackageRow: View {
    let package: AppPackage
    let isDisabled: Bool
    let onSaveAPK: () -> Void

    @State private var isHovered = false

    var body: some View {
        HStack(spacing: 11) {
            ZStack {
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(WarmTheme.tealSoft)
                Image(systemName: package.isWebShortcut ? "globe" : "shippingbox.fill")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundColor(WarmTheme.teal)
            }
            .frame(width: 34, height: 34)

            VStack(alignment: .leading, spacing: 2) {
                Text(package.friendlyName)
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundColor(WarmTheme.inkPrimary)
                    .lineLimit(1)

                Text(package.packageName)
                    .font(.system(size: 11.5))
                    .foregroundColor(WarmTheme.inkSecondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }

            Spacer(minLength: 8)

            Button("Save APK to Mac", action: onSaveAPK)
                .buttonStyle(WarmRowActionButtonStyle())
                .disabled(isDisabled)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(
            RoundedRectangle(cornerRadius: WarmTheme.rowRadius, style: .continuous)
                .fill(isHovered ? WarmTheme.cardHover : WarmTheme.cardBackground)
        )
        .overlay(
            RoundedRectangle(cornerRadius: WarmTheme.rowRadius, style: .continuous)
                .stroke(WarmTheme.border, lineWidth: 1)
        )
        .onHover { isHovered = $0 }
    }
}
