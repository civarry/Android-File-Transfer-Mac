import AppKit
import Quartz
import SwiftUI

struct FilePreviewModal: View {
    @ObservedObject var adbManager: ADBManager
    let device: Device
    let previewableFiles: [FileItem]
    @Binding var currentItem: FileItem?
    let onSaveToMac: (FileItem) -> Void
    let onConfirmDelete: (FileItem) -> Void

    @Environment(\.dismiss) private var dismiss
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var localURL: URL?
    @State private var loadedImage: NSImage?
    @State private var fallbackThumbnail: NSImage?
    @State private var isLoading: Bool = false
    @State private var errorMessage: String?
    @State private var zoomScale: CGFloat = 1.0
    @State private var keyMonitor: Any?
    @State private var isConfirmingDelete: Bool = false

    private var activeItem: FileItem? {
        currentItem
    }

    private var currentIndex: Int? {
        guard let item = activeItem else { return nil }
        return previewableFiles.firstIndex(where: { $0.path == item.path })
    }

    private var canGoPrevious: Bool {
        guard let idx = currentIndex else { return false }
        return idx > 0
    }

    private var canGoNext: Bool {
        guard let idx = currentIndex else { return false }
        return idx < previewableFiles.count - 1
    }

    var body: some View {
        VStack(spacing: 0) {
            topBar
            Rectangle().fill(WarmTheme.border).frame(height: 1)
            previewStage
            Rectangle().fill(WarmTheme.border).frame(height: 1)
            bottomBar
        }
        .frame(minWidth: 740, idealWidth: 820, minHeight: 540, idealHeight: 620)
        .background(WarmTheme.windowBackground)
        .task(id: activeItem?.path ?? "") {
            await loadActiveItem()
        }
        .onAppear {
            installKeyMonitor()
        }
        .onDisappear {
            removeKeyMonitor()
        }
        .alert(
            "Delete \"\(activeItem?.name ?? "this file")\" from \(device.displayName)?",
            isPresented: $isConfirmingDelete
        ) {
            Button("Cancel", role: .cancel) {}
            Button("Delete from Phone", role: .destructive) {
                guard let target = activeItem else { return }
                advanceOrCloseAfterDeleting(target)
                onConfirmDelete(target)
            }
        } message: {
            Text("This file will be permanently deleted from your phone. Deleted phone items do not go to Mac Trash and cannot be undone.")
        }
    }

    // MARK: - Top Bar

    private var topBar: some View {
        HStack(spacing: 12) {
            if let item = activeItem {
                VStack(alignment: .leading, spacing: 2) {
                    Text(item.name)
                        .font(.system(size: 15.5, weight: .bold))
                        .foregroundColor(WarmTheme.inkPrimary)
                        .lineLimit(1)
                        .truncationMode(.middle)

                    HStack(spacing: 6) {
                        Text(item.humanSubtitle)
                        if let idx = currentIndex, previewableFiles.count > 1 {
                            Text("·")
                            Text("\(idx + 1) of \(previewableFiles.count)")
                        }
                    }
                    .font(.system(size: 12).monospacedDigit())
                    .foregroundColor(WarmTheme.inkSecondary)
                }
            }

            Spacer(minLength: 10)

            if previewableFiles.count > 1 {
                HStack(spacing: 4) {
                    Button(action: showPrevious) {
                        Image(systemName: "chevron.left")
                            .font(.system(size: 12, weight: .bold))
                            .foregroundColor(canGoPrevious ? WarmTheme.inkPrimary : WarmTheme.inkTertiary)
                            .frame(width: 30, height: 30)
                            .background(
                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                    .fill(WarmTheme.windowBackground)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                    .stroke(WarmTheme.borderStrong, lineWidth: 1)
                            )
                    }
                    .buttonStyle(.plain)
                    .disabled(!canGoPrevious)
                    .help("Previous File (Left Arrow)")

                    Button(action: showNext) {
                        Image(systemName: "chevron.right")
                            .font(.system(size: 12, weight: .bold))
                            .foregroundColor(canGoNext ? WarmTheme.inkPrimary : WarmTheme.inkTertiary)
                            .frame(width: 30, height: 30)
                            .background(
                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                    .fill(WarmTheme.windowBackground)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                    .stroke(WarmTheme.borderStrong, lineWidth: 1)
                            )
                    }
                    .buttonStyle(.plain)
                    .disabled(!canGoNext)
                    .help("Next File (Right Arrow)")
                }
            }

            if activeItem?.isImageFile == true, loadedImage != nil {
                HStack(spacing: 4) {
                    Button {
                        withAnimation(reduceMotion ? nil : .easeOut(duration: 0.16)) {
                            zoomScale = max(1.0, zoomScale - 0.5)
                        }
                    } label: {
                        Image(systemName: "minus.magnifyingglass")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundColor(zoomScale > 1.0 ? WarmTheme.inkPrimary : WarmTheme.inkTertiary)
                            .frame(width: 30, height: 30)
                            .background(
                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                    .fill(WarmTheme.windowBackground)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                    .stroke(WarmTheme.borderStrong, lineWidth: 1)
                            )
                    }
                    .buttonStyle(.plain)
                    .disabled(zoomScale <= 1.0)
                    .help("Zoom Out")

                    Button {
                        withAnimation(reduceMotion ? nil : .easeOut(duration: 0.16)) {
                            zoomScale = zoomScale > 1.0 ? 1.0 : 2.0
                        }
                    } label: {
                        Text(zoomScale > 1.0 ? "\(Int(zoomScale * 100))%" : "Fit")
                            .font(.system(size: 11.5, weight: .semibold).monospacedDigit())
                            .foregroundColor(WarmTheme.inkPrimary)
                            .frame(width: 46, height: 30)
                            .background(
                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                    .fill(WarmTheme.windowBackground)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                    .stroke(WarmTheme.borderStrong, lineWidth: 1)
                            )
                    }
                    .buttonStyle(.plain)
                    .help("Toggle Zoom")

                    Button {
                        withAnimation(reduceMotion ? nil : .easeOut(duration: 0.16)) {
                            zoomScale = min(3.0, zoomScale + 0.5)
                        }
                    } label: {
                        Image(systemName: "plus.magnifyingglass")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundColor(zoomScale < 3.0 ? WarmTheme.inkPrimary : WarmTheme.inkTertiary)
                            .frame(width: 30, height: 30)
                            .background(
                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                    .fill(WarmTheme.windowBackground)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                    .stroke(WarmTheme.borderStrong, lineWidth: 1)
                            )
                    }
                    .buttonStyle(.plain)
                    .disabled(zoomScale >= 3.0)
                    .help("Zoom In")
                }
            }

            Button("Done") {
                closePreview()
            }
            .buttonStyle(WarmSecondaryButtonStyle(height: 31, horizontalPadding: 13))
            .keyboardShortcut(.cancelAction)
        }
        .padding(.horizontal, WarmTheme.panePadding)
        .padding(.vertical, 13)
        .background(WarmTheme.cardBackground)
    }

    // MARK: - Preview Stage

    private var previewStage: some View {
        ZStack {
            Color(red: 0.08, green: 0.09, blue: 0.11)

            if let error = errorMessage {
                VStack(spacing: 12) {
                    Image(systemName: "exclamationmark.triangle")
                        .font(.system(size: 26))
                        .foregroundColor(WarmTheme.danger)
                    Text("Could not load preview")
                        .font(.system(size: 15, weight: .bold))
                        .foregroundColor(.white)
                    Text(error)
                        .font(.system(size: 12.5))
                        .foregroundColor(Color.white.opacity(0.75))
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 360)
                    Button("Try Again") {
                        Task { await loadActiveItem() }
                    }
                    .buttonStyle(WarmSecondaryButtonStyle(height: 32))
                }
                .padding(24)
            } else if let item = activeItem, item.isImageFile {
                imageViewer
            } else if let url = localURL {
                QuickLookPreviewContainer(url: url)
                    .id(url.path)
            } else if isLoading {
                loadingOverlay
            }

            if isLoading && (loadedImage == nil && localURL == nil) && errorMessage == nil {
                loadingOverlay
            }

            // Floating side navigation buttons on the preview stage
            if previewableFiles.count > 1 {
                HStack {
                    if canGoPrevious {
                        stageNavButton(systemName: "chevron.left", action: showPrevious)
                    } else {
                        Spacer().frame(width: 38)
                    }
                    Spacer()
                    if canGoNext {
                        stageNavButton(systemName: "chevron.right", action: showNext)
                    } else {
                        Spacer().frame(width: 38)
                    }
                }
                .padding(.horizontal, 14)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    @ViewBuilder
    private var imageViewer: some View {
        if let image = loadedImage {
            if zoomScale > 1.01 {
                ScrollView([.horizontal, .vertical]) {
                    Image(nsImage: image)
                        .resizable()
                        .aspectRatio(contentMode: .fit)
                        .frame(
                            width: min(image.size.width, 900) * zoomScale,
                            height: min(image.size.height, 640) * zoomScale
                        )
                        .padding(24)
                }
            } else {
                Image(nsImage: image)
                    .resizable()
                    .aspectRatio(contentMode: .fit)
                    .padding(.horizontal, 58)
                    .padding(.vertical, 20)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .onTapGesture(count: 2) {
                        withAnimation(reduceMotion ? nil : .easeOut(duration: 0.16)) {
                            zoomScale = 2.0
                        }
                    }
            }
        } else {
            ZStack {
                if let thumb = fallbackThumbnail {
                    Image(nsImage: thumb)
                        .resizable()
                        .aspectRatio(contentMode: .fit)
                        .padding(16)
                        .blur(radius: 3)
                        .opacity(0.65)
                }
                loadingOverlay
            }
        }
    }

    private var loadingOverlay: some View {
        VStack(spacing: 10) {
            Text("Loading full preview...")
                .font(.system(size: 13, weight: .semibold))
                .foregroundColor(.white)
            BoundedIndeterminateBar()
                .frame(width: 170)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 14)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(Color.black.opacity(0.68))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(Color.white.opacity(0.14), lineWidth: 1)
        )
    }

    private func stageNavButton(systemName: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: systemName)
                .font(.system(size: 15, weight: .bold))
                .foregroundColor(.white)
                .frame(width: 36, height: 36)
                .background(Circle().fill(Color.black.opacity(0.50)))
                .overlay(Circle().stroke(Color.white.opacity(0.20), lineWidth: 1))
        }
        .buttonStyle(.plain)
    }

    // MARK: - Bottom Action Bar

    private var bottomBar: some View {
        HStack(spacing: 10) {
            if let url = localURL {
                Button {
                    NSWorkspace.shared.open(url)
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "arrow.up.forward.app")
                            .font(.system(size: 12, weight: .semibold))
                        Text(externalOpenTitle)
                    }
                }
                .buttonStyle(WarmSecondaryButtonStyle(height: 33, horizontalPadding: 12))
            }

            if activeItem != nil {
                Button {
                    isConfirmingDelete = true
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "trash")
                            .font(.system(size: 12, weight: .semibold))
                        Text("Delete")
                    }
                    .foregroundColor(WarmTheme.danger)
                }
                .buttonStyle(WarmSecondaryButtonStyle(height: 33, horizontalPadding: 12))
            }

            Spacer()

            if let item = activeItem {
                Button {
                    onSaveToMac(item)
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "arrow.down.circle.fill")
                            .font(.system(size: 12.5, weight: .semibold))
                        Text("Save to Mac")
                    }
                }
                .buttonStyle(WarmPrimaryButtonStyle(height: 33, horizontalPadding: 14))
            }
        }
        .padding(.horizontal, WarmTheme.panePadding)
        .padding(.vertical, 13)
        .background(WarmTheme.cardBackground)
    }

    private var externalOpenTitle: String {
        guard let item = activeItem else { return "Open in Mac App" }
        switch item.badgeKind {
        case .photo, .pdf: return "Open in Preview"
        case .video, .audio: return "Open in QuickTime"
        default: return "Open in Mac App"
        }
    }

    // MARK: - Loading & Navigation

    private func loadActiveItem() async {
        guard let item = activeItem else { return }
        zoomScale = 1.0
        errorMessage = nil
        loadedImage = nil
        localURL = nil
        fallbackThumbnail = ThumbnailLoader.shared.cachedImage(deviceId: device.id, item: item)

        let targetPath = item.path

        if let cached = PreviewFileCache.cachedLocalURL(deviceId: device.id, item: item) {
            applyLoadedFile(url: cached, for: item)
            return
        }

        isLoading = true
        let destURL = PreviewFileCache.destinationURL(deviceId: device.id, item: item)
        do {
            try await adbManager.pullFile(
                deviceId: device.id,
                androidPath: item.path,
                localPath: destURL.path
            )
            guard activeItem?.path == targetPath else { return }
            applyLoadedFile(url: destURL, for: item)
            isLoading = false
        } catch {
            guard activeItem?.path == targetPath else { return }
            isLoading = false
            errorMessage = error.localizedDescription
        }
    }

    private func applyLoadedFile(url: URL, for item: FileItem) {
        localURL = url
        if item.isImageFile {
            if let img = NSImage(contentsOf: url) {
                loadedImage = img
            }
        }
    }

    private func showPrevious() {
        guard let idx = currentIndex, idx > 0 else { return }
        currentItem = previewableFiles[idx - 1]
    }

    private func showNext() {
        guard let idx = currentIndex, idx < previewableFiles.count - 1 else { return }
        currentItem = previewableFiles[idx + 1]
    }

    private func closePreview() {
        currentItem = nil
        dismiss()
    }

    private func advanceOrCloseAfterDeleting(_ deleted: FileItem) {
        guard let idx = previewableFiles.firstIndex(where: { $0.path == deleted.path }) else {
            closePreview()
            return
        }
        if idx + 1 < previewableFiles.count {
            currentItem = previewableFiles[idx + 1]
        } else if idx > 0 {
            currentItem = previewableFiles[idx - 1]
        } else {
            closePreview()
        }
    }

    private func installKeyMonitor() {
        removeKeyMonitor()
        keyMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { event in
            if isConfirmingDelete || NSApp.keyWindow?.firstResponder is NSTextView {
                return event
            }
            switch event.keyCode {
            case 123: // Left Arrow
                showPrevious()
                return nil
            case 124: // Right Arrow
                showNext()
                return nil
            case 49, 53: // Spacebar or Escape
                closePreview()
                return nil
            default:
                return event
            }
        }
    }

    private func removeKeyMonitor() {
        if let monitor = keyMonitor {
            NSEvent.removeMonitor(monitor)
            keyMonitor = nil
        }
    }
}

/// Native macOS Quick Look preview embedded cleanly inside SwiftUI for video, audio, PDF, and documents.
private struct QuickLookPreviewContainer: NSViewRepresentable {
    let url: URL

    func makeNSView(context: Context) -> QLPreviewView {
        let view = QLPreviewView(frame: .zero, style: .normal) ?? QLPreviewView()
        view.autostarts = true
        view.previewItem = url as NSURL
        return view
    }

    func updateNSView(_ nsView: QLPreviewView, context: Context) {
        if (nsView.previewItem as? URL) != url {
            nsView.previewItem = url as NSURL
        }
    }

    static func dismantleNSView(_ nsView: QLPreviewView, coordinator: ()) {
        nsView.close()
    }
}
