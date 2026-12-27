import AppKit
import SwiftUI
import UniformTypeIdentifiers

enum TransferToastState: Equatable {
    case working(title: String, detail: String?)
    case success(title: String, detail: String?, savedURLs: [URL])
    case error(title: String, detail: String)
}

struct FileBrowserView: View {
    @ObservedObject var adbManager: ADBManager
    let device: Device
    @Binding var currentPath: String
    let cameraBasePath: String
    @Binding var showHiddenFiles: Bool
    @Binding var triggerNewFolder: Bool
    @Binding var triggerSendToPhone: Bool
    @Binding var triggerRefresh: Bool
    @Binding var triggerGoToPath: Bool
    @Binding var triggerSelectAll: Bool
    @Binding var triggerDeselectAll: Bool

    @State private var rawFiles: [FileItem] = []
    @State private var isLoading: Bool = false
    @State private var showSkeleton: Bool = false
    @State private var loadError: String?
    @State private var searchQuery: String = ""
    @State private var sortOrder: FileSortOrder = .newestFirst
    @State private var viewMode: FileViewMode = .grid
    @State private var userViewModeOverrides: [String: FileViewMode] = [:]
    @State private var selectedPaths: Set<String> = []
    @State private var lastTappedPath: String?
    @State private var lastTapTime: Date = .distantPast
    @State private var lastFocusedPath: String?
    @State private var isDropTargeted: Bool = false
    @State private var toastState: TransferToastState?
    @State private var toastDismissTask: Task<Void, Never>?

    // Sheets, modal, and alerts
    @State private var previewingItem: FileItem?
    @State private var isNewFolderSheetPresented = false
    @State private var isGoToPathSheetPresented = false
    @State private var pendingDeleteItems: [FileItem] = []
    @State private var isDeleteAlertPresented = false
    @State private var pendingSendURLs: [URL] = []
    @State private var conflictingSendNames: [String] = []
    @State private var isSendConflictAlertPresented = false
    @State private var didApplyLaunchPreviewActions = false
    @State private var keyMonitor: Any?

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    private let launchOptions = LaunchOptions.current

    private var activePlace: PhonePlace? {
        PhonePlace.matching(path: currentPath, cameraBasePath: cameraBasePath)
    }

    private var viewModeBucketKey: String {
        activePlace?.rawValue ?? "custom"
    }

    private var breadcrumbs: [BreadcrumbSegment] {
        BreadcrumbSegment.build(for: currentPath, cameraBasePath: cameraBasePath)
    }

    private var canNavigateBack: Bool {
        breadcrumbs.count > 1 || (PhonePlace.normalizePath(currentPath) != "/storage/emulated/0" && activePlace == nil)
    }

    private var visibleFiles: [FileItem] {
        var list = rawFiles
        if !showHiddenFiles {
            list = list.filter { !$0.isHidden }
        }
        let query = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        if !query.isEmpty {
            list = list.filter { $0.name.localizedCaseInsensitiveContains(query) }
        }

        return list.sorted { lhs, rhs in
            if lhs.isDirectory != rhs.isDirectory {
                return lhs.isDirectory && !rhs.isDirectory
            }
            switch sortOrder {
            case .newestFirst:
                let d1 = lhs.modifiedDate ?? .distantPast
                let d2 = rhs.modifiedDate ?? .distantPast
                if d1 != d2 { return d1 > d2 }
                return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
            case .name:
                return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
            case .largest:
                if lhs.size != rhs.size { return lhs.size > rhs.size }
                return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
            }
        }
    }

    private var previewableFiles: [FileItem] {
        visibleFiles.filter { !$0.isDirectory }
    }

    private var selectedItems: [FileItem] {
        visibleFiles.filter { selectedPaths.contains($0.path) }
    }

    private var selectedFilesByteTotal: Int64 {
        selectedItems.reduce(0) { partial, item in
            partial + (item.isDirectory ? 0 : item.size)
        }
    }

    private var allVisibleSelected: Bool {
        !visibleFiles.isEmpty && visibleFiles.allSatisfy { selectedPaths.contains($0.path) }
    }

    var body: some View {
        ZStack(alignment: .bottom) {
            VStack(spacing: 0) {
                headerToolbar
                Rectangle().fill(WarmTheme.border).frame(height: 1)
                filterBar
                Rectangle().fill(WarmTheme.border).frame(height: 1)
                fileStage
            }
            .background(WarmTheme.windowBackground)

            // Bottom floating stack: toast + selection bar
            VStack(spacing: 10) {
                if let toast = toastState {
                    TransferToastBanner(
                        state: toast,
                        onShowInFinder: { urls in
                            if !urls.isEmpty {
                                NSWorkspace.shared.activateFileViewerSelecting(urls)
                            }
                        },
                        onDismiss: {
                            dismissToast()
                        }
                    )
                    .transition(
                        reduceMotion
                            ? .opacity
                            : .asymmetric(
                                insertion: .move(edge: .bottom).combined(with: .opacity).combined(with: .scale(scale: 0.97)),
                                removal: .move(edge: .bottom).combined(with: .opacity)
                            )
                    )
                }

                if !selectedItems.isEmpty {
                    selectionBar
                        .transition(
                            reduceMotion
                                ? .opacity
                                : .asymmetric(
                                    insertion: .move(edge: .bottom).combined(with: .opacity),
                                    removal: .move(edge: .bottom).combined(with: .opacity)
                                )
                        )
                }
            }
            .padding(.horizontal, WarmTheme.panePadding)
            .padding(.bottom, 16)
            .animation(
                reduceMotion ? .easeOut(duration: 0.12) : .spring(response: 0.24, dampingFraction: 0.84),
                value: selectedItems.count
            )
            .animation(
                reduceMotion ? .easeOut(duration: 0.12) : .spring(response: 0.24, dampingFraction: 0.84),
                value: toastState
            )

            if isDropTargeted {
                dropOverlay
                    .transition(.opacity)
            }
        }
        .onDrop(of: [.fileURL], isTargeted: $isDropTargeted) { providers in
            handleDroppedProviders(providers)
        }
        .onAppear {
            applyDefaultViewModeForCurrentFolder()
            installKeyboardMonitor()
        }
        .onDisappear {
            removeKeyboardMonitor()
        }
        .task(id: "\(device.id)::\(currentPath)") {
            rawFiles = []
            selectedPaths.removeAll()
            lastFocusedPath = nil
            searchQuery = ""
            applyDefaultViewModeForCurrentFolder()
            await loadDirectory()
        }
        .onChange(of: triggerNewFolder) { flag in
            if flag {
                triggerNewFolder = false
                isNewFolderSheetPresented = true
            }
        }
        .onChange(of: triggerSendToPhone) { flag in
            if flag {
                triggerSendToPhone = false
                promptSendToPhone()
            }
        }
        .onChange(of: triggerRefresh) { flag in
            if flag {
                triggerRefresh = false
                Task { await loadDirectory() }
            }
        }
        .onChange(of: triggerGoToPath) { flag in
            if flag {
                triggerGoToPath = false
                isGoToPathSheetPresented = true
            }
        }
        .onChange(of: triggerSelectAll) { flag in
            if flag {
                triggerSelectAll = false
                selectAllVisible()
            }
        }
        .onChange(of: triggerDeselectAll) { flag in
            if flag {
                triggerDeselectAll = false
                selectedPaths.removeAll()
            }
        }
        .sheet(item: $previewingItem) { _ in
            FilePreviewModal(
                adbManager: adbManager,
                device: device,
                previewableFiles: previewableFiles,
                currentItem: $previewingItem,
                onSaveToMac: { item in
                    Task { await saveItemsToDownloads([item]) }
                },
                onConfirmDelete: { item in
                    Task { await deleteItems([item]) }
                }
            )
        }
        .sheet(isPresented: $isNewFolderSheetPresented) {
            NewFolderSheet(parentTitle: breadcrumbs.last?.title ?? "this folder") { folderName in
                Task { await createNewFolder(named: folderName) }
            }
        }
        .sheet(isPresented: $isGoToPathSheetPresented) {
            GoToPathSheet(initialPath: currentPath) { newPath in
                currentPath = PhonePlace.normalizePath(newPath)
            }
        }
        .alert(deleteAlertTitle, isPresented: $isDeleteAlertPresented) {
            Button("Cancel", role: .cancel) {
                pendingDeleteItems = []
            }
            Button(deleteConfirmButtonTitle, role: .destructive) {
                let itemsToRemove = pendingDeleteItems
                pendingDeleteItems = []
                Task { await deleteItems(itemsToRemove) }
            }
        } message: {
            Text(deleteAlertMessage)
        }
        .alert(sendConflictAlertTitle, isPresented: $isSendConflictAlertPresented) {
            Button("Keep Both") {
                let urls = pendingSendURLs
                pendingSendURLs = []
                conflictingSendNames = []
                Task { await sendLocalURLsToPhone(urls, conflictResolution: .keepBoth) }
            }
            Button("Replace on Phone", role: .destructive) {
                let urls = pendingSendURLs
                pendingSendURLs = []
                conflictingSendNames = []
                Task { await sendLocalURLsToPhone(urls, conflictResolution: .replaceExisting) }
            }
            Button("Cancel", role: .cancel) {
                pendingSendURLs = []
                conflictingSendNames = []
            }
        } message: {
            Text(sendConflictAlertMessage)
        }
    }

    // MARK: - Header Toolbar

    private var headerToolbar: some View {
        ZStack {
            WindowDragRegion()

            HStack(spacing: 10) {
                if canNavigateBack {
                    Button(action: navigateBack) {
                        Image(systemName: "chevron.left")
                            .font(.system(size: 13, weight: .bold))
                            .foregroundColor(WarmTheme.inkPrimary)
                            .frame(width: 30, height: 30)
                            .background(
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .fill(WarmTheme.cardBackground)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .stroke(WarmTheme.borderStrong, lineWidth: 1)
                            )
                    }
                    .buttonStyle(.plain)
                    .help("Go Back")
                }

                breadcrumbTrail

                Spacer(minLength: 12)

                HStack(spacing: 8) {
                    Button {
                        isNewFolderSheetPresented = true
                    } label: {
                        Text("New Folder")
                    }
                    .buttonStyle(WarmSecondaryButtonStyle())

                    Button {
                        promptSendToPhone()
                    } label: {
                        HStack(spacing: 6) {
                            Image(systemName: "arrow.up")
                                .font(.system(size: 12, weight: .bold))
                            Text("Send to Phone")
                        }
                    }
                    .buttonStyle(WarmPrimaryButtonStyle())
                }
            }
            .padding(.horizontal, WarmTheme.panePadding)
            .padding(.vertical, 13)
        }
        .frame(height: 62)
        .frame(minWidth: 0, maxWidth: .infinity)
    }

    /// Deep folders used to squeeze every crumb down to one letter. Instead, fall back to
    /// shorter trails: full path, then first + "..." + last two, then just the current folder.
    private var breadcrumbTrail: some View {
        ViewThatFits(in: .horizontal) {
            breadcrumbRow(breadcrumbs)
            if breadcrumbs.count > 3 {
                breadcrumbRow([breadcrumbs[0]] + Array(breadcrumbs.suffix(2)), collapsedAfterFirst: true)
            }
            if breadcrumbs.count > 1 {
                breadcrumbRow([breadcrumbs[breadcrumbs.count - 2], breadcrumbs[breadcrumbs.count - 1]])
            }
            breadcrumbRow(Array(breadcrumbs.suffix(1)), allowTruncation: true)
        }
    }

    private func breadcrumbRow(
        _ segments: [BreadcrumbSegment],
        collapsedAfterFirst: Bool = false,
        allowTruncation: Bool = false
    ) -> some View {
        HStack(spacing: 6) {
            ForEach(Array(segments.enumerated()), id: \.element.id) { index, segment in
                let isLast = index == segments.count - 1
                if index > 0 {
                    breadcrumbChevron
                }
                if collapsedAfterFirst && index == 1 {
                    Text("...")
                        .font(.system(size: 15, weight: .medium))
                        .foregroundColor(WarmTheme.inkTertiary)
                        .fixedSize()
                    breadcrumbChevron
                }

                if isLast {
                    Text(segment.title)
                        .font(.system(size: 17, weight: .bold))
                        .foregroundColor(WarmTheme.inkPrimary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .fixedSize(horizontal: !allowTruncation, vertical: false)
                } else {
                    Button {
                        currentPath = segment.path
                    } label: {
                        Text(segment.title)
                            .font(.system(size: 15, weight: .medium))
                            .foregroundColor(WarmTheme.inkSecondary)
                            .lineLimit(1)
                            .fixedSize()
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    private var breadcrumbChevron: some View {
        Image(systemName: "chevron.right")
            .font(.system(size: 11, weight: .semibold))
            .foregroundColor(WarmTheme.inkTertiary)
    }

    // MARK: - Filter, Sort, Select All & View Switcher Bar

    private var filterBar: some View {
        HStack(spacing: 9) {
            // Search input pill
            HStack(spacing: 7) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundColor(WarmTheme.inkTertiary)

                TextField("Find photos or files...", text: $searchQuery)
                    .textFieldStyle(.plain)
                    .font(.system(size: 13))
                    .foregroundColor(WarmTheme.inkPrimary)

                if !searchQuery.isEmpty {
                    Button {
                        withAnimation(reduceMotion ? nil : .easeOut(duration: 0.13)) {
                            searchQuery = ""
                        }
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 13))
                            .foregroundColor(WarmTheme.inkTertiary)
                    }
                    .buttonStyle(.plain)
                    .transition(.scale(scale: 0.75).combined(with: .opacity))
                    .help("Clear search")
                }
            }
            .padding(.horizontal, 10)
            .frame(minWidth: 130, idealWidth: 190, maxWidth: 240)
            .frame(height: 30)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(WarmTheme.windowBackground)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .stroke(WarmTheme.border, lineWidth: 1)
            )

            // Sort menu
            Menu {
                ForEach(FileSortOrder.allCases) { order in
                    Button {
                        sortOrder = order
                    } label: {
                        HStack {
                            Text(order.rawValue)
                            if sortOrder == order {
                                Image(systemName: "checkmark")
                            }
                        }
                    }
                }
            } label: {
                Label(sortOrder.rawValue, systemImage: "arrow.up.arrow.down")
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundColor(WarmTheme.inkPrimary)
            }
            .menuStyle(.borderlessButton)
            .fixedSize()
            .padding(.horizontal, 10)
            .frame(height: 30)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(WarmTheme.windowBackground)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .stroke(WarmTheme.border, lineWidth: 1)
            )

            // Select All (N) toggle
            Button {
                toggleSelectAll()
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: allVisibleSelected ? "checkmark.square.fill" : "square")
                        .font(.system(size: 12.5))
                        .foregroundColor(allVisibleSelected ? WarmTheme.accent : WarmTheme.inkSecondary)
                    Text(allVisibleSelected ? "Deselect All" : "Select All (\(visibleFiles.count))")
                        .font(.system(size: 12.5, weight: .medium).monospacedDigit())
                        .foregroundColor(WarmTheme.inkPrimary)
                        .lineLimit(1)
                        .fixedSize()
                        .contentTransition(.numericText())
                }
                .padding(.horizontal, 10)
                .frame(height: 30)
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(allVisibleSelected ? WarmTheme.accentSoft : WarmTheme.windowBackground)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .stroke(allVisibleSelected ? WarmTheme.rowSelectedBorder : WarmTheme.border, lineWidth: 1)
                )
            }
            .buttonStyle(.plain)
            .fixedSize()
            .layoutPriority(2)
            .disabled(visibleFiles.isEmpty)
            .opacity(visibleFiles.isEmpty ? 0.5 : 1.0)
            .help("Select all items in this folder (Cmd+A)")

            Spacer(minLength: 8)

            viewModeSwitcher
                .fixedSize()
                .layoutPriority(2)
        }
        .padding(.horizontal, WarmTheme.panePadding)
        .padding(.vertical, 10)
        .frame(minWidth: 0, maxWidth: .infinity)
        .background(WarmTheme.cardBackground)
    }

    private var viewModeSwitcher: some View {
        HStack(spacing: 2) {
            viewModeButton(mode: .grid, icon: "square.grid.2x2", label: "Grid")
            viewModeButton(mode: .list, icon: "list.bullet", label: "List")
        }
        .padding(2)
        .frame(height: 30)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(WarmTheme.windowBackground)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .stroke(WarmTheme.border, lineWidth: 1)
        )
    }

    private func viewModeButton(mode: FileViewMode, icon: String, label: String) -> some View {
        let isActive = viewMode == mode
        return Button {
            withAnimation(reduceMotion ? nil : .easeOut(duration: 0.14)) {
                viewMode = mode
                userViewModeOverrides[viewModeBucketKey] = mode
            }
        } label: {
            HStack(spacing: 4) {
                Image(systemName: icon)
                    .font(.system(size: 11.5, weight: .semibold))
                Text(label)
                    .font(.system(size: 12, weight: isActive ? .semibold : .medium))
                    .lineLimit(1)
                    .fixedSize()
            }
            .foregroundColor(isActive ? WarmTheme.accent : WarmTheme.inkSecondary)
            .padding(.horizontal, 8)
            .frame(height: 24)
            .background(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .fill(isActive ? WarmTheme.accentSoft : Color.clear)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help("Switch to \(label) view")
    }

    // MARK: - Main File Stage

    private var fileStage: some View {
        Group {
            if isLoading && rawFiles.isEmpty {
                if showSkeleton {
                    skeletonStage
                } else {
                    Color.clear
                }
            } else if let error = loadError {
                errorState(error)
            } else if visibleFiles.isEmpty {
                emptyState
            } else if viewMode == .grid {
                gridStage
            } else {
                listStage
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var listStage: some View {
        ScrollView {
            LazyVStack(spacing: 8) {
                ForEach(visibleFiles) { item in
                    FileItemCardRow(
                        deviceId: device.id,
                        item: item,
                        isSelected: selectedPaths.contains(item.path),
                        onToggleCheckbox: {
                            toggleSelection(for: item)
                        },
                        onRowClick: {
                            handleItemTap(item)
                        },
                        onPreview: {
                            openPreview(for: item)
                        },
                        onPrimaryAction: {
                            if item.isDirectory {
                                currentPath = item.path
                            } else {
                                Task { await saveItemsToDownloads([item]) }
                            }
                        },
                        onSaveToDownloads: {
                            Task { await saveItemsToDownloads([item]) }
                        },
                        onSaveToCustomFolder: {
                            promptSaveToCustomFolder([item])
                        },
                        onDelete: {
                            requestDelete([item])
                        }
                    )
                }
            }
            .padding(.horizontal, WarmTheme.panePadding)
            .padding(.top, 14)
            .padding(.bottom, (!selectedItems.isEmpty || toastState != nil) ? 94 : 20)
        }
    }

    private var gridStage: some View {
        let columns = [GridItem(.adaptive(minimum: 158, maximum: 210), spacing: 14)]
        return ScrollView {
            LazyVGrid(columns: columns, spacing: 14) {
                ForEach(visibleFiles) { item in
                    FileItemGridCard(
                        deviceId: device.id,
                        item: item,
                        isSelected: selectedPaths.contains(item.path),
                        onToggleCheckbox: {
                            toggleSelection(for: item)
                        },
                        onCardClick: {
                            handleItemTap(item)
                        },
                        onPreview: {
                            openPreview(for: item)
                        },
                        onPrimaryAction: {
                            if item.isDirectory {
                                currentPath = item.path
                            } else {
                                Task { await saveItemsToDownloads([item]) }
                            }
                        },
                        onSaveToDownloads: {
                            Task { await saveItemsToDownloads([item]) }
                        },
                        onSaveToCustomFolder: {
                            promptSaveToCustomFolder([item])
                        },
                        onDelete: {
                            requestDelete([item])
                        }
                    )
                }
            }
            .padding(.horizontal, WarmTheme.panePadding)
            .padding(.top, 16)
            .padding(.bottom, (!selectedItems.isEmpty || toastState != nil) ? 96 : 20)
        }
    }

    private var skeletonStage: some View {
        Group {
            if viewMode == .grid {
                let columns = [GridItem(.adaptive(minimum: 158, maximum: 210), spacing: 14)]
                ScrollView {
                    LazyVGrid(columns: columns, spacing: 14) {
                        ForEach(0..<12, id: \.self) { _ in
                            VStack(alignment: .leading, spacing: 8) {
                                RoundedRectangle(cornerRadius: 8)
                                    .fill(WarmTheme.border.opacity(0.75))
                                    .frame(height: 126)
                                RoundedRectangle(cornerRadius: 4)
                                    .fill(WarmTheme.border.opacity(0.85))
                                    .frame(width: 120, height: 11)
                                RoundedRectangle(cornerRadius: 4)
                                    .fill(WarmTheme.border.opacity(0.55))
                                    .frame(width: 84, height: 9)
                            }
                            .padding(10)
                            .background(
                                RoundedRectangle(cornerRadius: WarmTheme.cardRadius, style: .continuous)
                                    .fill(WarmTheme.cardBackground)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: WarmTheme.cardRadius, style: .continuous)
                                    .stroke(WarmTheme.border, lineWidth: 1)
                            )
                        }
                    }
                    .padding(.horizontal, WarmTheme.panePadding)
                    .padding(.top, 16)
                }
            } else {
                ScrollView {
                    VStack(spacing: 8) {
                        ForEach(0..<7, id: \.self) { _ in
                            HStack(spacing: 12) {
                                RoundedRectangle(cornerRadius: 6)
                                    .fill(WarmTheme.border.opacity(0.7))
                                    .frame(width: 19, height: 19)
                                RoundedRectangle(cornerRadius: WarmTheme.badgeRadius)
                                    .fill(WarmTheme.border.opacity(0.8))
                                    .frame(width: 40, height: 40)
                                VStack(alignment: .leading, spacing: 6) {
                                    RoundedRectangle(cornerRadius: 4)
                                        .fill(WarmTheme.border.opacity(0.85))
                                        .frame(width: 210, height: 12)
                                    RoundedRectangle(cornerRadius: 4)
                                        .fill(WarmTheme.border.opacity(0.6))
                                        .frame(width: 130, height: 10)
                                }
                                Spacer()
                                RoundedRectangle(cornerRadius: 7)
                                    .fill(WarmTheme.border.opacity(0.65))
                                    .frame(width: 82, height: 28)
                            }
                            .padding(.horizontal, 14)
                            .frame(height: WarmTheme.rowHeight)
                            .background(
                                RoundedRectangle(cornerRadius: WarmTheme.rowRadius, style: .continuous)
                                    .fill(WarmTheme.cardBackground)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: WarmTheme.rowRadius, style: .continuous)
                                    .stroke(WarmTheme.border, lineWidth: 1)
                            )
                        }
                    }
                    .padding(.horizontal, WarmTheme.panePadding)
                    .padding(.top, 14)
                }
            }
        }
    }

    private var emptyState: some View {
        let isFiltered = !searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let folderEmptyTitle: String = {
            if breadcrumbs.count > 1, let currentName = breadcrumbs.last?.title {
                return "\"\(currentName)\" is empty"
            }
            return activePlace?.emptyTitle ?? "This folder is empty"
        }()
        return VStack(spacing: 14) {
            ZStack {
                Circle()
                    .fill(WarmTheme.accentSoft)
                    .frame(width: 54, height: 54)
                Image(systemName: isFiltered ? "magnifyingglass" : (breadcrumbs.count > 1 ? "folder" : (activePlace?.systemImage ?? "folder")))
                    .font(.system(size: 22, weight: .medium))
                    .foregroundColor(WarmTheme.accent)
            }

            VStack(spacing: 5) {
                Text(isFiltered ? "No matching files found" : folderEmptyTitle)
                    .font(.system(size: 16, weight: .bold))
                    .foregroundColor(WarmTheme.inkPrimary)

                Text(
                    isFiltered
                        ? "Try a shorter search term or clear your filter."
                        : (activePlace?.emptySubtitle ?? "Drag files here from your Mac, or click Send to Phone.")
                )
                .font(.system(size: 13))
                .foregroundColor(WarmTheme.inkSecondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 340)
            }

            if isFiltered {
                Button("Clear Search") {
                    searchQuery = ""
                }
                .buttonStyle(WarmSecondaryButtonStyle())
            } else {
                Button {
                    promptSendToPhone()
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "arrow.up")
                            .font(.system(size: 12, weight: .bold))
                        Text("Send to Phone")
                    }
                }
                .buttonStyle(WarmPrimaryButtonStyle())
            }
        }
        .padding(32)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func errorState(_ message: String) -> some View {
        VStack(spacing: 14) {
            ZStack {
                Circle()
                    .fill(WarmTheme.dangerSoft)
                    .frame(width: 52, height: 52)
                Image(systemName: "exclamationmark.triangle")
                    .font(.system(size: 22, weight: .medium))
                    .foregroundColor(WarmTheme.danger)
            }

            VStack(spacing: 4) {
                Text("Could not open this folder")
                    .font(.system(size: 16, weight: .bold))
                    .foregroundColor(WarmTheme.inkPrimary)
                Text(message)
                    .font(.system(size: 13))
                    .foregroundColor(WarmTheme.inkSecondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 380)
            }

            Button("Try Again") {
                Task { await loadDirectory() }
            }
            .buttonStyle(WarmSecondaryButtonStyle())
        }
        .padding(32)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    // MARK: - Selection Bar & Drop Overlay

    private var selectionBar: some View {
        let count = selectedItems.count
        let sizePart = selectedFilesByteTotal > 0 ? " (\(Self.formatBytes(selectedFilesByteTotal)))" : ""
        let saveLabel = count == 1 ? "Save to Mac" : "Save \(count) to Mac"
        let singlePreviewFile: FileItem? = (count == 1 && !selectedItems[0].isDirectory) ? selectedItems[0] : nil

        return SelectionActionBarView(
            count: count,
            totalCount: visibleFiles.count,
            sizeSuffix: sizePart,
            saveLabel: saveLabel,
            canPreview: singlePreviewFile != nil,
            onClear: {
                selectedPaths.removeAll()
            },
            onSelectAll: {
                selectAllVisible()
            },
            onPreview: {
                if let file = singlePreviewFile {
                    openPreview(for: file)
                }
            },
            onDelete: {
                requestDelete(selectedItems)
            },
            onSaveToDownloads: {
                let items = selectedItems
                Task { await saveItemsToDownloads(items) }
            },
            onSaveToCustomFolder: {
                promptSaveToCustomFolder(selectedItems)
            }
        )
    }

    private var dropOverlay: some View {
        ZStack {
            WarmTheme.accentSoft.opacity(0.88)
                .ignoresSafeArea()

            VStack(spacing: 10) {
                Image(systemName: "arrow.up.doc.fill")
                    .font(.system(size: 32, weight: .semibold))
                    .foregroundColor(WarmTheme.accent)

                Text("Drop to send to \(breadcrumbs.last?.title ?? "Phone")")
                    .font(.system(size: 17, weight: .bold))
                    .foregroundColor(WarmTheme.inkPrimary)

                Text("Files and folders will be copied onto \(device.displayName)")
                    .font(.system(size: 13))
                    .foregroundColor(WarmTheme.inkSecondary)
            }
            .padding(28)
            .background(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .fill(WarmTheme.cardBackground)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .strokeBorder(style: StrokeStyle(lineWidth: 2, dash: [7, 5]))
                    .foregroundColor(WarmTheme.accent)
            )
            .shadow(color: Color.black.opacity(0.12), radius: 20, x: 0, y: 8)
        }
        .padding(12)
        .allowsHitTesting(false)
    }

    // MARK: - Selection, Navigation & Keyboard

    private func applyDefaultViewModeForCurrentFolder() {
        if let forced = launchOptions.forcedViewMode {
            viewMode = forced
            return
        }
        if let override = userViewModeOverrides[viewModeBucketKey] {
            viewMode = override
            return
        }
        switch activePlace {
        case .cameraPhotos, .picturesScreenshots:
            viewMode = .grid
        default:
            viewMode = .list
        }
    }

    private func navigateBack() {
        if breadcrumbs.count > 1 {
            currentPath = breadcrumbs[breadcrumbs.count - 2].path
        } else {
            let normalized = PhonePlace.normalizePath(currentPath)
            let parent = (normalized as NSString).deletingLastPathComponent
            currentPath = parent.isEmpty ? "/" : parent
        }
    }

    private func handleItemTap(_ item: FileItem) {
        let now = Date()
        let isDoubleTap = (lastTappedPath == item.path) && (now.timeIntervalSince(lastTapTime) < 0.34)
        lastTappedPath = item.path
        lastTapTime = now
        lastFocusedPath = item.path

        if isDoubleTap {
            lastTappedPath = nil
            if item.isDirectory {
                currentPath = item.path
            } else {
                selectedPaths.insert(item.path)
                openPreview(for: item)
            }
        } else {
            toggleSelection(for: item)
        }
    }

    private func toggleSelection(for item: FileItem) {
        lastFocusedPath = item.path
        if selectedPaths.contains(item.path) {
            selectedPaths.remove(item.path)
        } else {
            selectedPaths.insert(item.path)
        }
    }

    private func selectAllVisible() {
        selectedPaths = Set(visibleFiles.map(\.path))
    }

    private func toggleSelectAll() {
        if allVisibleSelected {
            selectedPaths.removeAll()
        } else {
            selectAllVisible()
        }
    }

    private func openPreview(for item: FileItem) {
        guard !item.isDirectory else { return }
        lastFocusedPath = item.path
        previewingItem = item
    }

    private func installKeyboardMonitor() {
        removeKeyboardMonitor()
        keyMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { event in
            // Never hijack keystrokes while typing in search or sheets, or while preview modal has its own monitor.
            if NSApp.keyWindow?.firstResponder is NSTextView {
                return event
            }
            if previewingItem != nil
                || isNewFolderSheetPresented
                || isGoToPathSheetPresented
                || isDeleteAlertPresented
                || isSendConflictAlertPresented
                || NSApp.keyWindow?.attachedSheet != nil {
                return event
            }
            if !event.modifierFlags.intersection([.command, .control, .option]).isEmpty {
                return event
            }

            switch event.keyCode {
            case 49: // Spacebar Quick Preview
                if let target = selectedItems.first(where: { !$0.isDirectory }) {
                    openPreview(for: target)
                    return nil
                }
                if let focused = lastFocusedPath,
                   let match = previewableFiles.first(where: { $0.path == focused }) {
                    openPreview(for: match)
                    return nil
                }
                return event
            case 53: // Escape clears selection
                if !selectedPaths.isEmpty {
                    selectedPaths.removeAll()
                    return nil
                }
                return event
            default:
                return event
            }
        }
    }

    private func removeKeyboardMonitor() {
        if let monitor = keyMonitor {
            NSEvent.removeMonitor(monitor)
            keyMonitor = nil
        }
    }

    // MARK: - Directory Loading & File Transfers

    private func loadDirectory() async {
        isLoading = true
        showSkeleton = false
        loadError = nil
        let targetPath = currentPath
        let skeletonDelayTask = Task {
            try? await Task.sleep(nanoseconds: 120_000_000)
            if !Task.isCancelled && isLoading && rawFiles.isEmpty && currentPath == targetPath {
                showSkeleton = true
            }
        }
        defer { skeletonDelayTask.cancel() }

        let isStandardPlace = PhonePlace.allCases.contains {
            $0.primaryPath == PhonePlace.normalizePath(targetPath) || $0.fallbackPath == PhonePlace.normalizePath(targetPath)
        }

        do {
            let items = try await adbManager.listDirectory(
                deviceId: device.id,
                path: targetPath,
                treatMissingAsEmpty: isStandardPlace
            )
            guard currentPath == targetPath else { return }
            rawFiles = items
            let validPaths = Set(items.map(\.path))
            selectedPaths = selectedPaths.intersection(validPaths)
            isLoading = false
            showSkeleton = false

            if !didApplyLaunchPreviewActions {
                didApplyLaunchPreviewActions = true
                if launchOptions.selectFirstOnLaunch, let first = (previewableFiles.first ?? visibleFiles.first) {
                    selectedPaths = [first.path]
                }
                if launchOptions.openFirstPreviewOnLaunch, let firstFile = previewableFiles.first {
                    previewingItem = firstFile
                }
            }
        } catch {
            guard currentPath == targetPath else { return }
            loadError = error.localizedDescription
            isLoading = false
        }
    }

    private func promptSendToPhone() {
        let panel = NSOpenPanel()
        panel.title = "Send to \(device.displayName)"
        panel.prompt = "Send to Phone"
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = true

        if panel.runModal() == .OK, !panel.urls.isEmpty {
            let urls = panel.urls
            stageSendToPhone(urls)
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
                stageSendToPhone(urls)
            }
        }
        return true
    }

    private enum SendConflictResolution {
        case replaceExisting
        case keepBoth
    }

    private func stageSendToPhone(_ urls: [URL]) {
        let existingNames = Set(rawFiles.map(\.name))
        let conflicts = urls.map(\.lastPathComponent).filter { existingNames.contains($0) }
        if conflicts.isEmpty {
            Task { await sendLocalURLsToPhone(urls, conflictResolution: .replaceExisting) }
        } else {
            pendingSendURLs = urls
            conflictingSendNames = conflicts
            isSendConflictAlertPresented = true
        }
    }

    private var sendConflictAlertTitle: String {
        if conflictingSendNames.count == 1, let first = conflictingSendNames.first {
            return "\"\(first)\" already exists in this folder"
        }
        return "\(conflictingSendNames.count) items already exist in this folder"
    }

    private var sendConflictAlertMessage: String {
        let folderName = breadcrumbs.last?.title ?? "this phone folder"
        if conflictingSendNames.count == 1, let first = conflictingSendNames.first {
            return "Choose Keep Both to save a numbered copy alongside \"\(first)\" in \(folderName), or Replace on Phone to overwrite it."
        }
        let sample = conflictingSendNames.prefix(2).joined(separator: ", ")
        return "Items including \(sample) already exist in \(folderName). Choose Keep Both to save numbered copies, or Replace on Phone to overwrite them."
    }

    private func sendLocalURLsToPhone(_ urls: [URL], conflictResolution: SendConflictResolution) async {
        let count = urls.count
        let destinationDir = currentPath
        let destinationName = breadcrumbs.last?.title ?? "Phone"
        let title = count == 1
            ? "Sending \(urls[0].lastPathComponent) to \(device.displayName)..."
            : "Sending \(count) items to \(device.displayName)..."
        showToast(.working(title: title, detail: "Into \(destinationName)"), autoDismiss: false)

        var reservedNames = Set(rawFiles.map(\.name))

        do {
            for url in urls {
                let originalName = url.lastPathComponent
                let customFilename: String?
                switch conflictResolution {
                case .replaceExisting:
                    customFilename = nil
                case .keepBoth:
                    let isDir = (try? url.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) ?? false
                    let uniqueName = ADBManager.uniqueAndroidFilename(
                        desiredName: originalName,
                        isDirectory: isDir,
                        existingNames: &reservedNames
                    )
                    customFilename = (uniqueName == originalName) ? nil : uniqueName
                }

                try await adbManager.pushFile(
                    deviceId: device.id,
                    localPath: url.path,
                    androidDirectory: destinationDir,
                    destinationFilename: customFilename
                )
            }
            await loadDirectory()
            await adbManager.refreshStorage(for: device.id)

            let doneTitle = count == 1
                ? "Sent \(urls[0].lastPathComponent) to \(device.displayName)"
                : "Sent \(count) items to \(device.displayName)"
            showToast(.success(title: doneTitle, detail: "Saved in \(destinationName)", savedURLs: []), autoDismiss: true)
        } catch {
            showToast(.error(title: "Could not send to phone", detail: error.localizedDescription), autoDismiss: false)
        }
    }

    private func saveItemsToDownloads(_ items: [FileItem]) async {
        guard let downloadsURL = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first else {
            showToast(.error(title: "Downloads folder not available", detail: "Try Save to Folder... to pick another Mac folder."), autoDismiss: false)
            return
        }
        await saveItems(items, toDirectory: downloadsURL, destinationLabel: "Downloads")
    }

    private func promptSaveToCustomFolder(_ items: [FileItem]) {
        let panel = NSOpenPanel()
        panel.title = "Choose where to save on your Mac"
        panel.prompt = "Save Here"
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = true
        panel.allowsMultipleSelection = false

        if panel.runModal() == .OK, let folderURL = panel.url {
            Task {
                await saveItems(items, toDirectory: folderURL, destinationLabel: folderURL.lastPathComponent)
            }
        }
    }

    private func saveItems(_ items: [FileItem], toDirectory directoryURL: URL, destinationLabel: String) async {
        guard !items.isEmpty else { return }
        let count = items.count
        let workingTitle = count == 1
            ? "Saving \(items[0].name) to \(destinationLabel)..."
            : "Saving \(count) items to \(destinationLabel)..."
        showToast(.working(title: workingTitle, detail: nil), autoDismiss: false)

        var savedURLs: [URL] = []
        do {
            for item in items {
                let targetURL = ADBManager.uniqueDestinationURL(
                    in: directoryURL,
                    filename: item.name,
                    isDirectory: item.isDirectory
                )
                try await adbManager.pullFile(
                    deviceId: device.id,
                    androidPath: item.path,
                    localPath: targetURL.path
                )
                savedURLs.append(targetURL)
            }

            selectedPaths.subtract(items.map(\.path))

            let doneTitle = count == 1
                ? "Saved \(items[0].name) to \(destinationLabel)"
                : "Saved \(count) items to \(destinationLabel)"
            let detail: String? = count == 1
                ? nil
                : items.prefix(2).map(\.name).joined(separator: ", ") + (count > 2 ? " and \(count - 2) more" : "")

            showToast(.success(title: doneTitle, detail: detail, savedURLs: savedURLs), autoDismiss: true)
        } catch {
            showToast(.error(title: "Could not save from phone", detail: error.localizedDescription), autoDismiss: false)
        }
    }

    private func createNewFolder(named name: String) async {
        showToast(.working(title: "Creating folder \"\(name)\"...", detail: nil), autoDismiss: false)
        do {
            try await adbManager.createDirectory(deviceId: device.id, parentPath: currentPath, name: name)
            await loadDirectory()
            showToast(.success(title: "Created folder \"\(name)\"", detail: nil, savedURLs: []), autoDismiss: true)
        } catch {
            showToast(.error(title: "Could not create folder", detail: error.localizedDescription), autoDismiss: false)
        }
    }

    private func requestDelete(_ items: [FileItem]) {
        guard !items.isEmpty else { return }
        pendingDeleteItems = items
        isDeleteAlertPresented = true
    }

    private static let mainAndroidFolderPaths: Set<String> = [
        "/storage/emulated/0/DCIM",
        "/storage/emulated/0/DCIM/Camera",
        "/storage/emulated/0/Pictures",
        "/storage/emulated/0/Movies",
        "/storage/emulated/0/Download",
        "/storage/emulated/0/Documents",
        "/storage/emulated/0/Music",
        "/storage/emulated/0/Android"
    ]

    private var pendingContainsMainFolder: Bool {
        pendingDeleteItems.contains { Self.mainAndroidFolderPaths.contains(PhonePlace.normalizePath($0.path)) }
    }

    private var pendingContainsDirectory: Bool {
        pendingDeleteItems.contains(where: \.isDirectory)
    }

    private var deleteAlertTitle: String {
        if pendingDeleteItems.count == 1, let first = pendingDeleteItems.first {
            if Self.mainAndroidFolderPaths.contains(PhonePlace.normalizePath(first.path)) {
                return "Delete main phone folder \"\(first.name)\" and everything inside it?"
            }
            if first.isDirectory {
                return "Delete folder \"\(first.name)\" and everything inside it?"
            }
            return "Delete \"\(first.name)\" from \(device.displayName)?"
        }
        if pendingContainsDirectory {
            return "Delete \(pendingDeleteItems.count) items (including folders) from \(device.displayName)?"
        }
        return "Delete \(pendingDeleteItems.count) items from \(device.displayName)?"
    }

    private var deleteAlertMessage: String {
        if pendingContainsMainFolder {
            return "Warning: You selected a main Android system folder. Every photo, video, and subfolder inside it will be permanently erased from your phone and cannot be recovered."
        }
        if pendingContainsDirectory {
            return "Every file and subfolder inside the selected folder will be permanently erased from your phone. Deleted phone items do not go to Mac Trash and cannot be undone."
        }
        return "Items deleted from your phone do not go to Mac Trash and cannot be undone."
    }

    private var deleteConfirmButtonTitle: String {
        if pendingContainsMainFolder {
            return "Erase Main Folder"
        }
        if pendingDeleteItems.count == 1, pendingDeleteItems.first?.isDirectory == true {
            return "Delete Folder from Phone"
        }
        return "Delete from Phone"
    }

    private func deleteItems(_ items: [FileItem]) async {
        guard !items.isEmpty else { return }
        let count = items.count
        showToast(
            .working(
                title: count == 1 ? "Deleting \(items[0].name)..." : "Deleting \(count) items...",
                detail: nil
            ),
            autoDismiss: false
        )

        do {
            for item in items {
                try await adbManager.deleteFile(deviceId: device.id, androidPath: item.path)
            }
            selectedPaths.subtract(items.map(\.path))
            await loadDirectory()
            await adbManager.refreshStorage(for: device.id)
            let title = count == 1 ? "Deleted \"\(items[0].name)\"" : "Deleted \(count) items from \(device.displayName)"
            showToast(.success(title: title, detail: nil, savedURLs: []), autoDismiss: true)
        } catch {
            showToast(.error(title: "Could not delete from phone", detail: error.localizedDescription), autoDismiss: false)
        }
    }

    private func showToast(_ state: TransferToastState, autoDismiss: Bool) {
        toastDismissTask?.cancel()
        toastState = state
        guard autoDismiss else { return }
        toastDismissTask = Task {
            try? await Task.sleep(nanoseconds: 7_000_000_000)
            if !Task.isCancelled {
                await MainActor.run {
                    if toastState == state {
                        toastState = nil
                    }
                }
            }
        }
    }

    private func dismissToast() {
        toastDismissTask?.cancel()
        toastState = nil
    }

    private static func formatBytes(_ bytes: Int64) -> String {
        let formatter = ByteCountFormatter()
        formatter.allowedUnits = [.useBytes, .useKB, .useMB, .useGB]
        formatter.countStyle = .file
        return formatter.string(fromByteCount: bytes)
    }
}

// MARK: - Thumbnail Badge Helper

private struct FileThumbnailView: View {
    let deviceId: String
    let item: FileItem
    let cornerRadius: CGFloat
    let isLargeGrid: Bool

    @State private var thumbnail: NSImage?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        let palette = WarmTheme.badgeColors(for: item.badgeKind)
        ZStack {
            RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                .fill(palette.background)

            if item.isDirectory {
                Image(systemName: "folder.fill")
                    .font(.system(size: isLargeGrid ? 34 : 17, weight: .semibold))
                    .foregroundColor(palette.foreground)
            } else {
                VStack(spacing: isLargeGrid ? 4 : 1) {
                    Image(systemName: item.badgeKind.systemImage)
                        .font(.system(size: isLargeGrid ? 24 : 11, weight: .semibold))
                    Text(item.badgeLabel)
                        .font(.system(size: isLargeGrid ? 11 : 9, weight: .bold))
                        .lineLimit(1)
                }
                .foregroundColor(palette.foreground)
            }
        }
        // Overlay keeps the photo from changing the card's layout size; a tall
        // scaledToFill image inside the ZStack would grow it past its frame.
        .overlay {
            if let img = thumbnail {
                Color.clear
                    .overlay(
                        Image(nsImage: img)
                            .resizable()
                            .scaledToFill()
                    )
                    .clipped()
                    .transition(reduceMotion ? .identity : .opacity)
            }
        }
        .clipShape(RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
        .task(id: "\(deviceId)::\(item.path)::\(item.size)") {
            guard item.supportsThumbnail else {
                thumbnail = nil
                return
            }
            if let cached = ThumbnailLoader.shared.cachedImage(deviceId: deviceId, item: item) {
                thumbnail = cached
                return
            }
            let fetched = await ThumbnailLoader.shared.loadThumbnail(deviceId: deviceId, item: item)
            if !Task.isCancelled, let fetched {
                withAnimation(reduceMotion ? nil : .easeOut(duration: 0.18)) {
                    thumbnail = fetched
                }
            }
        }
    }
}

// MARK: - Grid Card

private struct FileItemGridCard: View {
    let deviceId: String
    let item: FileItem
    let isSelected: Bool
    let onToggleCheckbox: () -> Void
    let onCardClick: () -> Void
    let onPreview: () -> Void
    let onPrimaryAction: () -> Void
    let onSaveToDownloads: () -> Void
    let onSaveToCustomFolder: () -> Void
    let onDelete: () -> Void

    @State private var isHovered = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            ZStack {
                FileThumbnailView(
                    deviceId: deviceId,
                    item: item,
                    cornerRadius: 8,
                    isLargeGrid: true
                )
                .frame(maxWidth: .infinity)
                .frame(height: 126)

                // Top-left checkbox overlay (keeps thumbnail unobstructed)
                VStack {
                    HStack {
                        WarmCheckbox(isChecked: isSelected, action: onToggleCheckbox)
                            .background(
                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                    .fill(Color.black.opacity(item.supportsThumbnail ? 0.35 : 0.0))
                            )
                        Spacer()
                    }
                    .padding(6)
                    Spacer()
                }
            }
            .frame(height: 126)

            VStack(alignment: .leading, spacing: 2) {
                Text(item.name)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundColor(WarmTheme.inkPrimary)
                    .lineLimit(1)
                    .truncationMode(.middle)

                Text(item.humanSubtitle)
                    .font(.system(size: 11.5).monospacedDigit())
                    .foregroundColor(WarmTheme.inkSecondary)
                    .lineLimit(1)
            }
            .padding(.horizontal, 2)

            HStack(spacing: 6) {
                if !item.isDirectory {
                    Button(action: onPreview) {
                        Image(systemName: "eye")
                            .font(.system(size: 11.5, weight: .semibold))
                            .frame(width: 14)
                    }
                    .buttonStyle(WarmRowActionButtonStyle())
                    .help("Preview")
                }

                Button(action: onPrimaryAction) {
                    Text(item.isDirectory ? "Open Folder" : "Save to Mac")
                        .lineLimit(1)
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(WarmRowActionButtonStyle())
            }
        }
        .padding(10)
        .background(
            RoundedRectangle(cornerRadius: WarmTheme.cardRadius, style: .continuous)
                .fill(
                    isSelected
                        ? WarmTheme.rowSelected
                        : (isHovered ? WarmTheme.cardHover : WarmTheme.cardBackground)
                )
        )
        .overlay(
            RoundedRectangle(cornerRadius: WarmTheme.cardRadius, style: .continuous)
                .stroke(isSelected ? WarmTheme.rowSelectedBorder : WarmTheme.border, lineWidth: 1)
        )
        .contentShape(Rectangle())
        .onHover { isHovered = $0 }
        .onTapGesture(count: 1) {
            onCardClick()
        }
        .contextMenu {
            itemContextMenu(
                item: item,
                onPrimaryAction: onPrimaryAction,
                onPreview: onPreview,
                onSaveToDownloads: onSaveToDownloads,
                onSaveToCustomFolder: onSaveToCustomFolder,
                onDelete: onDelete
            )
        }
    }
}

// MARK: - List Row Card

private struct FileItemCardRow: View {
    let deviceId: String
    let item: FileItem
    let isSelected: Bool
    let onToggleCheckbox: () -> Void
    let onRowClick: () -> Void
    let onPreview: () -> Void
    let onPrimaryAction: () -> Void
    let onSaveToDownloads: () -> Void
    let onSaveToCustomFolder: () -> Void
    let onDelete: () -> Void

    @State private var isHovered = false

    var body: some View {
        HStack(spacing: 11) {
            WarmCheckbox(isChecked: isSelected, action: onToggleCheckbox)

            FileThumbnailView(
                deviceId: deviceId,
                item: item,
                cornerRadius: WarmTheme.badgeRadius,
                isLargeGrid: false
            )
            .frame(width: 40, height: 40)

            VStack(alignment: .leading, spacing: 2) {
                Text(item.name)
                    .font(.system(size: 14.5, weight: .semibold))
                    .foregroundColor(WarmTheme.inkPrimary)
                    .lineLimit(1)
                    .truncationMode(.middle)

                Text(item.humanSubtitle)
                    .font(.system(size: 12.5).monospacedDigit())
                    .foregroundColor(WarmTheme.inkSecondary)
                    .lineLimit(1)
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            HStack(spacing: 6) {
                if !item.isDirectory {
                    Button(action: onPreview) {
                        HStack(spacing: 4) {
                            Image(systemName: "eye")
                                .font(.system(size: 11.5, weight: .semibold))
                            Text("Preview")
                        }
                    }
                    .buttonStyle(WarmRowActionButtonStyle())
                    .help("Preview file (Spacebar)")
                }

                Button(action: onPrimaryAction) {
                    Text(item.isDirectory ? "Open" : "Save to Mac")
                }
                .buttonStyle(WarmRowActionButtonStyle())
            }
        }
        .padding(.horizontal, 14)
        .frame(height: WarmTheme.rowHeight)
        .background(
            RoundedRectangle(cornerRadius: WarmTheme.rowRadius, style: .continuous)
                .fill(
                    isSelected
                        ? WarmTheme.rowSelected
                        : (isHovered ? WarmTheme.cardHover : WarmTheme.cardBackground)
                )
        )
        .overlay(
            RoundedRectangle(cornerRadius: WarmTheme.rowRadius, style: .continuous)
                .stroke(isSelected ? WarmTheme.rowSelectedBorder : WarmTheme.border, lineWidth: 1)
        )
        .contentShape(Rectangle())
        .onHover { isHovered = $0 }
        .onTapGesture(count: 1) {
            onRowClick()
        }
        .contextMenu {
            itemContextMenu(
                item: item,
                onPrimaryAction: onPrimaryAction,
                onPreview: onPreview,
                onSaveToDownloads: onSaveToDownloads,
                onSaveToCustomFolder: onSaveToCustomFolder,
                onDelete: onDelete
            )
        }
    }
}

@ViewBuilder
private func itemContextMenu(
    item: FileItem,
    onPrimaryAction: @escaping () -> Void,
    onPreview: @escaping () -> Void,
    onSaveToDownloads: @escaping () -> Void,
    onSaveToCustomFolder: @escaping () -> Void,
    onDelete: @escaping () -> Void
) -> some View {
    if item.isDirectory {
        Button {
            onPrimaryAction()
        } label: {
            Label("Open Folder", systemImage: "folder")
        }
    } else {
        Button {
            onPreview()
        } label: {
            Label("Preview", systemImage: "eye")
        }
    }

    Divider()

    Button {
        onSaveToDownloads()
    } label: {
        Label("Save to Downloads", systemImage: "arrow.down.circle")
    }

    Button {
        onSaveToCustomFolder()
    } label: {
        Label("Save to Folder...", systemImage: "folder.badge.plus")
    }

    Divider()

    Button(role: .destructive) {
        onDelete()
    } label: {
        Label("Delete from Phone", systemImage: "trash")
    }
}

// MARK: - Selection Action Bar

private struct SelectionActionBarView: View {
    let count: Int
    let totalCount: Int
    let sizeSuffix: String
    let saveLabel: String
    let canPreview: Bool
    let onClear: () -> Void
    let onSelectAll: () -> Void
    let onPreview: () -> Void
    let onDelete: () -> Void
    let onSaveToDownloads: () -> Void
    let onSaveToCustomFolder: () -> Void

    @State private var isClearHovered = false
    @State private var isSelectAllHovered = false
    @State private var isPreviewHovered = false
    @State private var isDeleteHovered = false
    @State private var isSaveHovered = false

    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        HStack(spacing: 10) {
            // Left group: familiar dismiss (X) + count + Select All link
            HStack(spacing: 8) {
                Button(action: onClear) {
                    Image(systemName: "xmark")
                        .font(.system(size: 11, weight: .bold))
                        .foregroundColor(isClearHovered ? WarmTheme.inkPrimary : WarmTheme.inkSecondary)
                        .frame(width: 26, height: 26)
                        .background(
                            Circle()
                                .fill(isClearHovered ? WarmTheme.cardHover : WarmTheme.windowBackground)
                        )
                        .overlay(
                            Circle()
                                .stroke(WarmTheme.border, lineWidth: 1)
                        )
                        .contentShape(Circle())
                }
                .buttonStyle(.plain)
                .onHover { isClearHovered = $0 }
                .help("Clear selection (Esc)")

                ViewThatFits(in: .horizontal) {
                    Text("\(count) selected\(sizeSuffix)")
                        .font(.system(size: 13, weight: .semibold).monospacedDigit())
                        .foregroundColor(WarmTheme.inkPrimary)
                        .fixedSize()
                    Text("\(count) selected")
                        .font(.system(size: 13, weight: .semibold).monospacedDigit())
                        .foregroundColor(WarmTheme.inkPrimary)
                        .fixedSize()
                }
                .contentTransition(.numericText())

                if count < totalCount {
                    Rectangle()
                        .fill(WarmTheme.borderStrong)
                        .frame(width: 1, height: 15)

                    Button(action: onSelectAll) {
                        Text("Select All")
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundColor(WarmTheme.accent)
                            .lineLimit(1)
                            .fixedSize()
                            .padding(.horizontal, 8)
                            .frame(height: 28)
                            .background(
                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                    .fill(isSelectAllHovered ? WarmTheme.accentSoft : Color.clear)
                            )
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .onHover { isSelectAllHovered = $0 }
                    .help("Select all items (Cmd+A)")
                }
            }

            Spacer(minLength: 8)

            // Right group: calm secondary actions + primary Save split button
            HStack(spacing: 4) {
                if canPreview {
                    Button(action: onPreview) {
                        HStack(spacing: 5) {
                            Image(systemName: "eye")
                                .font(.system(size: 12, weight: .medium))
                            Text("Preview")
                                .lineLimit(1)
                                .fixedSize()
                        }
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundColor(WarmTheme.inkPrimary)
                        .padding(.horizontal, 10)
                        .frame(height: 31)
                        .background(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .fill(isPreviewHovered ? WarmTheme.cardHover : Color.clear)
                        )
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .onHover { isPreviewHovered = $0 }
                    .help("Preview selected file (Spacebar)")
                }

                Button(action: onDelete) {
                    HStack(spacing: 5) {
                        Image(systemName: "trash")
                            .font(.system(size: 12, weight: .medium))
                        Text("Delete")
                            .lineLimit(1)
                            .fixedSize()
                    }
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundColor(WarmTheme.danger)
                    .padding(.horizontal, 10)
                    .frame(height: 31)
                    .background(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .fill(isDeleteHovered ? WarmTheme.dangerSoft : Color.clear)
                    )
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .onHover { isDeleteHovered = $0 }
                .help("Delete selected items from phone")

                Rectangle()
                    .fill(WarmTheme.borderStrong)
                    .frame(width: 1, height: 18)
                    .padding(.horizontal, 4)

                // Primary Save split-button: click to save to Downloads, chevron to choose another folder
                HStack(spacing: 0) {
                    Button(action: onSaveToDownloads) {
                        HStack(spacing: 6) {
                            Image(systemName: "arrow.down")
                                .font(.system(size: 11.5, weight: .bold))
                            Text(saveLabel)
                                .lineLimit(1)
                                .fixedSize()
                        }
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundColor(.white)
                        .padding(.leading, 12)
                        .padding(.trailing, 10)
                        .frame(height: 32)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help("Save straight to your Mac Downloads folder")

                    Rectangle()
                        .fill(Color.white.opacity(0.28))
                        .frame(width: 1, height: 16)

                    ZStack {
                        Image(systemName: "chevron.down")
                            .font(.system(size: 10, weight: .bold))
                            .foregroundColor(.white)
                            .allowsHitTesting(false)

                        Menu {
                            Button {
                                onSaveToDownloads()
                            } label: {
                                Label("Save to Downloads", systemImage: "arrow.down.circle")
                            }

                            Button {
                                onSaveToCustomFolder()
                            } label: {
                                Label("Choose Folder on Mac...", systemImage: "folder.badge.plus")
                            }
                        } label: {
                            Color.clear
                                .frame(width: 28, height: 32)
                                .contentShape(Rectangle())
                        }
                        .menuStyle(.borderlessButton)
                        .menuIndicator(.hidden)
                        .frame(width: 28, height: 32)
                    }
                    .frame(width: 28, height: 32)
                    .help("Choose where to save on your Mac")
                }
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(isSaveHovered ? WarmTheme.accentPressed : WarmTheme.accent)
                )
                .onHover { isSaveHovered = $0 }
            }
        }
        .padding(.leading, 11)
        .padding(.trailing, 10)
        .padding(.vertical, 8)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(WarmTheme.selectionBarBackground)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(WarmTheme.selectionBarBorder, lineWidth: 1)
        )
        .shadow(
            color: Color.black.opacity(colorScheme == .dark ? 0.36 : 0.12),
            radius: 16,
            x: 0,
            y: 6
        )
    }
}

// MARK: - Transfer Toast Banner

private struct TransferToastBanner: View {
    let state: TransferToastState
    let onShowInFinder: ([URL]) -> Void
    let onDismiss: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            leadingIndicator

            VStack(alignment: .leading, spacing: 2) {
                Text(titleText)
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundColor(WarmTheme.inkPrimary)
                    .lineLimit(1)

                if let detail = detailText, !detail.isEmpty {
                    Text(detail)
                        .font(.system(size: 12))
                        .foregroundColor(WarmTheme.inkSecondary)
                        .lineLimit(2)
                }

                if case .working = state {
                    BoundedIndeterminateBar()
                        .padding(.top, 4)
                }
            }

            Spacer(minLength: 8)

            if case .success(_, _, let urls) = state, !urls.isEmpty {
                Button("Show in Finder") {
                    onShowInFinder(urls)
                }
                .buttonStyle(WarmSecondaryButtonStyle(height: 30, horizontalPadding: 11))
            }

            if case .working = state {
                EmptyView()
            } else {
                Button(action: onDismiss) {
                    Image(systemName: "xmark")
                        .font(.system(size: 11, weight: .bold))
                        .foregroundColor(WarmTheme.inkTertiary)
                        .frame(width: 24, height: 24)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help("Dismiss")
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(WarmTheme.cardBackground)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(borderColor, lineWidth: 1)
        )
        .shadow(color: Color.black.opacity(0.14), radius: 14, x: 0, y: 5)
    }

    @ViewBuilder
    private var leadingIndicator: some View {
        switch state {
        case .working:
            ZStack {
                Circle()
                    .fill(WarmTheme.accentSoft)
                    .frame(width: 32, height: 32)
                Image(systemName: "arrow.triangle.2.circlepath")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundColor(WarmTheme.accent)
            }
        case .success:
            AnimatedSuccessCheckCircle(size: 32)
        case .error:
            ZStack {
                Circle()
                    .fill(WarmTheme.dangerSoft)
                    .frame(width: 32, height: 32)
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundColor(WarmTheme.danger)
            }
        }
    }

    private var titleText: String {
        switch state {
        case .working(let title, _): return title
        case .success(let title, _, _): return title
        case .error(let title, _): return title
        }
    }

    private var detailText: String? {
        switch state {
        case .working(_, let detail): return detail
        case .success(_, let detail, _): return detail
        case .error(_, let detail): return detail
        }
    }

    private var borderColor: Color {
        switch state {
        case .working: return WarmTheme.borderStrong
        case .success: return WarmTheme.teal.opacity(0.45)
        case .error: return WarmTheme.danger.opacity(0.55)
        }
    }
}

// MARK: - New Folder & Go to Path Sheets

private struct NewFolderSheet: View {
    let parentTitle: String
    let onCreate: (String) -> Void

    @Environment(\.dismiss) private var dismiss
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var folderName: String = ""
    @State private var validationError: String?
    @State private var shakeTrigger: CGFloat = 0

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            VStack(alignment: .leading, spacing: 4) {
                Text("New Folder")
                    .font(.system(size: 17, weight: .bold))
                    .foregroundColor(WarmTheme.inkPrimary)
                Text("Create a new folder inside \(parentTitle).")
                    .font(.system(size: 13))
                    .foregroundColor(WarmTheme.inkSecondary)
            }

            VStack(alignment: .leading, spacing: 6) {
                TextField("Folder name (e.g. Family Photos)", text: $folderName)
                    .textFieldStyle(.plain)
                    .font(.system(size: 14))
                    .foregroundColor(WarmTheme.inkPrimary)
                    .padding(.horizontal, 11)
                    .frame(height: 36)
                    .background(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .fill(WarmTheme.windowBackground)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .stroke(validationError != nil ? WarmTheme.danger : WarmTheme.borderStrong, lineWidth: 1)
                    )
                    .modifier(ShakeEffect(animatableData: reduceMotion ? 0 : shakeTrigger))
                    .onSubmit { attemptCreate() }
                    .onChange(of: folderName) { _ in
                        validationError = nil
                    }

                if let error = validationError {
                    Text(error)
                        .font(.system(size: 12))
                        .foregroundColor(WarmTheme.danger)
                }
            }

            HStack {
                Spacer()
                Button("Cancel") {
                    dismiss()
                }
                .buttonStyle(WarmSecondaryButtonStyle())
                .keyboardShortcut(.cancelAction)

                Button("Create Folder") {
                    attemptCreate()
                }
                .buttonStyle(WarmPrimaryButtonStyle())
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(22)
        .frame(width: 390)
        .background(WarmTheme.cardBackground)
    }

    private func attemptCreate() {
        let trimmed = folderName.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            failValidation("Please enter a folder name.")
            return
        }
        if trimmed.contains("/") {
            failValidation("Folder names cannot contain a slash (/).")
            return
        }
        if trimmed == "." || trimmed == ".." {
            failValidation("Please choose a different folder name.")
            return
        }
        onCreate(trimmed)
        dismiss()
    }

    private func failValidation(_ message: String) {
        validationError = message
        if !reduceMotion {
            withAnimation(.easeOut(duration: 0.28)) {
                shakeTrigger += 1
            }
        }
    }
}

private struct GoToPathSheet: View {
    let initialPath: String
    let onGo: (String) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var pathText: String

    init(initialPath: String, onGo: @escaping (String) -> Void) {
        self.initialPath = initialPath
        self.onGo = onGo
        _pathText = State(initialValue: initialPath)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Go to Folder Path")
                    .font(.system(size: 17, weight: .bold))
                    .foregroundColor(WarmTheme.inkPrimary)
                Text("Enter an Android storage path to open directly.")
                    .font(.system(size: 13))
                    .foregroundColor(WarmTheme.inkSecondary)
            }

            TextField("/storage/emulated/0", text: $pathText)
                .textFieldStyle(.plain)
                .font(.system(size: 13.5, design: .monospaced))
                .foregroundColor(WarmTheme.inkPrimary)
                .padding(.horizontal, 11)
                .frame(height: 36)
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(WarmTheme.windowBackground)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .stroke(WarmTheme.borderStrong, lineWidth: 1)
                )
                .onSubmit { submit() }

            HStack {
                Spacer()
                Button("Cancel") { dismiss() }
                    .buttonStyle(WarmSecondaryButtonStyle())
                    .keyboardShortcut(.cancelAction)

                Button("Open Folder") { submit() }
                    .buttonStyle(WarmPrimaryButtonStyle())
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(22)
        .frame(width: 430)
        .background(WarmTheme.cardBackground)
    }

    private func submit() {
        let trimmed = pathText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        onGo(trimmed.hasPrefix("/") ? trimmed : "/" + trimmed)
        dismiss()
    }
}
