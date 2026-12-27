import Foundation

struct DeviceStorage: Hashable, Sendable {
    let totalBytes: Int64
    let usedBytes: Int64
    let availableBytes: Int64

    var usageFraction: Double {
        guard totalBytes > 0 else { return 0 }
        let ratio = Double(usedBytes) / Double(totalBytes)
        return min(max(ratio, 0), 1)
    }

    var isLowStorage: Bool {
        usageFraction >= 0.90
    }

    var summaryText: String {
        let freeStr = Self.formatCapacity(availableBytes)
        let totalStr = Self.formatCapacity(totalBytes)
        return "\(freeStr) free of \(totalStr)"
    }

    static func formatCapacity(_ bytes: Int64) -> String {
        let gb = Double(bytes) / 1_000_000_000.0
        if gb >= 10 {
            return "\(Int(gb.rounded())) GB"
        } else if gb >= 1 {
            return String(format: "%.1f GB", gb)
        } else {
            let mb = max(Double(bytes) / 1_000_000.0, 0)
            return "\(Int(mb.rounded())) MB"
        }
    }
}

struct Device: Identifiable, Hashable, Sendable {
    let id: String
    let state: String
    var friendlyName: String?
    var storage: DeviceStorage?

    var isAuthorized: Bool {
        state == "device"
    }

    var isUnauthorized: Bool {
        state == "unauthorized"
    }

    var isWireless: Bool {
        id.contains(":") || id.contains("_adb-tls-connect")
    }

    var displayName: String {
        if let name = friendlyName?.trimmingCharacters(in: .whitespacesAndNewlines), !name.isEmpty {
            return name
        }
        return "Android Phone"
    }

    var shortSerial: String {
        if id.count > 10 {
            return String(id.prefix(6)) + "..." + String(id.suffix(4))
        }
        return id
    }
}

enum PhonePlace: String, CaseIterable, Identifiable, Hashable {
    case cameraPhotos
    case picturesScreenshots
    case videosMovies
    case downloads
    case documents
    case musicAudio
    case allStorage

    var id: String { rawValue }

    var title: String {
        switch self {
        case .cameraPhotos: return "Camera & Photos"
        case .picturesScreenshots: return "Pictures & Screenshots"
        case .videosMovies: return "Videos & Movies"
        case .downloads: return "Downloads"
        case .documents: return "Documents"
        case .musicAudio: return "Music & Audio"
        case .allStorage: return "All Phone Storage"
        }
    }

    var systemImage: String {
        switch self {
        case .cameraPhotos: return "photo.on.rectangle"
        case .picturesScreenshots: return "photo.stack"
        case .videosMovies: return "film"
        case .downloads: return "arrow.down.circle"
        case .documents: return "doc.text"
        case .musicAudio: return "music.note"
        case .allStorage: return "internaldrive"
        }
    }

    var primaryPath: String {
        switch self {
        case .cameraPhotos: return "/storage/emulated/0/DCIM/Camera"
        case .picturesScreenshots: return "/storage/emulated/0/Pictures"
        case .videosMovies: return "/storage/emulated/0/Movies"
        case .downloads: return "/storage/emulated/0/Download"
        case .documents: return "/storage/emulated/0/Documents"
        case .musicAudio: return "/storage/emulated/0/Music"
        case .allStorage: return "/storage/emulated/0"
        }
    }

    var fallbackPath: String? {
        switch self {
        case .cameraPhotos: return "/storage/emulated/0/DCIM"
        default: return nil
        }
    }

    var emptyTitle: String {
        switch self {
        case .cameraPhotos: return "No photos in Camera yet"
        case .picturesScreenshots: return "No pictures or screenshots here yet"
        case .videosMovies: return "No videos in this folder yet"
        case .downloads: return "No downloaded files yet"
        case .documents: return "No documents in this folder yet"
        case .musicAudio: return "No music or audio files here yet"
        case .allStorage: return "This folder is empty"
        }
    }

    var emptySubtitle: String {
        "Drag files here from your Mac, or click Send to Phone to copy them into this folder."
    }

    static func matching(path: String, cameraBasePath: String = "/storage/emulated/0/DCIM/Camera") -> PhonePlace? {
        let normalized = normalizePath(path)
        let normalizedCamera = normalizePath(cameraBasePath)
        if normalized == normalizedCamera || normalized.hasPrefix(normalizedCamera + "/") {
            return .cameraPhotos
        }
        for place in [PhonePlace.picturesScreenshots, .videosMovies, .downloads, .documents, .musicAudio] {
            if normalized == place.primaryPath || normalized.hasPrefix(place.primaryPath + "/") {
                return place
            }
        }
        if normalized == "/storage/emulated/0" || normalized.hasPrefix("/storage/emulated/0/") {
            return .allStorage
        }
        return nil
    }

    static func normalizePath(_ path: String) -> String {
        let trimmed = path.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "/storage/emulated/0" }
        var normalized = trimmed
        while normalized.count > 1 && normalized.hasSuffix("/") {
            normalized.removeLast()
        }
        return normalized
    }
}

struct BreadcrumbSegment: Identifiable, Hashable {
    let title: String
    let path: String
    var id: String { path }

    static func build(for rawPath: String, cameraBasePath: String = "/storage/emulated/0/DCIM/Camera") -> [BreadcrumbSegment] {
        let path = PhonePlace.normalizePath(rawPath)

        // Check specific places first (excluding allStorage) so Camera, Downloads, etc. start cleanly.
        let orderedRoots: [(title: String, root: String)] = [
            ("Camera & Photos", PhonePlace.normalizePath(cameraBasePath)),
            ("Pictures & Screenshots", "/storage/emulated/0/Pictures"),
            ("Videos & Movies", "/storage/emulated/0/Movies"),
            ("Downloads", "/storage/emulated/0/Download"),
            ("Documents", "/storage/emulated/0/Documents"),
            ("Music & Audio", "/storage/emulated/0/Music"),
            ("All Phone Storage", "/storage/emulated/0")
        ]

        for entry in orderedRoots {
            if path == entry.root {
                return [BreadcrumbSegment(title: entry.title, path: entry.root)]
            }
            if path.hasPrefix(entry.root + "/") {
                var result = [BreadcrumbSegment(title: entry.title, path: entry.root)]
                let remainder = String(path.dropFirst(entry.root.count + 1))
                let parts = remainder.split(separator: "/").map(String.init)
                var running = entry.root
                for part in parts {
                    running += "/\(part)"
                    result.append(BreadcrumbSegment(title: part, path: running))
                }
                return result
            }
        }

        // Custom path outside /storage/emulated/0 (e.g., via Go to Path)
        if path == "/" {
            return [BreadcrumbSegment(title: "Phone Root", path: "/")]
        }
        var result = [BreadcrumbSegment(title: "Phone Root", path: "/")]
        let parts = path.split(separator: "/").map(String.init)
        var running = ""
        for part in parts {
            running += "/\(part)"
            result.append(BreadcrumbSegment(title: part, path: running))
        }
        return result
    }
}

enum FileType: String, Hashable, Sendable {
    case directory = "d"
    case file = "-"
    case link = "l"
    case unknown = "?"
}

enum FileBadgeKind: Hashable, Sendable {
    case folder
    case photo
    case video
    case pdf
    case document
    case audio
    case archive
    case apk
    case generic

    var systemImage: String {
        switch self {
        case .folder: return "folder.fill"
        case .photo: return "photo"
        case .video: return "film"
        case .pdf: return "doc.richtext"
        case .document: return "doc.text"
        case .audio: return "music.note"
        case .archive: return "archivebox"
        case .apk: return "shippingbox"
        case .generic: return "doc"
        }
    }
}

enum FileSortOrder: String, CaseIterable, Identifiable {
    case newestFirst = "Newest First"
    case name = "Name"
    case largest = "Largest"

    var id: String { rawValue }
}

enum FileViewMode: String, CaseIterable, Identifiable {
    case grid = "Grid"
    case list = "List"

    var id: String { rawValue }
}

struct FileItem: Identifiable, Hashable, Sendable {
    var id: String { path }
    let name: String
    let path: String
    let type: FileType
    let isLinkDirectory: Bool
    let linkTarget: String?
    let size: Int64
    let permissions: String
    let modifiedDate: Date?
    let rawDateString: String

    var isDirectory: Bool {
        type == .directory || isLinkDirectory
    }

    var isHidden: Bool {
        name.hasPrefix(".")
    }

    var fileExtension: String {
        guard !isDirectory else { return "" }
        let ext = (name as NSString).pathExtension.lowercased()
        return ext
    }

    var isImageFile: Bool {
        guard !isDirectory else { return false }
        switch fileExtension {
        case "jpg", "jpeg", "png", "heic", "heif", "webp", "gif", "bmp", "tif", "tiff":
            return true
        default:
            return false
        }
    }

    var supportsThumbnail: Bool {
        guard !isDirectory else { return false }
        switch fileExtension {
        case "jpg", "jpeg", "png", "heic", "heif", "webp", "gif", "bmp", "dng", "tif", "tiff":
            return true
        default:
            return false
        }
    }

    var badgeKind: FileBadgeKind {
        if isDirectory { return .folder }
        switch fileExtension {
        case "jpg", "jpeg", "png", "heic", "heif", "webp", "gif", "bmp", "dng", "raw", "tif", "tiff":
            return .photo
        case "mp4", "mov", "mkv", "avi", "webm", "m4v", "3gp":
            return .video
        case "pdf":
            return .pdf
        case "doc", "docx", "txt", "rtf", "md", "pages", "xls", "xlsx", "csv", "ppt", "pptx", "json", "xml":
            return .document
        case "mp3", "m4a", "wav", "flac", "aac", "ogg", "opus", "amr":
            return .audio
        case "zip", "rar", "7z", "tar", "gz":
            return .archive
        case "apk", "apks", "xapk":
            return .apk
        default:
            return .generic
        }
    }

    var badgeLabel: String {
        if isDirectory { return "" }
        let ext = fileExtension.uppercased()
        if ext.isEmpty { return "FILE" }
        if ext == "JPEG" { return "JPG" }
        if ext.count > 4 { return String(ext.prefix(4)) }
        return ext
    }

    var formattedSize: String {
        Self.byteFormatter.string(fromByteCount: size)
    }

    var humanDate: String {
        guard let date = modifiedDate else {
            return rawDateString
        }
        let calendar = Calendar.current
        if calendar.isDateInToday(date) {
            return "Today, \(Self.timeFormatter.string(from: date))"
        }
        if calendar.isDateInYesterday(date) {
            return "Yesterday"
        }
        if calendar.component(.year, from: date) == calendar.component(.year, from: Date()) {
            return Self.sameYearFormatter.string(from: date)
        }
        return Self.otherYearFormatter.string(from: date)
    }

    var humanSubtitle: String {
        if isDirectory {
            if !humanDate.isEmpty {
                return "Folder · \(humanDate)"
            }
            return "Folder"
        }
        if !humanDate.isEmpty {
            return "\(formattedSize) · \(humanDate)"
        }
        return formattedSize
    }

    private static let byteFormatter: ByteCountFormatter = {
        let f = ByteCountFormatter()
        f.allowedUnits = [.useBytes, .useKB, .useMB, .useGB]
        f.countStyle = .file
        return f
    }()

    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "h:mm a"
        return f
    }()

    private static let sameYearFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "MMM d"
        return f
    }()

    private static let otherYearFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "MMM d, yyyy"
        return f
    }()
}

struct AppPackage: Identifiable, Hashable, Sendable {
    var id: String { packageName }
    let packageName: String

    var isWebShortcut: Bool {
        packageName.hasPrefix("org.chromium.webapk.")
    }

    var friendlyName: String {
        if isWebShortcut {
            return "Chrome Web App"
        }

        let tlds: Set<String> = [
            "com", "org", "net", "io", "app", "me", "co", "de", "jp",
            "kr", "ph", "tw", "uk", "dev", "gov", "edu", "tv", "ai", "gg"
        ]
        let noise: Set<String> = [
            "android", "apps", "app", "mobile", "client", "release",
            "prod", "global", "phone", "tablet", "gms", "vending"
        ]
        let trailingQualifiers: Set<String> = [
            "music", "messenger", "lite", "pro", "free", "beta", "plus", "go"
        ]

        var parts = packageName.split(separator: ".").map(String.init)
        if let first = parts.first, tlds.contains(first.lowercased()), parts.count > 1 {
            parts.removeFirst()
        }

        let meaningful = parts.filter { !noise.contains($0.lowercased()) }
        let chosen: String
        if meaningful.count >= 2, let last = meaningful.last, trailingQualifiers.contains(last.lowercased()) {
            chosen = "\(meaningful[meaningful.count - 2]) \(last)"
        } else if meaningful.count == 2, meaningful[0].lowercased() == "google" {
            chosen = "Google \(meaningful[1])"
        } else if let last = meaningful.last {
            chosen = last
        } else if let last = parts.last {
            chosen = last
        } else {
            chosen = packageName
        }

        return Self.beautifySegment(chosen)
    }

    private static func beautifySegment(_ raw: String) -> String {
        let spaced = raw
            .replacingOccurrences(of: "_", with: " ")
            .replacingOccurrences(of: "-", with: " ")
        return spaced
            .split(separator: " ")
            .map { word -> String in
                let s = String(word)
                guard let first = s.first else { return s }
                return first.uppercased() + s.dropFirst()
            }
            .joined(separator: " ")
    }
}

enum ADBError: Error, LocalizedError {
    case deviceNotConnected
    case commandFailed(String)
    case invalidPath
    case adbNotFound

    var errorDescription: String? {
        switch self {
        case .deviceNotConnected:
            return "Your phone is not connected right now."
        case .commandFailed(let message):
            let cleaned = message.trimmingCharacters(in: .whitespacesAndNewlines)
            if cleaned.localizedCaseInsensitiveContains("unauthorized") {
                return "Please tap Allow on your phone screen to share files with this Mac."
            }
            if cleaned.localizedCaseInsensitiveContains("not found") || cleaned.localizedCaseInsensitiveContains("offline") {
                return "Your phone disconnected. Plug the cable back in and try again."
            }
            if cleaned.localizedCaseInsensitiveContains("Permission denied") {
                return "Your phone does not allow access to this system folder."
            }
            return cleaned.isEmpty ? "Could not finish that action on your phone." : cleaned
        case .invalidPath:
            return "That folder path is not valid."
        case .adbNotFound:
            return "The built-in phone connector (ADB) is missing from the app bundle."
        }
    }
}

enum PreviewStateMode: String {
    case unplugged
    case unauthorized
    case wifi
    case drop
}

struct LaunchOptions {
    let previewState: PreviewStateMode?
    let previewDemoDirectory: String?
    let initialPathOverride: String?
    let openAppsSheetOnLaunch: Bool
    let forcedAppearance: String?
    let forcedViewMode: FileViewMode?
    let selectFirstOnLaunch: Bool
    let openFirstPreviewOnLaunch: Bool
    let snapshotOutputPath: String?
    let forcedWindowSize: CGSize?

    static let current: LaunchOptions = {
        let args = CommandLine.arguments
        var preview: PreviewStateMode?
        var demoDir: String?
        var initialPath: String?
        var appsSheet = false
        var appearance: String?
        var viewMode: FileViewMode?
        var selectFirst = false
        var openFirstPreview = false
        var snapshotPath: String?
        var windowSize: CGSize?

        var idx = 1
        while idx < args.count {
            let arg = args[idx]
            if arg == "--preview-state", idx + 1 < args.count {
                preview = PreviewStateMode(rawValue: args[idx + 1].lowercased())
                idx += 2
                continue
            }
            if arg == "--preview-demo", idx + 1 < args.count {
                demoDir = args[idx + 1]
                idx += 2
                continue
            }
            if arg == "--preview-path", idx + 1 < args.count {
                initialPath = args[idx + 1]
                idx += 2
                continue
            }
            if arg == "--preview-sheet", idx + 1 < args.count {
                if args[idx + 1].lowercased() == "apps" {
                    appsSheet = true
                }
                idx += 2
                continue
            }
            if arg == "--appearance", idx + 1 < args.count {
                appearance = args[idx + 1].lowercased()
                idx += 2
                continue
            }
            if (arg == "--preview-view" || arg == "--preview-view-mode"), idx + 1 < args.count {
                let raw = args[idx + 1].lowercased()
                if raw == "grid" { viewMode = .grid }
                if raw == "list" { viewMode = .list }
                idx += 2
                continue
            }
            if arg == "--preview-select-first" {
                selectFirst = true
                idx += 1
                continue
            }
            if arg == "--preview-open-first" {
                openFirstPreview = true
                idx += 1
                continue
            }
            if arg == "--snapshot", idx + 1 < args.count {
                snapshotPath = args[idx + 1]
                idx += 2
                continue
            }
            if arg == "--window-size", idx + 1 < args.count {
                let parts = args[idx + 1].lowercased().split(separator: "x")
                if parts.count == 2, let w = Double(parts[0]), let h = Double(parts[1]) {
                    windowSize = CGSize(width: w, height: h)
                }
                idx += 2
                continue
            }
            idx += 1
        }
        return LaunchOptions(
            previewState: preview,
            previewDemoDirectory: demoDir,
            initialPathOverride: initialPath,
            openAppsSheetOnLaunch: appsSheet,
            forcedAppearance: appearance,
            forcedViewMode: viewMode,
            selectFirstOnLaunch: selectFirst,
            openFirstPreviewOnLaunch: openFirstPreview,
            snapshotOutputPath: snapshotPath,
            forcedWindowSize: windowSize
        )
    }()
}
