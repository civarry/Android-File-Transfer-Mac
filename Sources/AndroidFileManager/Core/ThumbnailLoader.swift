import AppKit
import CryptoKit
import Foundation
import ImageIO

/// LIFO concurrency gate so recently visible grid/list cells load ahead of scrolled-off items.
private actor LIFOConcurrencyGate {
    private let limit: Int
    private var running: Int = 0
    private var waiters: [(id: UUID, continuation: CheckedContinuation<Void, Error>)] = []

    init(limit: Int) {
        self.limit = max(1, limit)
    }

    func acquire() async throws {
        try Task.checkCancellation()
        if running < limit {
            running += 1
            return
        }

        let waiterID = UUID()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                waiters.append((id: waiterID, continuation: continuation))
            }
        } onCancel: {
            Task { await self.cancelWaiter(id: waiterID) }
        }
    }

    func release() {
        while let next = waiters.popLast() {
            next.continuation.resume(returning: ())
            return
        }
        running = max(0, running - 1)
    }

    private func cancelWaiter(id: UUID) {
        if let idx = waiters.firstIndex(where: { $0.id == id }) {
            let removed = waiters.remove(at: idx)
            removed.continuation.resume(throwing: CancellationError())
        }
    }
}

final class ThumbnailLoader: @unchecked Sendable {
    static let shared = ThumbnailLoader()

    private let memoryCache: NSCache<NSString, NSImage> = {
        let cache = NSCache<NSString, NSImage>()
        cache.countLimit = 450
        cache.totalCostLimit = 90 * 1024 * 1024
        return cache
    }()

    private let diskCacheDirectory: URL = {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("AndroidFileTransferThumbnails", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }()

    private let gate = LIFOConcurrencyGate(limit: 3)

    private static let exifFirstExtensions: Set<String> = [
        "jpg", "jpeg", "heic", "heif", "dng", "tif", "tiff"
    ]

    private static let maxFallbackBytes: Int64 = 20 * 1024 * 1024

    func cacheKey(deviceId: String, item: FileItem) -> String {
        // v2: invalidates grey partial-decode thumbnails cached by earlier builds.
        "v2|\(deviceId)|\(item.path)|\(item.size)|\(item.rawDateString)"
    }

    func cachedImage(deviceId: String, item: FileItem) -> NSImage? {
        let key = cacheKey(deviceId: deviceId, item: item) as NSString
        return memoryCache.object(forKey: key)
    }

    func loadThumbnail(deviceId: String, item: FileItem) async -> NSImage? {
        guard item.supportsThumbnail else { return nil }

        let keyString = cacheKey(deviceId: deviceId, item: item)
        let nsKey = keyString as NSString

        if let mem = memoryCache.object(forKey: nsKey) {
            return mem
        }

        let diskURL = diskCacheURL(for: keyString)
        if let diskData = try? Data(contentsOf: diskURL),
           let diskImage = NSImage(data: diskData) {
            memoryCache.setObject(diskImage, forKey: nsKey, cost: diskData.count)
            return diskImage
        }

        if deviceId == "__preview_demo__", let demoDir = LaunchOptions.current.previewDemoDirectory {
            let localURL = ADBManager.resolveDemoLocalURL(demoRoot: demoDir, virtualPath: item.path)
            if let data = try? Data(contentsOf: localURL),
               let cg = Self.decodeThumbnail(from: data, createIfAbsent: true, maxPixelSize: 280) {
                let img = NSImage(cgImage: cg, size: NSSize(width: cg.width, height: cg.height))
                memoryCache.setObject(img, forKey: nsKey, cost: cg.width * cg.height * 4)
                return img
            }
            return nil
        }

        guard let adbURL = ADBManager.adbExecutableURL else { return nil }

        do {
            try await gate.acquire()
        } catch {
            return nil
        }

        defer {
            Task { await gate.release() }
        }

        if Task.isCancelled { return nil }

        let ext = item.fileExtension
        let quotedPath = ADBManager.shellQuote(item.path)

        let cgImage: CGImage? = await Task.detached(priority: .utility) {
            if Task.isCancelled { return nil }

            // Fast path: fetch only first 128 KB for embedded EXIF thumbnail (~50-70ms over USB).
            if Self.exifFirstExtensions.contains(ext) {
                if let headerData = Self.runExecOut(
                    adbURL: adbURL,
                    deviceId: deviceId,
                    remoteCommand: "dd if=\(quotedPath) bs=131072 count=1 status=none"
                ), !headerData.isEmpty {
                    if let thumb = Self.embeddedThumbnail(from: headerData) {
                        return thumb
                    }
                }
            }

            if Task.isCancelled { return nil }

            // Fallback path for PNG/WebP/GIF or JPEGs without embedded EXIF thumbnail (up to 20 MB).
            guard item.size <= Self.maxFallbackBytes else { return nil }
            if let fullData = Self.runExecOut(
                adbURL: adbURL,
                deviceId: deviceId,
                remoteCommand: "cat \(quotedPath)"
            ), !fullData.isEmpty {
                return Self.decodeThumbnail(from: fullData, createIfAbsent: true, maxPixelSize: 280)
            }
            return nil
        }.value

        guard let cgImage, !Task.isCancelled else { return nil }

        let image = NSImage(cgImage: cgImage, size: NSSize(width: cgImage.width, height: cgImage.height))
        let estimatedCost = cgImage.width * cgImage.height * 4
        memoryCache.setObject(image, forKey: nsKey, cost: estimatedCost)

        // Persist JPEG thumbnail to temp cache so revisits and relaunches are instant.
        if let jpegData = Self.encodeJPEG(cgImage: cgImage) {
            try? jpegData.write(to: diskURL, options: .atomic)
        }

        return image
    }

    private func diskCacheURL(for key: String) -> URL {
        let digest = SHA256.hash(data: Data(key.utf8))
        let hex = digest.map { String(format: "%02x", $0) }.joined()
        return diskCacheDirectory.appendingPathComponent("\(hex).jpg")
    }

    private static func runExecOut(adbURL: URL, deviceId: String, remoteCommand: String) -> Data? {
        let process = Process()
        process.executableURL = adbURL
        process.arguments = ["-s", deviceId, "exec-out", remoteCommand]

        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        process.standardOutput = stdoutPipe
        process.standardError = stderrPipe

        do {
            try process.run()
        } catch {
            return nil
        }

        let data = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { return nil }
        return data
    }

    private static func decodeThumbnail(from data: Data, createIfAbsent: Bool, maxPixelSize: Int) -> CGImage? {
        guard let source = CGImageSourceCreateWithData(data as CFData, nil) else {
            return nil
        }
        let options: [CFString: Any] = [
            // Do not pass kCGImageSourceCreateThumbnailFromImageAlways: false here. An explicit
            // false overrides IfAbsent and makes ImageIO return nil for JPEGs without an
            // embedded EXIF thumbnail (most Pixel camera photos).
            kCGImageSourceCreateThumbnailFromImageIfAbsent: createIfAbsent,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceThumbnailMaxPixelSize: maxPixelSize,
            kCGImageSourceShouldCacheImmediately: true
        ]
        return CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary)
    }

    /// Returns only a real embedded EXIF thumbnail from a truncated file header.
    /// When no embedded thumbnail exists, ImageIO decodes the truncated main image instead,
    /// which renders mostly grey. Embedded thumbnails are small (usually 160-512 px), so any
    /// result larger than 640 px is that partial decode and is rejected.
    private static func embeddedThumbnail(from headerData: Data) -> CGImage? {
        guard let source = CGImageSourceCreateWithData(headerData as CFData, nil) else {
            return nil
        }
        let options: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageIfAbsent: false,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceThumbnailMaxPixelSize: 1024
        ]
        guard let image = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary),
              max(image.width, image.height) <= 640 else {
            return nil
        }
        return image
    }

    private static func encodeJPEG(cgImage: CGImage) -> Data? {
        let data = NSMutableData()
        guard let dest = CGImageDestinationCreateWithData(data, "public.jpeg" as CFString, 1, nil) else {
            return nil
        }
        let props: [CFString: Any] = [kCGImageDestinationLossyCompressionQuality: 0.82]
        CGImageDestinationAddImage(dest, cgImage, props as CFDictionary)
        guard CGImageDestinationFinalize(dest) else { return nil }
        return data as Data
    }
}

/// Manages full-resolution local preview cache so reopening a previewed file is instantaneous.
enum PreviewFileCache {
    static func cachedLocalURL(deviceId: String, item: FileItem) -> URL? {
        let target = destinationURL(deviceId: deviceId, item: item)
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: target.path),
              let existingSize = attrs[.size] as? Int64,
              existingSize == item.size else {
            return nil
        }
        return target
    }

    static func destinationURL(deviceId: String, item: FileItem) -> URL {
        let key = "\(deviceId)|\(item.path)|\(item.size)|\(item.rawDateString)"
        let digest = SHA256.hash(data: Data(key.utf8))
        let shortHash = digest.prefix(8).map { String(format: "%02x", $0) }.joined()
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("AndroidFileTransferPreviews", isDirectory: true)
            .appendingPathComponent(deviceId, isDirectory: true)
            .appendingPathComponent(shortHash, isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent(item.name)
    }
}
