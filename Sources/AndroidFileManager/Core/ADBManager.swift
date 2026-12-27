import AppKit
import Foundation

@MainActor
final class ADBManager: ObservableObject {
    @Published var connectedDevices: [Device] = []
    @Published var isADBReady: Bool = false
    @Published var isCheckingDevices: Bool = false

    private var pollingTask: Task<Void, Never>?
    private var isWindowOccluded: Bool = false
    private var isPollInFlight: Bool = false
    private var metadataCache: [String: (name: String?, storage: DeviceStorage?, updatedAt: Date)] = [:]
    private var occlusionObserver: NSObjectProtocol?

    nonisolated static let adbExecutableURL: URL? = {
        // Prefer standalone .app Contents/Resources/adb so moved bundles never depend on SwiftPM build paths.
        if let mainURL = Bundle.main.url(forResource: "adb", withExtension: nil),
           FileManager.default.isExecutableFile(atPath: mainURL.path) {
            return mainURL
        }
        if let nestedURL = Bundle.main.resourceURL?
            .appendingPathComponent("AndroidFileManager_AndroidFileManager.bundle/adb"),
           FileManager.default.isExecutableFile(atPath: nestedURL.path) {
            return nestedURL
        }
        if let moduleURL = Bundle.module.url(forResource: "adb", withExtension: nil),
           FileManager.default.isExecutableFile(atPath: moduleURL.path) {
            return moduleURL
        }
        return nil
    }()

    init() {
        checkADB()
        observeWindowOcclusion()
        startPolling()
    }

    deinit {
        pollingTask?.cancel()
        if let observer = occlusionObserver {
            NotificationCenter.default.removeObserver(observer)
        }
    }

    private func checkADB() {
        isADBReady = Self.adbExecutableURL != nil
    }

    private func observeWindowOcclusion() {
        occlusionObserver = NotificationCenter.default.addObserver(
            forName: NSWindow.didChangeOcclusionStateNotification,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            guard let window = notification.object as? NSWindow else { return }
            let occluded = !window.occlusionState.contains(.visible)
            Task { @MainActor [weak self] in
                self?.isWindowOccluded = occluded
                if !occluded {
                    await self?.refreshDevices(forceMetadataRefresh: false)
                }
            }
        }
    }

    func startPolling() {
        pollingTask?.cancel()
        guard isADBReady else { return }

        pollingTask = Task { [weak self] in
            await self?.refreshDevices(forceMetadataRefresh: true)
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 2_500_000_000)
                if Task.isCancelled { break }
                guard let self else { break }
                if self.isWindowOccluded { continue }
                await self.refreshDevices(forceMetadataRefresh: false)
            }
        }
    }

    // MARK: - Shell Quoting & Command Execution

    nonisolated static func shellQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    @discardableResult
    nonisolated func runCommand(args: [String]) throws -> String {
        guard let executable = Self.adbExecutableURL else {
            throw ADBError.adbNotFound
        }

        let process = Process()
        process.executableURL = executable
        process.arguments = args

        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        process.standardOutput = stdoutPipe
        process.standardError = stderrPipe

        try process.run()

        // Read both pipes concurrently to avoid deadlocking on large outputs.
        var stdoutData = Data()
        var stderrData = Data()
        let group = DispatchGroup()

        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            stdoutData = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }

        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            stderrData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }

        process.waitUntilExit()
        group.wait()

        let output = String(data: stdoutData, encoding: .utf8) ?? ""
        let errorOutput = String(data: stderrData, encoding: .utf8) ?? ""

        if process.terminationStatus != 0 {
            throw ADBError.commandFailed(errorOutput.isEmpty ? output : errorOutput)
        }
        return output
    }

    nonisolated func runCommandAsync(args: [String]) async throws -> String {
        try await Task.detached(priority: .userInitiated) {
            try self.runCommand(args: args)
        }.value
    }

    // MARK: - Device Discovery & Metadata

    func refreshDevices(forceMetadataRefresh: Bool = true) async {
        guard isADBReady, !isPollInFlight else { return }
        isPollInFlight = true
        if forceMetadataRefresh {
            isCheckingDevices = true
        }
        defer {
            isPollInFlight = false
            isCheckingDevices = false
        }

        do {
            let rawOutput = try await runCommandAsync(args: ["devices"])
            let rawDevices = Self.parseDevicesOutput(rawOutput)

            var enriched: [Device] = []
            let now = Date()

            for item in rawDevices {
                if item.isAuthorized {
                    let cached = metadataCache[item.id]
                    let isFresh = cached.map { now.timeIntervalSince($0.updatedAt) < 20 } ?? false

                    if !forceMetadataRefresh, isFresh, let cached {
                        enriched.append(
                            Device(
                                id: item.id,
                                state: item.state,
                                friendlyName: cached.name,
                                storage: cached.storage
                            )
                        )
                    } else {
                        let meta = await fetchDeviceMetadata(deviceId: item.id)
                        metadataCache[item.id] = (meta.name, meta.storage, now)
                        enriched.append(
                            Device(
                                id: item.id,
                                state: item.state,
                                friendlyName: meta.name,
                                storage: meta.storage
                            )
                        )
                    }
                } else {
                    metadataCache.removeValue(forKey: item.id)
                    enriched.append(item)
                }
            }

            // Drop stale cache entries for unplugged devices
            let currentIDs = Set(rawDevices.map(\.id))
            metadataCache = metadataCache.filter { currentIDs.contains($0.key) }

            if connectedDevices != enriched {
                connectedDevices = enriched
            }
        } catch {
            // Keep polling quietly; transient adb startup errors resolve automatically.
        }
    }

    func refreshStorage(for deviceId: String) async {
        let meta = await fetchDeviceMetadata(deviceId: deviceId)
        metadataCache[deviceId] = (meta.name, meta.storage, Date())
        if let idx = connectedDevices.firstIndex(where: { $0.id == deviceId }) {
            var updated = connectedDevices[idx]
            if let name = meta.name {
                updated.friendlyName = name
            }
            updated.storage = meta.storage
            connectedDevices[idx] = updated
        }
    }

    nonisolated static func parseDevicesOutput(_ output: String) -> [Device] {
        let lines = output.split(whereSeparator: { $0 == "\n" || $0 == "\r" })
        var devices: [Device] = []

        for line in lines {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty || trimmed.hasPrefix("List of devices") || trimmed.hasPrefix("*") {
                continue
            }
            let parts = trimmed.components(separatedBy: .whitespaces).filter { !$0.isEmpty }
            if parts.count >= 2 {
                devices.append(Device(id: parts[0], state: parts[1]))
            }
        }
        return devices
    }

    private nonisolated func fetchDeviceMetadata(deviceId: String) async -> (name: String?, storage: DeviceStorage?) {
        let script = """
        echo "__NAME__$(settings get global device_name 2>/dev/null)"
        echo "__MKT__$(getprop ro.product.marketname 2>/dev/null)"
        echo "__MOD__$(getprop ro.product.model 2>/dev/null)"
        echo "__DF__"
        df -k /storage/emulated/0 2>/dev/null
        """
        do {
            let output = try await runCommandAsync(args: ["-s", deviceId, "shell", script])
            let lines = output.split(whereSeparator: { $0 == "\n" || $0 == "\r" }).map(String.init)

            var rawName: String?
            var rawMkt: String?
            var rawMod: String?
            var dfLines: [String] = []
            var inDF = false

            for line in lines {
                if line.hasPrefix("__DF__") {
                    inDF = true
                    continue
                }
                if inDF {
                    dfLines.append(line)
                } else if line.hasPrefix("__NAME__") {
                    rawName = String(line.dropFirst("__NAME__".count))
                } else if line.hasPrefix("__MKT__") {
                    rawMkt = String(line.dropFirst("__MKT__".count))
                } else if line.hasPrefix("__MOD__") {
                    rawMod = String(line.dropFirst("__MOD__".count))
                }
            }

            let friendlyName = Self.pickFriendlyName(deviceName: rawName, marketName: rawMkt, model: rawMod)
            let storage = Self.parseDFOutput(dfLines.joined(separator: "\n"))
            return (friendlyName, storage)
        } catch {
            return (nil, nil)
        }
    }

    nonisolated static func pickFriendlyName(deviceName: String?, marketName: String?, model: String?) -> String? {
        let candidates = [deviceName, marketName, model]
        for candidate in candidates {
            guard var cleaned = candidate?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !cleaned.isEmpty,
                  cleaned.lowercased() != "null" else {
                continue
            }
            cleaned = cleaned.replacingOccurrences(of: "_", with: " ")
            if !cleaned.isEmpty {
                return cleaned
            }
        }
        return nil
    }

    nonisolated static func parseDFOutput(_ output: String) -> DeviceStorage? {
        let lines = output
            .split(whereSeparator: { $0 == "\n" || $0 == "\r" })
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        guard lines.count >= 2 else { return nil }

        // Join data lines after header so wrapped filesystem lines still parse cleanly.
        let tokens = lines.dropFirst()
            .joined(separator: " ")
            .components(separatedBy: .whitespaces)
            .filter { !$0.isEmpty }

        // Find the first sequence of 3 consecutive integer values: 1K-blocks, Used, Available.
        guard tokens.count >= 4 else { return nil }
        for index in 0...(tokens.count - 3) {
            if let totalKB = Int64(tokens[index]),
               let usedKB = Int64(tokens[index + 1]),
               let availKB = Int64(tokens[index + 2]),
               totalKB > 0 {
                return DeviceStorage(
                    totalBytes: totalKB * 1024,
                    usedBytes: usedKB * 1024,
                    availableBytes: availKB * 1024
                )
            }
        }
        return nil
    }

    // MARK: - Path Resolution & Directory Listing

    nonisolated func directoryExists(deviceId: String, path: String) async -> Bool {
        if deviceId == "__preview_demo__", let demoDir = LaunchOptions.current.previewDemoDirectory {
            let localURL = Self.resolveDemoLocalURL(demoRoot: demoDir, virtualPath: path)
            var isDir: ObjCBool = false
            return FileManager.default.fileExists(atPath: localURL.path, isDirectory: &isDir) && isDir.boolValue
        }
        let cmd = "[ -d \(Self.shellQuote(path)) ] && echo YES || echo NO"
        do {
            let output = try await runCommandAsync(args: ["-s", deviceId, "shell", cmd])
            return output.trimmingCharacters(in: .whitespacesAndNewlines) == "YES"
        } catch {
            return false
        }
    }

    nonisolated func resolveInitialFolder(deviceId: String) async -> (path: String, cameraPath: String) {
        if await directoryExists(deviceId: deviceId, path: "/storage/emulated/0/DCIM/Camera") {
            return ("/storage/emulated/0/DCIM/Camera", "/storage/emulated/0/DCIM/Camera")
        }
        if await directoryExists(deviceId: deviceId, path: "/storage/emulated/0/DCIM") {
            return ("/storage/emulated/0/DCIM", "/storage/emulated/0/DCIM")
        }
        return ("/storage/emulated/0", "/storage/emulated/0/DCIM/Camera")
    }

    nonisolated func resolvePlacePath(_ place: PhonePlace, deviceId: String) async -> String {
        if deviceId == "__preview_demo__" {
            return place.primaryPath
        }
        if let fallback = place.fallbackPath {
            if await directoryExists(deviceId: deviceId, path: place.primaryPath) {
                return place.primaryPath
            }
            if await directoryExists(deviceId: deviceId, path: fallback) {
                return fallback
            }
        }
        return place.primaryPath
    }

    nonisolated func listDirectory(deviceId: String, path: String, treatMissingAsEmpty: Bool = false) async throws -> [FileItem] {
        if deviceId == "__preview_demo__", let demoDir = LaunchOptions.current.previewDemoDirectory {
            return Self.listLocalDemoDirectory(localDirectory: demoDir, virtualPath: path)
        }
        let normalized = PhonePlace.normalizePath(path)
        let targetForLS = normalized == "/" ? "/" : normalized + "/"
        let cmd = "ls -la \(Self.shellQuote(targetForLS))"

        do {
            let output = try await runCommandAsync(args: ["-s", deviceId, "shell", cmd])
            var items = Self.parseLSOutput(output, directoryPath: normalized)

            // Resolve symlink directory targets if any exist in this listing
            let linkIndices = items.indices.filter { items[$0].type == .link }
            if !linkIndices.isEmpty {
                for idx in linkIndices {
                    let isDir = await directoryExists(deviceId: deviceId, path: items[idx].path)
                    if isDir {
                        let old = items[idx]
                        items[idx] = FileItem(
                            name: old.name,
                            path: old.path,
                            type: old.type,
                            isLinkDirectory: true,
                            linkTarget: old.linkTarget,
                            size: old.size,
                            permissions: old.permissions,
                            modifiedDate: old.modifiedDate,
                            rawDateString: old.rawDateString
                        )
                    }
                }
            }
            return items
        } catch let error as ADBError {
            if treatMissingAsEmpty,
               case .commandFailed(let message) = error,
               message.localizedCaseInsensitiveContains("No such file or directory") {
                return []
            }
            throw error
        }
    }

    nonisolated static func parseLSOutput(_ output: String, directoryPath: String) -> [FileItem] {
        let baseDir = directoryPath == "/" ? "" : (directoryPath.hasSuffix("/") ? String(directoryPath.dropLast()) : directoryPath)
        let lines = output.split(whereSeparator: { $0 == "\n" || $0 == "\r" })
        var items: [FileItem] = []

        // Primary Android toybox/toolbox pattern:
        // -rw-rw----  1 u0_a274  media_rw  1336831 2026-05-18 20:50 My Vacation Photo (1).jpg
        // Supports optional link count, optional group, or major, minor device numbers.
        let isoRegex = try? NSRegularExpression(
            pattern: #"^([dlcbps-][rwxstST-]{9}[+@.]?)\s+(?:\d+\s+)?\S+(?:\s+\S+)?\s+(\d+|\d+,\s*\d+)\s+(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2})\s(.+)$"#
        )
        let altRegex = try? NSRegularExpression(
            pattern: #"^([dlcbps-][rwxstST-]{9}[+@.]?)\s+(?:\d+\s+)?\S+(?:\s+\S+)?\s+(\d+|\d+,\s*\d+)\s+([A-Z][a-z]{2}\s+\d{1,2}\s+(?:\d{2}:\d{2}|\d{4}))\s(.+)$"#
        )

        let isoDateFormatter = DateFormatter()
        isoDateFormatter.locale = Locale(identifier: "en_US_POSIX")
        isoDateFormatter.dateFormat = "yyyy-MM-dd HH:mm"

        for rawLine in lines {
            let line = String(rawLine)
            if line.isEmpty || line.hasPrefix("total ") || line == "total" {
                continue
            }

            let nsLine = line as NSString
            let fullRange = NSRange(location: 0, length: nsLine.length)

            var match = isoRegex?.firstMatch(in: line, range: fullRange)
            var isISODate = true
            if match == nil {
                match = altRegex?.firstMatch(in: line, range: fullRange)
                isISODate = false
            }

            guard let found = match, found.numberOfRanges >= 5 else { continue }

            let permissions = nsLine.substring(with: found.range(at: 1))
            let sizeStr = nsLine.substring(with: found.range(at: 2))
            let dateStr = nsLine.substring(with: found.range(at: 3))
            let remainder = nsLine.substring(with: found.range(at: 4))

            let typeChar = String(permissions.prefix(1))
            let fileType = FileType(rawValue: typeChar) ?? .unknown

            var name = remainder
            var linkTarget: String? = nil
            if fileType == .link, let arrowRange = remainder.range(of: " -> ") {
                name = String(remainder[..<arrowRange.lowerBound])
                linkTarget = String(remainder[arrowRange.upperBound...])
            }

            if name.isEmpty || name == "." || name == ".." {
                continue
            }

            let parsedSize = Int64(sizeStr) ?? 0
            let parsedDate = isISODate ? isoDateFormatter.date(from: dateStr) : nil
            let fullPath = "\(baseDir)/\(name)"

            items.append(
                FileItem(
                    name: name,
                    path: fullPath,
                    type: fileType,
                    isLinkDirectory: false,
                    linkTarget: linkTarget,
                    size: parsedSize,
                    permissions: permissions,
                    modifiedDate: parsedDate,
                    rawDateString: dateStr
                )
            )
        }

        return items
    }

    // MARK: - File Operations

    nonisolated func createDirectory(deviceId: String, parentPath: String, name: String) async throws {
        let base = PhonePlace.normalizePath(parentPath)
        let fullPath = base == "/" ? "/\(name)" : "\(base)/\(name)"
        let cmd = "mkdir -p \(Self.shellQuote(fullPath))"
        _ = try await runCommandAsync(args: ["-s", deviceId, "shell", cmd])
    }

    nonisolated func ensureDirectoryExists(deviceId: String, path: String) async throws {
        let normalized = PhonePlace.normalizePath(path)
        let cmd = "mkdir -p \(Self.shellQuote(normalized))"
        _ = try await runCommandAsync(args: ["-s", deviceId, "shell", cmd])
    }

    nonisolated func pullFile(deviceId: String, androidPath: String, localPath: String) async throws {
        if deviceId == "__preview_demo__", let demoDir = LaunchOptions.current.previewDemoDirectory {
            let src = Self.resolveDemoLocalURL(demoRoot: demoDir, virtualPath: androidPath)
            let dst = URL(fileURLWithPath: localPath)
            if FileManager.default.fileExists(atPath: dst.path) {
                try? FileManager.default.removeItem(at: dst)
            }
            try FileManager.default.copyItem(at: src, to: dst)
            return
        }
        _ = try await runCommandAsync(args: ["-s", deviceId, "pull", androidPath, localPath])
    }

    nonisolated static func resolveDemoLocalURL(demoRoot: String, virtualPath: String) -> URL {
        let rootURL = URL(fileURLWithPath: demoRoot)
        let normalized = PhonePlace.normalizePath(virtualPath)
        let cameraRoot = "/storage/emulated/0/DCIM/Camera"
        let storageRoot = "/storage/emulated/0"

        if normalized == cameraRoot {
            return rootURL
        }
        if normalized.hasPrefix(cameraRoot + "/") {
            let rel = String(normalized.dropFirst(cameraRoot.count + 1))
            return rootURL.appendingPathComponent(rel)
        }
        if normalized == storageRoot {
            return rootURL
        }
        if normalized.hasPrefix(storageRoot + "/") {
            let rel = String(normalized.dropFirst(storageRoot.count + 1))
            let direct = rootURL.appendingPathComponent(rel)
            return direct
        }
        return rootURL.appendingPathComponent(normalized.trimmingCharacters(in: CharacterSet(charactersIn: "/")))
    }

    private nonisolated static func listLocalDemoDirectory(localDirectory: String, virtualPath: String) -> [FileItem] {
        let fm = FileManager.default
        let dirURL = resolveDemoLocalURL(demoRoot: localDirectory, virtualPath: virtualPath)
        guard let urls = try? fm.contentsOfDirectory(
            at: dirURL,
            includingPropertiesForKeys: [.fileSizeKey, .contentModificationDateKey, .isDirectoryKey],
            options: [.skipsHiddenFiles]
        ) else {
            return []
        }
        let base = PhonePlace.normalizePath(virtualPath)
        return urls.compactMap { url -> FileItem? in
            let vals = try? url.resourceValues(forKeys: [.fileSizeKey, .contentModificationDateKey, .isDirectoryKey])
            let isDir = vals?.isDirectory ?? false
            let size = Int64(vals?.fileSize ?? 0)
            let modDate = vals?.contentModificationDate ?? Date()
            let name = url.lastPathComponent
            return FileItem(
                name: name,
                path: "\(base)/\(name)",
                type: isDir ? .directory : .file,
                isLinkDirectory: false,
                linkTarget: nil,
                size: size,
                permissions: isDir ? "drwxrws---" : "-rw-rw----",
                modifiedDate: modDate,
                rawDateString: "demo"
            )
        }
    }

    nonisolated func pushFile(
        deviceId: String,
        localPath: String,
        androidDirectory: String,
        destinationFilename: String? = nil
    ) async throws {
        let normalizedDir = PhonePlace.normalizePath(androidDirectory)
        try await ensureDirectoryExists(deviceId: deviceId, path: normalizedDir)
        let destination: String
        if let customName = destinationFilename, !customName.isEmpty {
            destination = normalizedDir == "/" ? "/\(customName)" : "\(normalizedDir)/\(customName)"
        } else {
            destination = normalizedDir.hasSuffix("/") ? normalizedDir : normalizedDir + "/"
        }
        _ = try await runCommandAsync(args: ["-s", deviceId, "push", localPath, destination])
    }

    nonisolated static func uniqueAndroidFilename(
        desiredName: String,
        isDirectory: Bool,
        existingNames: inout Set<String>
    ) -> String {
        if !existingNames.contains(desiredName) {
            existingNames.insert(desiredName)
            return desiredName
        }

        let baseName: String
        let ext: String
        if isDirectory {
            baseName = desiredName
            ext = ""
        } else {
            let nsName = desiredName as NSString
            let parsedExt = nsName.pathExtension
            if parsedExt.isEmpty {
                baseName = desiredName
                ext = ""
            } else {
                baseName = nsName.deletingPathExtension
                ext = ".\(parsedExt)"
            }
        }

        var counter = 2
        while counter < 10_000 {
            let candidate = "\(baseName) (\(counter))\(ext)"
            if !existingNames.contains(candidate) {
                existingNames.insert(candidate)
                return candidate
            }
            counter += 1
        }
        let fallback = "\(baseName) (\(UUID().uuidString.prefix(6)))\(ext)"
        existingNames.insert(fallback)
        return fallback
    }

    private nonisolated static let protectedStorageRoots: Set<String> = [
        "/",
        "/storage",
        "/storage/emulated",
        "/storage/emulated/0",
        "/storage/self",
        "/storage/self/primary",
        "/sdcard",
        "/mnt",
        "/mnt/sdcard"
    ]

    nonisolated func deleteFile(deviceId: String, androidPath: String) async throws {
        let normalized = PhonePlace.normalizePath(androidPath)
        guard !Self.protectedStorageRoots.contains(normalized) else {
            throw ADBError.commandFailed("Protected phone storage root (\(normalized)) cannot be deleted.")
        }
        let cmd = "rm -rf \(Self.shellQuote(normalized))"
        _ = try await runCommandAsync(args: ["-s", deviceId, "shell", cmd])
    }

    nonisolated static func uniqueDestinationURL(in directory: URL, filename: String, isDirectory: Bool) -> URL {
        let fm = FileManager.default
        let initial = directory.appendingPathComponent(filename)
        if !fm.fileExists(atPath: initial.path) {
            return initial
        }

        let baseName: String
        let ext: String
        if isDirectory {
            baseName = filename
            ext = ""
        } else {
            let nsName = filename as NSString
            let parsedExt = nsName.pathExtension
            if parsedExt.isEmpty {
                baseName = filename
                ext = ""
            } else {
                baseName = nsName.deletingPathExtension
                ext = ".\(parsedExt)"
            }
        }

        var counter = 2
        while counter < 10_000 {
            let candidate = directory.appendingPathComponent("\(baseName) (\(counter))\(ext)")
            if !fm.fileExists(atPath: candidate.path) {
                return candidate
            }
            counter += 1
        }
        return directory.appendingPathComponent("\(baseName) (\(UUID().uuidString.prefix(6)))\(ext)")
    }

    nonisolated func pairWireless(hostPort: String, code: String) async throws -> String {
        try await runCommandAsync(args: ["pair", hostPort, code])
    }

    nonisolated func connectWireless(hostPort: String) async throws -> String {
        try await runCommandAsync(args: ["connect", hostPort])
    }

    nonisolated func disconnectWireless(deviceId: String) async throws -> String {
        try await runCommandAsync(args: ["disconnect", deviceId])
    }

    // MARK: - App Management

    nonisolated func listInstalledPackages(deviceId: String) async throws -> [AppPackage] {
        let output = try await runCommandAsync(args: ["-s", deviceId, "shell", "pm list packages -3"])
        let lines = output.split(whereSeparator: { $0 == "\n" || $0 == "\r" })

        var packages: [AppPackage] = []
        for line in lines {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.hasPrefix("package:") {
                let pkgName = String(trimmed.dropFirst("package:".count))
                if !pkgName.isEmpty {
                    packages.append(AppPackage(packageName: pkgName))
                }
            }
        }
        return packages.sorted { lhs, rhs in
            if lhs.isWebShortcut != rhs.isWebShortcut {
                return !lhs.isWebShortcut && rhs.isWebShortcut
            }
            let cmp = lhs.friendlyName.localizedCaseInsensitiveCompare(rhs.friendlyName)
            if cmp != .orderedSame {
                return cmp == .orderedAscending
            }
            return lhs.packageName < rhs.packageName
        }
    }

    nonisolated func installAPK(deviceId: String, localPath: String) async throws {
        _ = try await runCommandAsync(args: ["-s", deviceId, "install", "-r", localPath])
    }

    nonisolated func getAPKPaths(deviceId: String, packageName: String) async throws -> [String] {
        let cmd = "pm path \(Self.shellQuote(packageName))"
        let output = try await runCommandAsync(args: ["-s", deviceId, "shell", cmd])
        let prefix = "package:"

        let paths = output
            .split(whereSeparator: { $0 == "\n" || $0 == "\r" })
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { $0.hasPrefix(prefix) }
            .map { String($0.dropFirst(prefix.count)).trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        guard !paths.isEmpty else {
            throw ADBError.commandFailed("Could not locate APK files for \(packageName).")
        }

        return paths.sorted { first, second in
            if first.hasSuffix("/base.apk") { return true }
            if second.hasSuffix("/base.apk") { return false }
            return first < second
        }
    }
}
