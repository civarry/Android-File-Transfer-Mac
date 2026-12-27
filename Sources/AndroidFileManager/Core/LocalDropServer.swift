import AppKit
import Foundation
import ImageIO
import Network

struct SharedDropFile: Identifiable, Equatable {
    let id: String
    let url: URL
    let name: String
    let size: Int64
    let isImage: Bool
    var downloadCount: Int = 0

    var formattedSize: String {
        ByteCountFormatter.string(fromByteCount: size, countStyle: .file)
    }

    var fileExtensionLabel: String {
        let ext = url.pathExtension.uppercased()
        if ext.isEmpty { return "FILE" }
        if ext == "JPEG" { return "JPG" }
        return ext.count > 4 ? String(ext.prefix(4)) : ext
    }
}

struct ActiveDropTransfer: Identifiable, Equatable {
    let id: String
    let name: String
    var bytesReceived: Int64
    let totalBytes: Int64

    var fraction: Double {
        guard totalBytes > 0 else { return 0 }
        return min(max(Double(bytesReceived) / Double(totalBytes), 0), 1)
    }

    var percentText: String {
        "\(Int((fraction * 100).rounded()))%"
    }

    var progressSummary: String {
        let done = ByteCountFormatter.string(fromByteCount: bytesReceived, countStyle: .file)
        let total = ByteCountFormatter.string(fromByteCount: totalBytes, countStyle: .file)
        return "\(done) of \(total)"
    }
}

struct ReceivedDropItem: Identifiable, Equatable {
    let id = UUID()
    let name: String
    let savedURL: URL
    let size: Int64
    let receivedAt: Date
    let isImage: Bool

    var formattedSize: String {
        ByteCountFormatter.string(fromByteCount: size, countStyle: .file)
    }
}

private final class DropStateBox: @unchecked Sendable {
    private let lock = NSLock()
    private var token: String = ""
    private var files: [SharedDropFile] = []
    private var macName: String = "Mac"
    private var thumbCache: [String: Data] = [:]

    func update(token: String, files: [SharedDropFile], macName: String) {
        lock.lock()
        self.token = token
        self.files = files
        self.macName = macName
        let validIDs = Set(files.map(\.id))
        thumbCache = thumbCache.filter { validIDs.contains($0.key) }
        lock.unlock()
    }

    func currentToken() -> String {
        lock.lock()
        defer { lock.unlock() }
        return token
    }

    func currentFiles() -> [SharedDropFile] {
        lock.lock()
        defer { lock.unlock() }
        return files
    }

    func currentMacName() -> String {
        lock.lock()
        defer { lock.unlock() }
        return macName
    }

    func cachedThumb(id: String) -> Data? {
        lock.lock()
        defer { lock.unlock() }
        return thumbCache[id]
    }

    func storeThumb(id: String, data: Data) {
        lock.lock()
        thumbCache[id] = data
        lock.unlock()
    }
}

/// Lightweight local-Wi-Fi HTTP server for zero-setup "Camera QR" transfer:
/// scan the QR code with any phone's normal Camera app to open a LocalSend-inspired
/// mobile page for fast two-way photo, video, and file transfer over local Wi-Fi.
@MainActor
final class LocalDropServer: ObservableObject {
    @Published var isRunning: Bool = false
    @Published var shareURLString: String = ""
    @Published var qrImage: NSImage?
    @Published var sharedFiles: [SharedDropFile] = []
    @Published var activeTransfers: [ActiveDropTransfer] = []
    @Published var receivedItems: [ReceivedDropItem] = []
    @Published var connectedPhoneName: String?
    @Published var lastPhoneSeenAt: Date?
    @Published var statusError: String?

    let macDisplayName: String = {
        let name = Host.current().localizedName?.trimmingCharacters(in: .whitespacesAndNewlines)
        if let name, !name.isEmpty { return name }
        return "This Mac"
    }()

    var isPhoneConnected: Bool {
        if !activeTransfers.isEmpty { return true }
        guard let last = lastPhoneSeenAt else { return false }
        return Date().timeIntervalSince(last) < 90
    }

    private var listener: NWListener?
    private let queue = DispatchQueue(label: "com.cjcarito.AndroidFileManager.LocalDropServer", qos: .userInitiated)
    private var sessionToken: String = ""
    private var port: UInt16 = 0
    private var hostIP: String = ""
    private var presenceTimer: Task<Void, Never>?

    private nonisolated let stateBox = DropStateBox()

    private nonisolated static let imageExtensions: Set<String> = [
        "jpg", "jpeg", "png", "heic", "heif", "webp", "gif", "bmp", "tif", "tiff"
    ]

    func start() {
        if isRunning, listener != nil { return }
        statusError = nil

        let ip = Self.detectLocalWiFiIP() ?? "127.0.0.1"
        hostIP = ip
        sessionToken = Self.randomToken(length: 14)
        updateSnapshots()

        do {
            let params = NWParameters.tcp
            params.allowLocalEndpointReuse = true
            let newListener = try NWListener(using: params, on: .any)
            newListener.stateUpdateHandler = { [weak self] newState in
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    switch newState {
                    case .ready:
                        if let boundPort = newListener.port?.rawValue {
                            self.port = boundPort
                            let url = "http://\(self.hostIP):\(boundPort)/?t=\(self.sessionToken)"
                            self.shareURLString = url
                            self.qrImage = QRCodeGenerator.makeImage(from: url, size: 360)
                            self.isRunning = true
                            self.statusError = nil
                            self.startPresenceWatchdog()
                        }
                    case .failed(let error):
                        self.isRunning = false
                        self.statusError = "Could not start Camera QR server: \(error.localizedDescription)"
                    case .cancelled:
                        self.isRunning = false
                    default:
                        break
                    }
                }
            }
            newListener.newConnectionHandler = { [weak self] connection in
                self?.handleIncomingConnection(connection)
            }
            listener = newListener
            newListener.start(queue: queue)
        } catch {
            statusError = "Could not start Camera QR server: \(error.localizedDescription)"
            isRunning = false
        }
    }

    func stop() {
        presenceTimer?.cancel()
        presenceTimer = nil
        listener?.cancel()
        listener = nil
        isRunning = false
        connectedPhoneName = nil
        lastPhoneSeenAt = nil
        activeTransfers.removeAll()
    }

    func rotateSession() {
        connectedPhoneName = nil
        lastPhoneSeenAt = nil
        sessionToken = Self.randomToken(length: 14)
        updateSnapshots()
        if port > 0 {
            let url = "http://\(hostIP):\(port)/?t=\(sessionToken)"
            shareURLString = url
            qrImage = QRCodeGenerator.makeImage(from: url, size: 360)
        }
    }

    func addSharedFiles(_ urls: [URL]) {
        var expanded: [URL] = []
        let fm = FileManager.default
        for url in urls {
            guard url.isFileURL else { continue }
            var isDir: ObjCBool = false
            guard fm.fileExists(atPath: url.path, isDirectory: &isDir) else { continue }
            if isDir.boolValue {
                if let children = try? fm.contentsOfDirectory(
                    at: url,
                    includingPropertiesForKeys: [.isRegularFileKey],
                    options: [.skipsHiddenFiles]
                ) {
                    for child in children {
                        let vals = try? child.resourceValues(forKeys: [.isRegularFileKey])
                        if vals?.isRegularFile == true {
                            expanded.append(child)
                        }
                    }
                }
            } else {
                expanded.append(url)
            }
        }

        for url in expanded {
            if sharedFiles.contains(where: { $0.url.path == url.path }) {
                continue
            }
            let attrs = try? fm.attributesOfItem(atPath: url.path)
            let size = (attrs?[.size] as? NSNumber)?.int64Value ?? 0
            let ext = url.pathExtension.lowercased()
            let item = SharedDropFile(
                id: Self.randomToken(length: 8),
                url: url,
                name: url.lastPathComponent,
                size: size,
                isImage: Self.imageExtensions.contains(ext)
            )
            sharedFiles.append(item)
        }
        updateSnapshots()
    }

    func removeSharedFile(_ item: SharedDropFile) {
        sharedFiles.removeAll { $0.id == item.id }
        updateSnapshots()
    }

    func clearSharedFiles() {
        sharedFiles.removeAll()
        updateSnapshots()
    }

    func clearReceivedItems() {
        receivedItems.removeAll()
    }

    private func startPresenceWatchdog() {
        presenceTimer?.cancel()
        presenceTimer = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 5_000_000_000)
                if Task.isCancelled { break }
                guard let self else { break }
                if !self.activeTransfers.isEmpty { continue }
                if let last = self.lastPhoneSeenAt, Date().timeIntervalSince(last) >= 90 {
                    self.connectedPhoneName = nil
                    self.lastPhoneSeenAt = nil
                }
            }
        }
    }

    private func updateSnapshots() {
        stateBox.update(token: sessionToken, files: sharedFiles, macName: macDisplayName)
    }

    private nonisolated func recordPhoneSeen(userAgent: String?) {
        let parsed = Self.parsePhoneLabel(from: userAgent)
        Task { @MainActor [weak self] in
            guard let self else { return }
            self.lastPhoneSeenAt = Date()
            if self.connectedPhoneName == nil || parsed != "Phone Browser" {
                self.connectedPhoneName = parsed
            }
        }
    }

    private nonisolated static func parsePhoneLabel(from userAgent: String?) -> String {
        guard let ua = userAgent, !ua.isEmpty else { return "Phone Browser" }
        if ua.contains("Pixel") {
            if let range = ua.range(of: #"Pixel[^;)\/]*"#, options: .regularExpression) {
                let model = String(ua[range]).trimmingCharacters(in: .whitespaces)
                if !model.isEmpty { return model }
            }
            return "Google Pixel"
        }
        if ua.contains("iPhone") { return "iPhone" }
        if ua.contains("iPad") { return "iPad" }
        if ua.contains("SM-") { return "Samsung Galaxy" }
        if ua.contains("Android") { return "Android Phone" }
        return "Phone Browser"
    }

    // MARK: - Streaming HTTP Connection Handler

    private nonisolated func handleIncomingConnection(_ connection: NWConnection) {
        connection.start(queue: queue)
        receiveHeaders(on: connection, buffer: Data())
    }

    private nonisolated func receiveHeaders(on connection: NWConnection, buffer: Data) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            guard let self else {
                connection.cancel()
                return
            }
            if error != nil {
                connection.cancel()
                return
            }
            var accumulated = buffer
            if let data, !data.isEmpty {
                accumulated.append(data)
            }
            if let headerRange = accumulated.range(of: Data("\r\n\r\n".utf8)) {
                let headerData = accumulated.subdata(in: 0..<headerRange.lowerBound)
                let bodyPrefix = accumulated.subdata(in: headerRange.upperBound..<accumulated.count)
                self.dispatchRequest(
                    headerData: headerData,
                    bodyPrefix: bodyPrefix,
                    connection: connection
                )
                return
            }
            if isComplete || accumulated.count > 65536 {
                connection.cancel()
                return
            }
            self.receiveHeaders(on: connection, buffer: accumulated)
        }
    }

    private nonisolated func dispatchRequest(
        headerData: Data,
        bodyPrefix: Data,
        connection: NWConnection
    ) {
        guard let headerString = String(data: headerData, encoding: .utf8) else {
            sendSimpleResponse(connection: connection, status: "400 Bad Request", contentType: "text/plain", body: Data("Bad request".utf8))
            return
        }

        let lines = headerString.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else {
            connection.cancel()
            return
        }
        let parts = requestLine.split(separator: " ")
        guard parts.count >= 2 else {
            connection.cancel()
            return
        }

        let method = String(parts[0]).uppercased()
        let rawTarget = String(parts[1])

        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            if let colon = line.firstIndex(of: ":") {
                let key = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                headers[key] = value
            }
        }

        let components = URLComponents(string: "http://localhost" + rawTarget)
        let path = components?.path ?? "/"
        let queryItems = components?.queryItems ?? []
        let queryMap = Dictionary(uniqueKeysWithValues: queryItems.compactMap { item -> (String, String)? in
            guard let val = item.value else { return nil }
            return (item.name, val)
        })

        let expectedToken = stateBox.currentToken()
        let providedToken = queryMap["t"] ?? headers["x-drop-token"] ?? ""
        guard !expectedToken.isEmpty, providedToken == expectedToken else {
            sendSimpleResponse(
                connection: connection,
                status: "403 Forbidden",
                contentType: "text/plain; charset=utf-8",
                body: Data("Please scan the QR code on your Mac to open this transfer page.".utf8)
            )
            return
        }

        recordPhoneSeen(userAgent: headers["user-agent"])

        if method == "GET" && path == "/" {
            let html = Self.renderPhoneWebPage(token: expectedToken, macName: stateBox.currentMacName())
            sendSimpleResponse(
                connection: connection,
                status: "200 OK",
                contentType: "text/html; charset=utf-8",
                body: Data(html.utf8)
            )
            return
        }

        if method == "GET" && path == "/api/ping" {
            sendSimpleResponse(
                connection: connection,
                status: "200 OK",
                contentType: "application/json; charset=utf-8",
                body: Data("{\"ok\":true}".utf8)
            )
            return
        }

        if method == "GET" && path == "/api/files" {
            let items = stateBox.currentFiles().map { file -> [String: Any] in
                [
                    "id": file.id,
                    "name": file.name,
                    "size": file.size,
                    "formattedSize": file.formattedSize,
                    "isImage": file.isImage,
                    "ext": file.fileExtensionLabel
                ]
            }
            let payload: [String: Any] = [
                "macName": stateBox.currentMacName(),
                "files": items
            ]
            let json = (try? JSONSerialization.data(withJSONObject: payload)) ?? Data("{\"files\":[]}".utf8)
            sendSimpleResponse(
                connection: connection,
                status: "200 OK",
                contentType: "application/json; charset=utf-8",
                body: json
            )
            return
        }

        if method == "GET" && path.hasPrefix("/api/thumb/") {
            let fileID = String(path.dropFirst("/api/thumb/".count))
            guard let match = stateBox.currentFiles().first(where: { $0.id == fileID && $0.isImage }) else {
                sendSimpleResponse(connection: connection, status: "404 Not Found", contentType: "text/plain", body: Data("No thumbnail".utf8))
                return
            }
            if let cached = stateBox.cachedThumb(id: fileID) {
                sendSimpleResponse(connection: connection, status: "200 OK", contentType: "image/jpeg", body: cached)
                return
            }
            if let thumbData = Self.makeJPEGThumbnail(for: match.url, maxPixelSize: 220) {
                stateBox.storeThumb(id: fileID, data: thumbData)
                sendSimpleResponse(connection: connection, status: "200 OK", contentType: "image/jpeg", body: thumbData)
            } else {
                sendSimpleResponse(connection: connection, status: "404 Not Found", contentType: "text/plain", body: Data("No thumbnail".utf8))
            }
            return
        }

        if method == "GET" && path.hasPrefix("/api/download/") {
            let fileID = String(path.dropFirst("/api/download/".count))
            guard let match = stateBox.currentFiles().first(where: { $0.id == fileID }) else {
                sendSimpleResponse(connection: connection, status: "404 Not Found", contentType: "text/plain", body: Data("File not found".utf8))
                return
            }
            Task { @MainActor [weak self] in
                guard let self else { return }
                if let idx = self.sharedFiles.firstIndex(where: { $0.id == fileID }) {
                    self.sharedFiles[idx].downloadCount += 1
                    self.updateSnapshots()
                }
            }
            streamDownloadFile(match, on: connection)
            return
        }

        if method == "POST" && path == "/api/upload" {
            let contentLength = Int64(headers["content-length"] ?? "0") ?? 0
            let rawName = queryMap["name"] ?? "Phone_File_\(Int(Date().timeIntervalSince1970))"
            let safeName = Self.sanitizeFilename(rawName)
            streamUploadToDownloads(
                filename: safeName,
                contentLength: contentLength,
                bodyPrefix: bodyPrefix,
                connection: connection
            )
            return
        }

        sendSimpleResponse(connection: connection, status: "404 Not Found", contentType: "text/plain", body: Data("Not found".utf8))
    }

    // MARK: - Streaming Upload with Live Progress (Phone -> Mac Downloads)

    private nonisolated func streamUploadToDownloads(
        filename: String,
        contentLength: Int64,
        bodyPrefix: Data,
        connection: NWConnection
    ) {
        guard contentLength >= 0,
              let downloadsURL = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first else {
            sendSimpleResponse(connection: connection, status: "500 Internal Server Error", contentType: "text/plain", body: Data("Downloads folder unavailable".utf8))
            return
        }

        let targetURL = ADBManager.uniqueDestinationURL(in: downloadsURL, filename: filename, isDirectory: false)
        guard FileManager.default.createFile(atPath: targetURL.path, contents: nil),
              let handle = try? FileHandle(forWritingTo: targetURL) else {
            sendSimpleResponse(connection: connection, status: "500 Internal Server Error", contentType: "text/plain", body: Data("Could not create destination file".utf8))
            return
        }

        let transferID = UUID().uuidString
        let displayName = targetURL.lastPathComponent
        Task { @MainActor [weak self] in
            self?.activeTransfers.append(
                ActiveDropTransfer(id: transferID, name: displayName, bytesReceived: 0, totalBytes: contentLength)
            )
        }

        var written: Int64 = 0
        if !bodyPrefix.isEmpty {
            let toWriteCount = contentLength > 0 ? min(Int64(bodyPrefix.count), contentLength) : Int64(bodyPrefix.count)
            let slice = bodyPrefix.prefix(Int(toWriteCount))
            do {
                try handle.write(contentsOf: slice)
                written += Int64(slice.count)
            } catch {
                cleanupFailedUpload(transferID: transferID, handle: handle, targetURL: targetURL)
                sendSimpleResponse(connection: connection, status: "500 Internal Server Error", contentType: "text/plain", body: Data("Write failed".utf8))
                return
            }
        }

        if written >= contentLength {
            finishUpload(transferID: transferID, handle: handle, targetURL: targetURL, size: written, connection: connection)
            return
        }

        receiveUploadChunk(
            transferID: transferID,
            connection: connection,
            handle: handle,
            targetURL: targetURL,
            writtenSoFar: written,
            totalSize: contentLength,
            lastProgressPush: Date()
        )
    }

    private nonisolated func receiveUploadChunk(
        transferID: String,
        connection: NWConnection,
        handle: FileHandle,
        targetURL: URL,
        writtenSoFar: Int64,
        totalSize: Int64,
        lastProgressPush: Date
    ) {
        let remaining = totalSize - writtenSoFar
        let maxChunk = Int(min(remaining, 131_072))
        connection.receive(minimumIncompleteLength: 1, maximumLength: maxChunk) { [weak self] data, _, isComplete, error in
            guard let self else {
                try? handle.close()
                connection.cancel()
                return
            }
            if error != nil {
                self.cleanupFailedUpload(transferID: transferID, handle: handle, targetURL: targetURL)
                connection.cancel()
                return
            }

            var updatedWritten = writtenSoFar
            if let data, !data.isEmpty {
                let slice = data.prefix(Int(min(Int64(data.count), remaining)))
                do {
                    try handle.write(contentsOf: slice)
                    updatedWritten += Int64(slice.count)
                } catch {
                    self.cleanupFailedUpload(transferID: transferID, handle: handle, targetURL: targetURL)
                    self.sendSimpleResponse(connection: connection, status: "500 Internal Server Error", contentType: "text/plain", body: Data("Write failed".utf8))
                    return
                }
            }

            let now = Date()
            var nextPush = lastProgressPush
            if now.timeIntervalSince(lastProgressPush) >= 0.08 {
                nextPush = now
                let snapshotWritten = updatedWritten
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    self.lastPhoneSeenAt = now
                    if let idx = self.activeTransfers.firstIndex(where: { $0.id == transferID }) {
                        self.activeTransfers[idx].bytesReceived = snapshotWritten
                    }
                }
            }

            if updatedWritten >= totalSize {
                self.finishUpload(transferID: transferID, handle: handle, targetURL: targetURL, size: totalSize, connection: connection)
            } else if isComplete {
                self.cleanupFailedUpload(transferID: transferID, handle: handle, targetURL: targetURL)
                self.sendSimpleResponse(connection: connection, status: "400 Bad Request", contentType: "text/plain", body: Data("Incomplete upload".utf8))
            } else {
                self.receiveUploadChunk(
                    transferID: transferID,
                    connection: connection,
                    handle: handle,
                    targetURL: targetURL,
                    writtenSoFar: updatedWritten,
                    totalSize: totalSize,
                    lastProgressPush: nextPush
                )
            }
        }
    }

    private nonisolated func cleanupFailedUpload(transferID: String, handle: FileHandle, targetURL: URL) {
        try? handle.close()
        try? FileManager.default.removeItem(at: targetURL)
        Task { @MainActor [weak self] in
            self?.activeTransfers.removeAll { $0.id == transferID }
        }
    }

    private nonisolated func finishUpload(
        transferID: String,
        handle: FileHandle,
        targetURL: URL,
        size: Int64,
        connection: NWConnection
    ) {
        try? handle.close()
        let savedName = targetURL.lastPathComponent
        let ext = targetURL.pathExtension.lowercased()
        let isImg = Self.imageExtensions.contains(ext)
        Task { @MainActor [weak self] in
            guard let self else { return }
            self.activeTransfers.removeAll { $0.id == transferID }
            let record = ReceivedDropItem(
                name: savedName,
                savedURL: targetURL,
                size: size,
                receivedAt: Date(),
                isImage: isImg
            )
            self.receivedItems.insert(record, at: 0)
        }
        let resp = (try? JSONSerialization.data(withJSONObject: ["ok": true, "savedAs": savedName])) ?? Data("{\"ok\":true}".utf8)
        sendSimpleResponse(connection: connection, status: "200 OK", contentType: "application/json; charset=utf-8", body: resp)
    }

    // MARK: - Streaming Download (Mac -> Phone)

    private nonisolated func streamDownloadFile(_ file: SharedDropFile, on connection: NWConnection) {
        guard let handle = try? FileHandle(forReadingFrom: file.url) else {
            sendSimpleResponse(connection: connection, status: "404 Not Found", contentType: "text/plain", body: Data("File no longer available".utf8))
            return
        }
        let attrs = try? FileManager.default.attributesOfItem(atPath: file.url.path)
        let size = (attrs?[.size] as? NSNumber)?.int64Value ?? file.size
        let escapedName = file.name.replacingOccurrences(of: "\"", with: "")
        let encodedName = file.name.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? escapedName

        let header = "HTTP/1.1 200 OK\r\n"
            + "Content-Type: application/octet-stream\r\n"
            + "Content-Length: \(size)\r\n"
            + "Content-Disposition: attachment; filename=\"\(escapedName)\"; filename*=UTF-8''\(encodedName)\r\n"
            + "Connection: close\r\n\r\n"

        connection.send(content: Data(header.utf8), completion: .contentProcessed { [weak self] error in
            if error != nil {
                try? handle.close()
                connection.cancel()
                return
            }
            self?.sendNextDownloadChunk(handle: handle, on: connection)
        })
    }

    private nonisolated func sendNextDownloadChunk(handle: FileHandle, on connection: NWConnection) {
        let chunk = (try? handle.read(upToCount: 131_072)) ?? Data()
        if chunk.isEmpty {
            try? handle.close()
            connection.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { [weak self] _ in
                self?.gracefulClose(connection)
            })
            return
        }
        connection.send(content: chunk, completion: .contentProcessed { [weak self] error in
            if error != nil {
                try? handle.close()
                connection.cancel()
                return
            }
            self?.sendNextDownloadChunk(handle: handle, on: connection)
        })
    }

    private nonisolated func sendSimpleResponse(
        connection: NWConnection,
        status: String,
        contentType: String,
        body: Data
    ) {
        let header = "HTTP/1.1 \(status)\r\n"
            + "Content-Type: \(contentType)\r\n"
            + "Content-Length: \(body.count)\r\n"
            + "Cache-Control: no-store\r\n"
            + "Connection: close\r\n\r\n"
        var full = Data(header.utf8)
        full.append(body)
        connection.send(content: full, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { [weak self] _ in
            self?.gracefulClose(connection)
        })
    }

    /// Waits for the remote peer to finish reading and close cleanly instead of sending an immediate TCP RST.
    private nonisolated func gracefulClose(_ connection: NWConnection) {
        queue.asyncAfter(deadline: .now() + 2.5) {
            if connection.state != .cancelled {
                connection.cancel()
            }
        }
        connection.receive(minimumIncompleteLength: 1, maximumLength: 1024) { _, _, isComplete, error in
            if isComplete || error != nil {
                if connection.state != .cancelled {
                    connection.cancel()
                }
            }
        }
    }

    // MARK: - Helpers & LocalSend-Inspired Mobile Web UI

    private nonisolated static func makeJPEGThumbnail(for url: URL, maxPixelSize: Int) -> Data? {
        guard let source = CGImageSourceCreateWithURL(url as CFURL, nil) else { return nil }
        let opts: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageIfAbsent: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceThumbnailMaxPixelSize: maxPixelSize
        ]
        guard let cgImage = CGImageSourceCreateThumbnailAtIndex(source, 0, opts as CFDictionary) else { return nil }
        let out = NSMutableData()
        guard let dest = CGImageDestinationCreateWithData(out, "public.jpeg" as CFString, 1, nil) else { return nil }
        CGImageDestinationAddImage(dest, cgImage, [kCGImageDestinationLossyCompressionQuality: 0.78] as CFDictionary)
        guard CGImageDestinationFinalize(dest) else { return nil }
        return out as Data
    }

    private nonisolated static func sanitizeFilename(_ raw: String) -> String {
        let base = URL(fileURLWithPath: raw).lastPathComponent
        let cleaned = base
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "\0", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty ? "Phone_File_\(Int(Date().timeIntervalSince1970))" : cleaned
    }

    private static func randomToken(length: Int) -> String {
        let chars = Array("abcdefghjkmnpqrstuvwxyz23456789")
        return String((0..<length).map { _ in chars.randomElement()! })
    }

    private static func detectLocalWiFiIP() -> String? {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return nil }
        defer { freeifaddrs(ifaddr) }

        var preferredEn: String?
        var fallbackPrivate: String?

        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let current = ptr {
            let flags = Int32(current.pointee.ifa_flags)
            let isUp = (flags & IFF_UP) != 0 && (flags & IFF_RUNNING) != 0
            let isLoopback = (flags & IFF_LOOPBACK) != 0

            if isUp && !isLoopback, let sa = current.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET) {
                var hostBuffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(sa, socklen_t(sa.pointee.sa_len), &hostBuffer, socklen_t(hostBuffer.count), nil, 0, NI_NUMERICHOST) == 0 {
                    let ip = String(cString: hostBuffer)
                    let ifName = String(cString: current.pointee.ifa_name)
                    if !ip.hasPrefix("169.254.") {
                        if (ifName == "en0" || ifName == "en1") && Self.isPrivateLAN(ip) {
                            preferredEn = ip
                        } else if Self.isPrivateLAN(ip), fallbackPrivate == nil {
                            fallbackPrivate = ip
                        }
                    }
                }
            }
            ptr = current.pointee.ifa_next
        }

        return preferredEn ?? fallbackPrivate
    }

    private static func isPrivateLAN(_ ip: String) -> Bool {
        if ip.hasPrefix("192.168.") || ip.hasPrefix("10.") { return true }
        if ip.hasPrefix("172.") {
            let parts = ip.split(separator: ".")
            if parts.count >= 2, let second = Int(parts[1]), (16...31).contains(second) {
                return true
            }
        }
        return false
    }

    private nonisolated static func escapeHTML(_ text: String) -> String {
        text
            .replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\"", with: "&quot;")
    }

    private nonisolated static func renderPhoneWebPage(token: String, macName: String) -> String {
        let safeMac = escapeHTML(macName)
        return """
        <!DOCTYPE html>
        <html lang="en">
        <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
        <meta name="theme-color" content="#FAF9F7" media="(prefers-color-scheme: light)">
        <meta name="theme-color" content="#141519" media="(prefers-color-scheme: dark)">
        <title>Send to \(safeMac)</title>
        <style>
          :root {
            --bg: #FAF9F7;
            --surface: #FFFFFF;
            --surface-2: #F3F0EA;
            --border: #E5E0D8;
            --ink: #17181C;
            --ink2: #5A5F6D;
            --ink3: #838896;
            --accent: #D95D39;
            --accent-press: #C14D2B;
            --accent-soft: #FCECE7;
            --teal: #1E7A5F;
            --teal-soft: #E5F4EF;
            --danger: #C93535;
            --danger-soft: #FDECEC;
          }
          @media (prefers-color-scheme: dark) {
            :root {
              --bg: #141519;
              --surface: #1E2027;
              --surface-2: #262932;
              --border: #2E323D;
              --ink: #F3F4F6;
              --ink2: #A6ABB8;
              --ink3: #7A8090;
              --accent: #EE7754;
              --accent-press: #DC6441;
              --accent-soft: rgba(238, 119, 84, 0.16);
              --teal: #3ECF9E;
              --teal-soft: rgba(62, 207, 158, 0.16);
              --danger: #F26464;
              --danger-soft: rgba(242, 100, 100, 0.16);
            }
          }

          * { box-sizing: border-box; margin: 0; padding: 0; -webkit-tap-highlight-color: transparent; }

          body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            background: var(--bg);
            color: var(--ink);
            min-height: 100dvh;
            padding: 18px 16px calc(28px + env(safe-area-inset-bottom));
            max-width: 520px;
            margin: 0 auto;
            -webkit-font-smoothing: antialiased;
          }

          /* Top Device Header (LocalSend clarity) */
          .top-card {
            display: flex;
            align-items: center;
            gap: 13px;
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 18px;
            padding: 14px 16px;
            margin-bottom: 16px;
          }

          .mac-avatar {
            width: 44px;
            height: 44px;
            border-radius: 13px;
            background: var(--teal-soft);
            color: var(--teal);
            display: flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
          }

          .top-meta { flex: 1; min-width: 0; }
          .top-meta h1 {
            font-size: 17px;
            font-weight: 700;
            letter-spacing: -0.015em;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
          }
          .conn-row {
            display: flex;
            align-items: center;
            gap: 6px;
            font-size: 12.5px;
            font-weight: 600;
            color: var(--teal);
            margin-top: 2px;
          }
          .conn-row.offline { color: var(--danger); }
          .pulse-dot {
            width: 7px;
            height: 7px;
            border-radius: 50%;
            background: currentColor;
          }

          /* Segmented Tabs (Send | From Mac) */
          .tabs {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 4px;
            background: var(--surface-2);
            border: 1px solid var(--border);
            border-radius: 13px;
            padding: 4px;
            margin-bottom: 16px;
          }

          .tab-btn {
            height: 40px;
            border: none;
            border-radius: 9.5px;
            background: transparent;
            color: var(--ink2);
            font-size: 14.5px;
            font-weight: 600;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 7px;
            cursor: pointer;
            transition: background 150ms ease, color 150ms ease, transform 120ms ease;
          }
          .tab-btn.active {
            background: var(--surface);
            color: var(--ink);
            box-shadow: 0 1px 4px rgba(0,0,0,0.08);
          }
          .tab-badge {
            min-width: 20px;
            height: 20px;
            padding: 0 6px;
            border-radius: 99px;
            background: var(--accent);
            color: #FFF;
            font-size: 11.5px;
            font-weight: 700;
            display: none;
            align-items: center;
            justify-content: center;
            font-variant-numeric: tabular-nums;
          }
          .tab-badge.show { display: inline-flex; }

          /* Primary Action Cards */
          .action-grid {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 11px;
            margin-bottom: 16px;
          }

          .pick-card {
            border: 1px solid var(--border);
            border-radius: 18px;
            padding: 18px 15px;
            background: var(--surface);
            color: var(--ink);
            text-align: left;
            display: flex;
            flex-direction: column;
            gap: 12px;
            cursor: pointer;
            transition: transform 120ms ease, border-color 140ms ease;
          }
          .pick-card:active { transform: scale(0.97); }
          .pick-card.primary {
            background: var(--accent);
            border-color: var(--accent);
            color: #FFFFFF;
          }
          .pick-icon {
            width: 42px;
            height: 42px;
            border-radius: 12px;
            display: flex;
            align-items: center;
            justify-content: center;
            background: rgba(255,255,255,0.20);
            color: #FFFFFF;
          }
          .pick-card:not(.primary) .pick-icon {
            background: var(--accent-soft);
            color: var(--accent);
          }
          .pick-title { font-size: 15.5px; font-weight: 700; line-height: 1.2; }
          .pick-sub { font-size: 12px; opacity: 0.84; line-height: 1.3; margin-top: 3px; }
          .pick-card:not(.primary) .pick-sub { color: var(--ink2); opacity: 1; }

          /* Section Card */
          .section-card {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 18px;
            padding: 16px;
            margin-bottom: 14px;
          }

          .section-head {
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 12px;
          }
          .section-head h2 { font-size: 14.5px; font-weight: 700; }
          .section-head .meta { font-size: 12px; color: var(--ink2); font-variant-numeric: tabular-nums; }

          .queue-list { display: flex; flex-direction: column; gap: 10px; }

          .item-row {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 10px;
            border-radius: 13px;
            background: var(--bg);
            border: 1px solid var(--border);
            animation: rowIn 190ms cubic-bezier(0.2, 0, 0, 1);
          }
          @keyframes rowIn {
            from { opacity: 0; transform: translateY(6px); }
            to { opacity: 1; transform: translateY(0); }
          }

          .thumb {
            width: 48px;
            height: 48px;
            border-radius: 10px;
            object-fit: cover;
            background: var(--accent-soft);
            color: var(--accent);
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 11px;
            font-weight: 800;
            flex-shrink: 0;
            overflow: hidden;
          }
          .thumb img { width: 100%; height: 100%; object-fit: cover; display: block; }

          .item-info { flex: 1; min-width: 0; }
          .item-name {
            font-size: 14px;
            font-weight: 600;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
          }
          .item-sub {
            font-size: 12px;
            color: var(--ink2);
            margin-top: 2px;
            font-variant-numeric: tabular-nums;
          }
          .item-sub.ok { color: var(--teal); font-weight: 600; }
          .item-sub.err { color: var(--danger); font-weight: 600; }

          .bar-track {
            height: 5px;
            border-radius: 99px;
            background: var(--border);
            overflow: hidden;
            margin-top: 6px;
          }
          .bar-fill {
            height: 100%;
            width: 0%;
            background: var(--accent);
            border-radius: 99px;
            transition: width 100ms linear;
          }

          .status-badge {
            width: 30px;
            height: 30px;
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
          }
          .status-badge.done { background: var(--teal-soft); color: var(--teal); }
          .status-badge.err { background: var(--danger-soft); color: var(--danger); }

          .btn-save {
            height: 36px;
            padding: 0 14px;
            border-radius: 10px;
            border: none;
            background: var(--accent);
            color: #FFFFFF;
            font-size: 13.5px;
            font-weight: 700;
            text-decoration: none;
            display: inline-flex;
            align-items: center;
            gap: 5px;
            flex-shrink: 0;
            cursor: pointer;
          }
          .btn-save.saved {
            background: var(--teal-soft);
            color: var(--teal);
          }

          .btn-ghost {
            height: 30px;
            padding: 0 10px;
            border-radius: 8px;
            border: 1px solid var(--border);
            background: var(--surface-2);
            color: var(--ink);
            font-size: 12px;
            font-weight: 600;
            cursor: pointer;
          }

          .empty-box {
            text-align: center;
            padding: 26px 14px;
            color: var(--ink2);
          }
          .empty-icon {
            width: 48px;
            height: 48px;
            border-radius: 50%;
            background: var(--surface-2);
            color: var(--ink3);
            display: inline-flex;
            align-items: center;
            justify-content: center;
            margin-bottom: 10px;
          }
          .empty-box h3 { font-size: 15px; font-weight: 700; color: var(--ink); margin-bottom: 4px; }
          .empty-box p { font-size: 13px; line-height: 1.4; }

          .privacy-note {
            text-align: center;
            font-size: 12px;
            color: var(--ink3);
            margin-top: 8px;
          }

          .panel { display: none; }
          .panel.active { display: block; }
        </style>
        </head>
        <body>
          <div class="top-card">
            <div class="mac-avatar">
              <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
                <rect x="2" y="4" width="20" height="14" rx="2"/>
                <path d="M2 20h20"/>
              </svg>
            </div>
            <div class="top-meta">
              <h1 id="macTitle">\(safeMac)</h1>
              <div id="connRow" class="conn-row">
                <span class="pulse-dot"></span>
                <span id="connLabel">Connected on local Wi-Fi</span>
              </div>
            </div>
          </div>

          <div class="tabs" role="tablist">
            <button id="tabSend" class="tab-btn active" onclick="switchTab('send')">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3"><path d="M12 19V5m0 0l-5 5m5-5l5 5"/></svg>
              Send to Mac
            </button>
            <button id="tabReceive" class="tab-btn" onclick="switchTab('receive')">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3"><path d="M12 5v14m0 0l-5-5m5 5l5-5"/></svg>
              From Mac
              <span id="fromMacBadge" class="tab-badge">0</span>
            </button>
          </div>

          <!-- SEND PANEL -->
          <div id="panelSend" class="panel active">
            <input id="mediaPicker" type="file" accept="image/*,video/*" multiple style="display:none">
            <input id="anyPicker" type="file" multiple style="display:none">

            <div class="action-grid">
              <button class="pick-card primary" onclick="document.getElementById('mediaPicker').click()">
                <div class="pick-icon">
                  <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1"><rect x="3" y="5" width="18" height="14" rx="2"/><circle cx="8.5" cy="10.5" r="1.5"/><path d="M21 15l-5-5L5 21"/></svg>
                </div>
                <div>
                  <div class="pick-title">Photos &amp; Videos</div>
                  <div class="pick-sub">Opens your gallery directly</div>
                </div>
              </button>

              <button class="pick-card" onclick="document.getElementById('anyPicker').click()">
                <div class="pick-icon">
                  <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/></svg>
                </div>
                <div>
                  <div class="pick-title">Files &amp; Docs</div>
                  <div class="pick-sub">PDFs, music, or any file</div>
                </div>
              </button>
            </div>

            <div id="queueCard" class="section-card" style="display:none">
              <div class="section-head">
                <h2 id="queueTitle">Transfers</h2>
                <button id="clearQueueBtn" class="btn-ghost" onclick="clearFinished()" style="display:none">Clear</button>
              </div>
              <div id="queueList" class="queue-list"></div>
            </div>

            <div id="sendEmptyHint" class="section-card">
              <div class="empty-box">
                <div class="empty-icon">
                  <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 19V5m0 0l-5 5m5-5l5 5"/></svg>
                </div>
                <h3>Ready to send</h3>
                <p>Tap Photos &amp; Videos above. Everything saves straight into your Mac's Downloads folder at full quality.</p>
              </div>
            </div>
          </div>

          <!-- RECEIVE PANEL -->
          <div id="panelReceive" class="panel">
            <div class="section-card">
              <div class="section-head">
                <h2>Ready from \(safeMac)</h2>
                <button id="saveAllBtn" class="btn-ghost" onclick="saveAllFromMac()" style="display:none">Save All</button>
              </div>
              <div id="macFiles" class="queue-list">
                <div class="empty-box">
                  <div class="empty-icon">
                    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 5v14m0 0l-5-5m5 5l5-5"/></svg>
                  </div>
                  <h3>Waiting for files from Mac</h3>
                  <p>Drag files onto the Android File Transfer window on your Mac and they will appear here automatically.</p>
                </div>
              </div>
            </div>
          </div>

          <div class="privacy-note">Direct Wi-Fi transfer. Nothing is uploaded to the internet.</div>

          <script>
            const TOKEN = "\(token)";
            let currentTab = "send";
            let uploadQueue = [];
            let isUploading = false;
            let latestMacFiles = [];
            let savedMacIDs = new Set();

            function switchTab(tab) {
              currentTab = tab;
              document.getElementById("tabSend").classList.toggle("active", tab === "send");
              document.getElementById("tabReceive").classList.toggle("active", tab === "receive");
              document.getElementById("panelSend").classList.toggle("active", tab === "send");
              document.getElementById("panelReceive").classList.toggle("active", tab === "receive");
            }

            function fmtSize(bytes) {
              if (!bytes || bytes < 1024) return (bytes || 0) + " B";
              const units = ["KB", "MB", "GB"];
              let v = bytes / 1024, i = 0;
              while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
              return v.toFixed(v >= 10 ? 1 : 2) + " " + units[i];
            }

            function extOf(name) {
              const idx = name.lastIndexOf(".");
              if (idx < 0) return "FILE";
              let e = name.slice(idx + 1).toUpperCase();
              if (e === "JPEG") e = "JPG";
              return e.slice(0, 4);
            }

            function enqueueFiles(fileList) {
              const files = Array.from(fileList || []);
              if (!files.length) return;
              document.getElementById("sendEmptyHint").style.display = "none";
              document.getElementById("queueCard").style.display = "block";

              for (const file of files) {
                const isImg = file.type && file.type.startsWith("image/");
                const item = {
                  id: "u_" + Math.random().toString(36).slice(2, 9),
                  file,
                  name: file.name,
                  size: file.size,
                  previewURL: isImg ? URL.createObjectURL(file) : null,
                  status: "queued",
                  pct: 0,
                  error: null
                };
                uploadQueue.unshift(item);
                prependQueueRow(item);
              }
              updateQueueHeader();
              processUploadQueue();
            }

            function prependQueueRow(item) {
              const list = document.getElementById("queueList");
              const row = document.createElement("div");
              row.className = "item-row";
              row.id = item.id;

              const thumb = document.createElement("div");
              thumb.className = "thumb";
              if (item.previewURL) {
                const img = document.createElement("img");
                img.src = item.previewURL;
                thumb.appendChild(img);
              } else {
                thumb.textContent = extOf(item.name);
              }

              const info = document.createElement("div");
              info.className = "item-info";
              const nameEl = document.createElement("div");
              nameEl.className = "item-name";
              nameEl.textContent = item.name;
              const subEl = document.createElement("div");
              subEl.className = "item-sub";
              subEl.textContent = fmtSize(item.size) + " - Waiting...";
              const track = document.createElement("div");
              track.className = "bar-track";
              const fill = document.createElement("div");
              fill.className = "bar-fill";
              track.appendChild(fill);
              info.append(nameEl, subEl, track);

              const badge = document.createElement("div");
              badge.className = "status-badge";

              row.append(thumb, info, badge);
              list.prepend(row);
            }

            function updateQueueHeader() {
              const done = uploadQueue.filter((x) => x.status === "done").length;
              const active = uploadQueue.filter((x) => x.status === "sending" || x.status === "queued").length;
              const title = document.getElementById("queueTitle");
              if (active > 0) {
                title.textContent = "Sending to Mac (" + done + " of " + uploadQueue.length + " done)";
              } else {
                title.textContent = "Saved to Mac Downloads (" + done + ")";
              }
              document.getElementById("clearQueueBtn").style.display = (active === 0 && uploadQueue.length > 0) ? "inline-block" : "none";
            }

            function clearFinished() {
              uploadQueue.forEach((x) => { if (x.previewURL) URL.revokeObjectURL(x.previewURL); });
              uploadQueue = [];
              document.getElementById("queueList").innerHTML = "";
              document.getElementById("queueCard").style.display = "none";
              document.getElementById("sendEmptyHint").style.display = "block";
            }

            async function processUploadQueue() {
              if (isUploading) return;
              isUploading = true;
              while (true) {
                const next = [...uploadQueue].reverse().find((x) => x.status === "queued");
                if (!next) break;
                next.status = "sending";
                updateQueueHeader();
                await uploadOne(next);
                updateQueueHeader();
              }
              isUploading = false;
            }

            function uploadOne(item) {
              return new Promise((resolve) => {
                const row = document.getElementById(item.id);
                const sub = row.querySelector(".item-sub");
                const fill = row.querySelector(".bar-fill");
                const track = row.querySelector(".bar-track");
                const badge = row.querySelector(".status-badge");
                const startedAt = Date.now();

                const xhr = new XMLHttpRequest();
                xhr.open("POST", "/api/upload?t=" + encodeURIComponent(TOKEN) + "&name=" + encodeURIComponent(item.name));
                xhr.upload.onprogress = (e) => {
                  if (e.lengthComputable && e.total > 0) {
                    const pct = Math.min(100, Math.round((e.loaded / e.total) * 100));
                    const secs = Math.max((Date.now() - startedAt) / 1000, 0.1);
                    const mbps = (e.loaded / 1048576) / secs;
                    fill.style.width = pct + "%";
                    sub.textContent = pct + "% - " + fmtSize(item.size) + (mbps >= 0.5 ? " (" + mbps.toFixed(1) + " MB/s)" : "");
                  }
                };
                xhr.onload = () => {
                  track.style.display = "none";
                  if (xhr.status >= 200 && xhr.status < 300) {
                    item.status = "done";
                    sub.className = "item-sub ok";
                    sub.textContent = "Saved to Downloads - " + fmtSize(item.size);
                    badge.className = "status-badge done";
                    badge.innerHTML = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"><path d="M5 13l4 4L19 7"/></svg>';
                  } else {
                    item.status = "error";
                    sub.className = "item-sub err";
                    sub.textContent = "Could not send. Try again.";
                    badge.className = "status-badge err";
                    badge.textContent = "!";
                  }
                  resolve();
                };
                xhr.onerror = () => {
                  track.style.display = "none";
                  item.status = "error";
                  sub.className = "item-sub err";
                  sub.textContent = "Lost Wi-Fi connection.";
                  badge.className = "status-badge err";
                  badge.textContent = "!";
                  resolve();
                };
                xhr.send(item.file);
              });
            }

            document.getElementById("mediaPicker").addEventListener("change", (e) => {
              enqueueFiles(e.target.files);
              e.target.value = "";
            });
            document.getElementById("anyPicker").addEventListener("change", (e) => {
              enqueueFiles(e.target.files);
              e.target.value = "";
            });

            function renderMacFiles(files) {
              const badge = document.getElementById("fromMacBadge");
              const saveAllBtn = document.getElementById("saveAllBtn");
              badge.textContent = files.length;
              badge.classList.toggle("show", files.length > 0);
              saveAllBtn.style.display = files.length > 1 ? "inline-block" : "none";

              const container = document.getElementById("macFiles");
              if (!files.length) {
                container.innerHTML =
                  '<div class="empty-box">' +
                    '<div class="empty-icon"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 5v14m0 0l-5-5m5 5l5-5"/></svg></div>' +
                    '<h3>Waiting for files from Mac</h3>' +
                    '<p>Drag files onto the Android File Transfer window on your Mac and they will appear here automatically.</p>' +
                  '</div>';
                return;
              }

              container.innerHTML = "";
              for (const item of files) {
                const row = document.createElement("div");
                row.className = "item-row";

                const thumb = document.createElement("div");
                thumb.className = "thumb";
                if (item.isImage) {
                  const img = document.createElement("img");
                  img.src = "/api/thumb/" + encodeURIComponent(item.id) + "?t=" + encodeURIComponent(TOKEN);
                  img.alt = "";
                  thumb.appendChild(img);
                } else {
                  thumb.textContent = item.ext || "FILE";
                }

                const info = document.createElement("div");
                info.className = "item-info";
                const nameEl = document.createElement("div");
                nameEl.className = "item-name";
                nameEl.textContent = item.name;
                const subEl = document.createElement("div");
                subEl.className = "item-sub";
                subEl.textContent = item.formattedSize;
                info.append(nameEl, subEl);

                const isSaved = savedMacIDs.has(item.id);
                const btn = document.createElement("a");
                btn.className = "btn-save" + (isSaved ? " saved" : "");
                btn.href = "/api/download/" + encodeURIComponent(item.id) + "?t=" + encodeURIComponent(TOKEN);
                btn.setAttribute("download", item.name);
                btn.textContent = isSaved ? "Saved" : "Save";
                btn.addEventListener("click", () => {
                  savedMacIDs.add(item.id);
                  btn.className = "btn-save saved";
                  btn.textContent = "Saved";
                });

                row.append(thumb, info, btn);
                container.appendChild(row);
              }
            }

            function saveAllFromMac() {
              latestMacFiles.forEach((item, idx) => {
                setTimeout(() => {
                  const a = document.createElement("a");
                  a.href = "/api/download/" + encodeURIComponent(item.id) + "?t=" + encodeURIComponent(TOKEN);
                  a.download = item.name;
                  document.body.appendChild(a);
                  a.click();
                  a.remove();
                  savedMacIDs.add(item.id);
                }, idx * 350);
              });
              setTimeout(() => renderMacFiles(latestMacFiles), latestMacFiles.length * 350 + 100);
            }

            let lastSignature = "";
            let pollInFlight = false;
            let consecutiveFailures = 0;

            async function pollMac() {
              if (pollInFlight) return;
              pollInFlight = true;
              const connRow = document.getElementById("connRow");
              const connLabel = document.getElementById("connLabel");
              const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
              const timer = controller ? setTimeout(() => controller.abort(), 4500) : null;
              try {
                const res = await fetch(
                  "/api/files?t=" + encodeURIComponent(TOKEN),
                  { cache: "no-store", signal: controller ? controller.signal : undefined }
                );
                if (!res.ok) throw new Error("status " + res.status);
                const data = await res.json();
                consecutiveFailures = 0;
                connRow.classList.remove("offline");
                connLabel.textContent = "Connected on local Wi-Fi";
                const files = data.files || [];
                const sig = files.map((f) => f.id + ":" + f.size).join("|");
                if (sig !== lastSignature) {
                  lastSignature = sig;
                  latestMacFiles = files;
                  renderMacFiles(files);
                }
              } catch (_) {
                consecutiveFailures += 1;
                if (consecutiveFailures >= 3) {
                  connRow.classList.add("offline");
                  connLabel.textContent = "Reconnecting to Mac...";
                }
              } finally {
                if (timer) clearTimeout(timer);
                pollInFlight = false;
              }
            }

            pollMac();
            setInterval(pollMac, 2000);
            document.addEventListener("visibilitychange", () => {
              if (!document.hidden) pollMac();
            });
            window.addEventListener("focus", pollMac);
            window.addEventListener("pageshow", pollMac);
            window.addEventListener("online", pollMac);
          </script>
        </body>
        </html>
        """
    }
}
