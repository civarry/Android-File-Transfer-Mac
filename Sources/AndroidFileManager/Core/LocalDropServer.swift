import AppKit
import Foundation
import Network

struct SharedDropFile: Identifiable, Equatable {
    let id: String
    let url: URL
    let name: String
    let size: Int64

    var formattedSize: String {
        ByteCountFormatter.string(fromByteCount: size, countStyle: .file)
    }
}

struct ReceivedDropItem: Identifiable, Equatable {
    let id = UUID()
    let name: String
    let savedURL: URL
    let size: Int64
    let receivedAt: Date

    var formattedSize: String {
        ByteCountFormatter.string(fromByteCount: size, countStyle: .file)
    }
}

private final class DropStateBox: @unchecked Sendable {
    private let lock = NSLock()
    private var token: String = ""
    private var files: [SharedDropFile] = []

    func update(token: String, files: [SharedDropFile]) {
        lock.lock()
        self.token = token
        self.files = files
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
}

/// Lightweight local-Wi-Fi HTTP server for zero-setup "Quick Camera Drop":
/// scan the QR code with any phone's normal Camera app to send photos/files straight
/// to Mac Downloads or download files dropped from the Mac.
@MainActor
final class LocalDropServer: ObservableObject {
    @Published var isRunning: Bool = false
    @Published var shareURLString: String = ""
    @Published var qrImage: NSImage?
    @Published var sharedFiles: [SharedDropFile] = []
    @Published var receivedItems: [ReceivedDropItem] = []
    @Published var statusError: String?

    private var listener: NWListener?
    private let queue = DispatchQueue(label: "com.cjcarito.AndroidFileManager.LocalDropServer", qos: .userInitiated)
    private var sessionToken: String = ""
    private var port: UInt16 = 0
    private var hostIP: String = ""

    // Thread-safe snapshot for network queue access
    private nonisolated let stateBox = DropStateBox()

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
                        }
                    case .failed(let error):
                        self.isRunning = false
                        self.statusError = "Could not start local Wi-Fi drop: \(error.localizedDescription)"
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
            statusError = "Could not start local Wi-Fi drop: \(error.localizedDescription)"
            isRunning = false
        }
    }

    func stop() {
        listener?.cancel()
        listener = nil
        isRunning = false
    }

    func addSharedFiles(_ urls: [URL]) {
        for url in urls {
            guard url.isFileURL else { continue }
            var isDir: ObjCBool = false
            guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir), !isDir.boolValue else {
                continue
            }
            if sharedFiles.contains(where: { $0.url.path == url.path }) {
                continue
            }
            let attrs = try? FileManager.default.attributesOfItem(atPath: url.path)
            let size = (attrs?[.size] as? NSNumber)?.int64Value ?? 0
            let item = SharedDropFile(
                id: Self.randomToken(length: 8),
                url: url,
                name: url.lastPathComponent,
                size: size
            )
            sharedFiles.append(item)
        }
        updateSnapshots()
    }

    func removeSharedFile(_ item: SharedDropFile) {
        sharedFiles.removeAll { $0.id == item.id }
        updateSnapshots()
    }

    func clearReceivedItems() {
        receivedItems.removeAll()
    }

    private func updateSnapshots() {
        stateBox.update(token: sessionToken, files: sharedFiles)
    }

    private nonisolated func currentToken() -> String {
        stateBox.currentToken()
    }

    private nonisolated func currentSharedFiles() -> [SharedDropFile] {
        stateBox.currentFiles()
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

        let expectedToken = currentToken()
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

        if method == "GET" && path == "/" {
            let html = Self.renderPhoneWebPage(token: expectedToken)
            sendSimpleResponse(
                connection: connection,
                status: "200 OK",
                contentType: "text/html; charset=utf-8",
                body: Data(html.utf8)
            )
            return
        }

        if method == "GET" && path == "/api/files" {
            let items = currentSharedFiles().map { file -> [String: Any] in
                [
                    "id": file.id,
                    "name": file.name,
                    "size": file.size,
                    "formattedSize": file.formattedSize
                ]
            }
            let json = (try? JSONSerialization.data(withJSONObject: ["files": items])) ?? Data("{\"files\":[]}".utf8)
            sendSimpleResponse(
                connection: connection,
                status: "200 OK",
                contentType: "application/json; charset=utf-8",
                body: json
            )
            return
        }

        if method == "GET" && path.hasPrefix("/api/download/") {
            let fileID = String(path.dropFirst("/api/download/".count))
            guard let match = currentSharedFiles().first(where: { $0.id == fileID }) else {
                sendSimpleResponse(connection: connection, status: "404 Not Found", contentType: "text/plain", body: Data("File not found".utf8))
                return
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

    // MARK: - Streaming Upload (Phone -> Mac Downloads)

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

        var written: Int64 = 0
        if !bodyPrefix.isEmpty {
            let toWriteCount = contentLength > 0 ? min(Int64(bodyPrefix.count), contentLength) : Int64(bodyPrefix.count)
            let slice = bodyPrefix.prefix(Int(toWriteCount))
            do {
                try handle.write(contentsOf: slice)
                written += Int64(slice.count)
            } catch {
                try? handle.close()
                try? FileManager.default.removeItem(at: targetURL)
                sendSimpleResponse(connection: connection, status: "500 Internal Server Error", contentType: "text/plain", body: Data("Write failed".utf8))
                return
            }
        }

        if written >= contentLength {
            finishUpload(handle: handle, targetURL: targetURL, size: written, connection: connection)
            return
        }

        receiveUploadChunk(
            connection: connection,
            handle: handle,
            targetURL: targetURL,
            remaining: contentLength - written,
            totalSize: contentLength
        )
    }

    private nonisolated func receiveUploadChunk(
        connection: NWConnection,
        handle: FileHandle,
        targetURL: URL,
        remaining: Int64,
        totalSize: Int64
    ) {
        let maxChunk = Int(min(remaining, 131_072))
        connection.receive(minimumIncompleteLength: 1, maximumLength: maxChunk) { [weak self] data, _, isComplete, error in
            guard let self else {
                try? handle.close()
                connection.cancel()
                return
            }
            if error != nil {
                try? handle.close()
                try? FileManager.default.removeItem(at: targetURL)
                connection.cancel()
                return
            }

            var newRemaining = remaining
            if let data, !data.isEmpty {
                let slice = data.prefix(Int(min(Int64(data.count), remaining)))
                do {
                    try handle.write(contentsOf: slice)
                    newRemaining -= Int64(slice.count)
                } catch {
                    try? handle.close()
                    try? FileManager.default.removeItem(at: targetURL)
                    self.sendSimpleResponse(connection: connection, status: "500 Internal Server Error", contentType: "text/plain", body: Data("Write failed".utf8))
                    return
                }
            }

            if newRemaining <= 0 {
                self.finishUpload(handle: handle, targetURL: targetURL, size: totalSize, connection: connection)
            } else if isComplete {
                try? handle.close()
                try? FileManager.default.removeItem(at: targetURL)
                self.sendSimpleResponse(connection: connection, status: "400 Bad Request", contentType: "text/plain", body: Data("Incomplete upload".utf8))
            } else {
                self.receiveUploadChunk(
                    connection: connection,
                    handle: handle,
                    targetURL: targetURL,
                    remaining: newRemaining,
                    totalSize: totalSize
                )
            }
        }
    }

    private nonisolated func finishUpload(
        handle: FileHandle,
        targetURL: URL,
        size: Int64,
        connection: NWConnection
    ) {
        try? handle.close()
        let savedName = targetURL.lastPathComponent
        Task { @MainActor [weak self] in
            guard let self else { return }
            let record = ReceivedDropItem(name: savedName, savedURL: targetURL, size: size, receivedAt: Date())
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
            connection.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in
                connection.cancel()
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
        connection.send(content: full, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in
            connection.cancel()
        })
    }

    // MARK: - Helpers & Mobile Web UI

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

    private nonisolated static func renderPhoneWebPage(token: String) -> String {
        """
        <!DOCTYPE html>
        <html lang="en">
        <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0">
        <title>Android File Transfer - Quick Wi-Fi Drop</title>
        <style>
          :root {
            --bg: #FAF9F7;
            --card: #FFFFFF;
            --border: #E4DFD7;
            --ink: #17181C;
            --ink2: #555966;
            --accent: #D95D39;
            --accent-soft: #FCECE7;
            --teal: #1E7A5F;
            --teal-soft: #E5F4EF;
          }
          @media (prefers-color-scheme: dark) {
            :root {
              --bg: #17181C;
              --card: #202228;
              --border: #2E323D;
              --ink: #F3F4F6;
              --ink2: #A5AAB8;
              --accent: #EE7754;
              --accent-soft: rgba(238, 119, 84, 0.16);
              --teal: #3ECF9E;
              --teal-soft: rgba(62, 207, 158, 0.16);
            }
          }
          * { box-sizing: border-box; margin: 0; padding: 0; }
          body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            background: var(--bg);
            color: var(--ink);
            padding: 20px 16px 40px;
            max-width: 520px;
            margin: 0 auto;
          }
          .header { margin-bottom: 18px; }
          .badge {
            display: inline-flex; align-items: center; gap: 6px;
            padding: 5px 10px; border-radius: 99px;
            background: var(--teal-soft); color: var(--teal);
            font-size: 12px; font-weight: 700; margin-bottom: 8px;
          }
          .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--teal); }
          h1 { font-size: 22px; font-weight: 700; letter-spacing: -0.02em; }
          .sub { font-size: 14px; color: var(--ink2); margin-top: 4px; line-height: 1.4; }
          .card {
            background: var(--card); border: 1px solid var(--border);
            border-radius: 16px; padding: 18px; margin-bottom: 16px;
          }
          .card h2 { font-size: 16px; font-weight: 700; margin-bottom: 6px; }
          .card p { font-size: 13.5px; color: var(--ink2); line-height: 1.4; margin-bottom: 14px; }
          .btn-primary {
            width: 100%; height: 50px; border: none; border-radius: 12px;
            background: var(--accent); color: #FFFFFF;
            font-size: 16px; font-weight: 700; cursor: pointer;
          }
          .btn-primary:disabled { opacity: 0.6; }
          .progress-wrap { margin-top: 14px; display: none; }
          .progress-label { font-size: 13px; font-weight: 600; margin-bottom: 6px; }
          .track { height: 7px; border-radius: 99px; background: var(--border); overflow: hidden; }
          .fill { height: 100%; width: 0%; background: var(--accent); transition: width 0.15s ease; }
          .status-ok {
            margin-top: 12px; padding: 10px 12px; border-radius: 10px;
            background: var(--teal-soft); color: var(--teal);
            font-size: 13.5px; font-weight: 600; display: none;
          }
          .file-list { display: flex; flex-direction: column; gap: 8px; }
          .file-row {
            display: flex; align-items: center; justify-content: space-between; gap: 10px;
            padding: 12px; border-radius: 11px; border: 1px solid var(--border);
          }
          .file-name { font-size: 14px; font-weight: 600; word-break: break-word; }
          .file-size { font-size: 12px; color: var(--ink2); margin-top: 2px; }
          .btn-dl {
            flex-shrink: 0; padding: 9px 14px; border-radius: 9px;
            background: var(--accent-soft); color: var(--accent);
            font-size: 13.5px; font-weight: 700; text-decoration: none;
          }
          .empty { font-size: 13.5px; color: var(--ink2); padding: 6px 0; }
        </style>
        </head>
        <body>
          <div class="header">
            <div class="badge"><span class="dot"></span>Connected on local Wi-Fi</div>
            <h1>Send &amp; Receive with Mac</h1>
            <div class="sub">Files travel directly over your Wi-Fi and never leave your home network.</div>
          </div>

          <div class="card">
            <h2>Send to your Mac</h2>
            <p>Pick photos, videos, or documents from your phone. They save straight into your Mac Downloads folder.</p>
            <input id="picker" type="file" multiple style="display:none">
            <button id="sendBtn" class="btn-primary" onclick="document.getElementById('picker').click()">
              Choose Photos or Files
            </button>
            <div id="progWrap" class="progress-wrap">
              <div id="progLabel" class="progress-label">Sending...</div>
              <div class="track"><div id="progFill" class="fill"></div></div>
            </div>
            <div id="okBox" class="status-ok"></div>
          </div>

          <div class="card">
            <h2>Files from your Mac</h2>
            <div id="macFiles" class="file-list">
              <div class="empty">No files shared from your Mac yet.</div>
            </div>
          </div>

          <script>
            const TOKEN = "\(token)";
            const picker = document.getElementById("picker");
            const sendBtn = document.getElementById("sendBtn");
            const progWrap = document.getElementById("progWrap");
            const progLabel = document.getElementById("progLabel");
            const progFill = document.getElementById("progFill");
            const okBox = document.getElementById("okBox");

            picker.addEventListener("change", async () => {
              const files = Array.from(picker.files || []);
              if (!files.length) return;
              sendBtn.disabled = true;
              okBox.style.display = "none";
              progWrap.style.display = "block";
              let done = 0;

              for (const f of files) {
                await new Promise((resolve, reject) => {
                  const xhr = new XMLHttpRequest();
                  xhr.open("POST", "/api/upload?t=" + encodeURIComponent(TOKEN) + "&name=" + encodeURIComponent(f.name));
                  xhr.upload.onprogress = (e) => {
                    if (e.lengthComputable) {
                      const pct = Math.round((e.loaded / e.total) * 100);
                      progLabel.textContent = "Sending " + (done + 1) + " of " + files.length + ": " + f.name + " (" + pct + "%)";
                      progFill.style.width = pct + "%";
                    }
                  };
                  xhr.onload = () => (xhr.status >= 200 && xhr.status < 300) ? resolve() : reject(new Error("Upload failed"));
                  xhr.onerror = () => reject(new Error("Network error"));
                  xhr.send(f);
                }).catch((err) => {
                  progLabel.textContent = "Could not send " + f.name + ": " + err.message;
                });
                done += 1;
              }

              progWrap.style.display = "none";
              okBox.textContent = "Saved " + done + (done === 1 ? " file" : " files") + " to your Mac Downloads folder.";
              okBox.style.display = "block";
              sendBtn.disabled = false;
              picker.value = "";
            });

            async function refreshMacFiles() {
              try {
                const res = await fetch("/api/files?t=" + encodeURIComponent(TOKEN));
                if (!res.ok) return;
                const data = await res.json();
                const list = document.getElementById("macFiles");
                if (!data.files || data.files.length === 0) {
                  list.innerHTML = '<div class="empty">Drop files on your Mac window to download them here.</div>';
                  return;
                }
                list.innerHTML = data.files.map((item) =>
                  '<div class="file-row">' +
                    '<div><div class="file-name"></div><div class="file-size"></div></div>' +
                    '<a class="btn-dl" href="/api/download/' + encodeURIComponent(item.id) + '?t=' + encodeURIComponent(TOKEN) + '">Download</a>' +
                  '</div>'
                ).join("");
                const rows = list.querySelectorAll(".file-row");
                data.files.forEach((item, idx) => {
                  rows[idx].querySelector(".file-name").textContent = item.name;
                  rows[idx].querySelector(".file-size").textContent = item.formattedSize;
                });
              } catch (_) {}
            }

            refreshMacFiles();
            setInterval(refreshMacFiles, 2500);
          </script>
        </body>
        </html>
        """
    }
}
