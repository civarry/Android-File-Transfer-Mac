import AppKit
import Foundation

/// Handles Android 11+ Wireless Debugging QR pairing (`WIFI:T:ADB;S:...;P:...;;`)
/// using native macOS Bonjour mDNS discovery (`_adb-tls-pairing._tcp.` and `_adb-tls-connect._tcp.`)
/// plus manual 6-digit pairing code fallback.
@MainActor
final class WirelessPairingManager: NSObject, ObservableObject {
    enum PairingState: Equatable {
        case idle
        case listening
        case pairing(String)
        case waitingForConnect(String)
        case connecting(String)
        case connected(String)
        case error(String)
    }

    @Published var state: PairingState = .idle
    @Published var qrImage: NSImage?
    @Published var qrPayload: String = ""
    @Published var serviceName: String = ""
    @Published var discoveredConnectEndpoints: [String] = []

    private var password: String = ""
    private var pairingBrowser: NetServiceBrowser?
    private var connectBrowser: NetServiceBrowser?
    private var resolvingServices: Set<NetService> = []
    private var attemptedPairingEndpoints: Set<String> = []
    private var attemptedConnectEndpoints: Set<String> = []
    private var isActive: Bool = false

    private weak var adbManager: ADBManager?

    func start(adbManager: ADBManager) {
        self.adbManager = adbManager
        if isActive && qrImage != nil {
            return
        }
        isActive = true
        regenerateQRCode()
        startBrowsers()
    }

    func stop() {
        isActive = false
        stopBrowsers()
        state = .idle
    }

    func regenerateQRCode() {
        // Android 11+ Wireless Debugging QR scanner expects the `WIFI:T:ADB;S:...;P:...;;` schema.
        // Using the `studio-` prefix matches Android Studio and is accepted across all OEMs.
        let newService = "studio-" + Self.randomToken(length: 10)
        let newPassword = Self.randomToken(length: 10)
        serviceName = newService
        password = newPassword
        qrPayload = "WIFI:T:ADB;S:\(newService);P:\(newPassword);;"
        qrImage = QRCodeGenerator.makeImage(from: qrPayload, size: 360)
        attemptedPairingEndpoints.removeAll()
        if isActive {
            state = .listening
        }
    }

    func pairWithCode(hostPort: String, pairingCode: String, connectHostPort: String = "") async {
        guard let adbManager else { return }
        let cleanHostPort = hostPort.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanCode = pairingCode.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanConnect = connectHostPort.trimmingCharacters(in: .whitespacesAndNewlines)

        guard !cleanHostPort.isEmpty, cleanHostPort.contains(":") else {
            state = .error("Enter the IP address and port shown on your phone (for example, 192.168.1.24:37421).")
            return
        }
        guard cleanCode.count >= 6 else {
            state = .error("Enter the 6-digit pairing code shown on your phone.")
            return
        }

        state = .pairing("Pairing with \(cleanHostPort)...")
        do {
            let output = try await adbManager.pairWireless(hostPort: cleanHostPort, code: cleanCode)
            if output.localizedCaseInsensitiveContains("Successfully paired") {
                if !cleanConnect.isEmpty, cleanConnect.contains(":") {
                    await connectEndpoint(cleanConnect)
                } else if let known = discoveredConnectEndpoints.first {
                    await connectEndpoint(known)
                } else {
                    state = .waitingForConnect("Paired! Connecting to your phone over Wi-Fi...")
                    // Restart connect browser to pick up fresh mDNS advertisements immediately.
                    restartConnectBrowser()
                }
            } else {
                state = .error("Pairing failed: \(output.trimmingCharacters(in: .whitespacesAndNewlines))")
            }
        } catch {
            state = .error(Self.friendlyNetworkError(error.localizedDescription))
        }
    }

    func connectEndpoint(_ endpoint: String) async {
        guard let adbManager else { return }
        state = .connecting("Connecting to \(endpoint)...")
        do {
            let output = try await adbManager.connectWireless(hostPort: endpoint)
            if output.localizedCaseInsensitiveContains("connected to")
                || output.localizedCaseInsensitiveContains("already connected") {
                state = .connected("Connected over Wi-Fi")
                await adbManager.refreshDevices(forceMetadataRefresh: true)
            } else {
                state = .error("Could not connect: \(output.trimmingCharacters(in: .whitespacesAndNewlines))")
            }
        } catch {
            state = .error(Self.friendlyNetworkError(error.localizedDescription))
        }
    }

    // MARK: - Bonjour mDNS Discovery

    private func startBrowsers() {
        stopBrowsers()
        attemptedConnectEndpoints.removeAll()
        discoveredConnectEndpoints.removeAll()

        let pBrowser = NetServiceBrowser()
        pBrowser.delegate = self
        pBrowser.includesPeerToPeer = true
        pBrowser.searchForServices(ofType: "_adb-tls-pairing._tcp.", inDomain: "local.")
        pairingBrowser = pBrowser

        let cBrowser = NetServiceBrowser()
        cBrowser.delegate = self
        cBrowser.includesPeerToPeer = true
        cBrowser.searchForServices(ofType: "_adb-tls-connect._tcp.", inDomain: "local.")
        connectBrowser = cBrowser
    }

    private func restartConnectBrowser() {
        connectBrowser?.stop()
        connectBrowser?.delegate = nil
        connectBrowser = nil
        attemptedConnectEndpoints.removeAll()

        let cBrowser = NetServiceBrowser()
        cBrowser.delegate = self
        cBrowser.includesPeerToPeer = true
        cBrowser.searchForServices(ofType: "_adb-tls-connect._tcp.", inDomain: "local.")
        connectBrowser = cBrowser
    }

    private func stopBrowsers() {
        pairingBrowser?.stop()
        pairingBrowser?.delegate = nil
        pairingBrowser = nil

        connectBrowser?.stop()
        connectBrowser?.delegate = nil
        connectBrowser = nil

        for svc in resolvingServices {
            svc.stop()
            svc.delegate = nil
        }
        resolvingServices.removeAll()
    }

    private func handleResolvedPairingService(name: String, endpoint: String) {
        guard isActive, !serviceName.isEmpty else { return }
        // Android advertises the exact serviceName encoded in the QR code once scanned.
        guard name.caseInsensitiveCompare(serviceName) == .orderedSame else { return }
        guard !attemptedPairingEndpoints.contains(endpoint) else { return }
        attemptedPairingEndpoints.insert(endpoint)

        let code = password
        Task { @MainActor [weak self] in
            guard let self, let adbManager = self.adbManager else { return }
            self.state = .pairing("QR scanned! Pairing with your phone...")
            do {
                let output = try await adbManager.pairWireless(hostPort: endpoint, code: code)
                if output.localizedCaseInsensitiveContains("Successfully paired") {
                    self.state = .waitingForConnect("Paired! Opening your phone over Wi-Fi...")
                    if let connectTarget = self.discoveredConnectEndpoints.first {
                        await self.connectEndpoint(connectTarget)
                    } else {
                        self.restartConnectBrowser()
                    }
                } else {
                    self.attemptedPairingEndpoints.remove(endpoint)
                    self.state = .error("Could not pair: \(output.trimmingCharacters(in: .whitespacesAndNewlines))")
                }
            } catch {
                self.attemptedPairingEndpoints.remove(endpoint)
                self.state = .error(Self.friendlyNetworkError(error.localizedDescription))
            }
        }
    }

    private func handleResolvedConnectService(endpoint: String) {
        guard isActive else { return }
        if !discoveredConnectEndpoints.contains(endpoint) {
            discoveredConnectEndpoints.append(endpoint)
        }
        guard !attemptedConnectEndpoints.contains(endpoint) else { return }
        attemptedConnectEndpoints.insert(endpoint)

        Task { @MainActor [weak self] in
            guard let self, let adbManager = self.adbManager else { return }
            // Attempt automatic connect for already-paired phones on the same Wi-Fi.
            do {
                let output = try await adbManager.connectWireless(hostPort: endpoint)
                if output.localizedCaseInsensitiveContains("connected to")
                    || output.localizedCaseInsensitiveContains("already connected") {
                    self.state = .connected("Connected over Wi-Fi")
                    await adbManager.refreshDevices(forceMetadataRefresh: true)
                }
            } catch {
                // Unpaired device advertising _adb-tls-connect._tcp; stay quietly on QR waiting state.
            }
        }
    }

    private nonisolated static func extractEndpoint(from service: NetService) -> String? {
        guard service.port > 0, let addresses = service.addresses, !addresses.isEmpty else {
            return nil
        }

        var ipv4Candidate: String?
        var ipv6Candidate: String?

        for data in addresses {
            data.withUnsafeBytes { rawBuffer in
                guard let base = rawBuffer.baseAddress else { return }
                let sockAddr = base.assumingMemoryBound(to: sockaddr.self).pointee
                if sockAddr.sa_family == sa_family_t(AF_INET) {
                    var addr = base.assumingMemoryBound(to: sockaddr_in.self).pointee
                    var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    if inet_ntop(AF_INET, &addr.sin_addr, &buffer, socklen_t(INET_ADDRSTRLEN)) != nil {
                        let ip = String(cString: buffer)
                        if !ip.hasPrefix("127.") && !ip.hasPrefix("169.254.") {
                            ipv4Candidate = "\(ip):\(service.port)"
                        }
                    }
                } else if sockAddr.sa_family == sa_family_t(AF_INET6), ipv6Candidate == nil {
                    var addr = base.assumingMemoryBound(to: sockaddr_in6.self).pointee
                    var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                    if inet_ntop(AF_INET6, &addr.sin6_addr, &buffer, socklen_t(INET6_ADDRSTRLEN)) != nil {
                        let ip = String(cString: buffer)
                        if !ip.hasPrefix("::1") && !ip.lowercased().hasPrefix("fe80") {
                            ipv6Candidate = "[\(ip)]:\(service.port)"
                        }
                    }
                }
            }
        }

        return ipv4Candidate ?? ipv6Candidate
    }

    private static func randomToken(length: Int) -> String {
        let chars = Array("abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789")
        return String((0..<length).map { _ in chars.randomElement()! })
    }

    private static func friendlyNetworkError(_ raw: String) -> String {
        let lower = raw.lowercased()
        if lower.contains("no route to host") || lower.contains("network is unreachable") {
            return "macOS blocked local Wi-Fi access. Allow Android File Transfer in System Settings > Privacy & Security > Local Network, then try again."
        }
        if lower.contains("connection refused") {
            return "Could not reach your phone. Make sure Wireless Debugging is still open on your phone and both devices are on the same Wi-Fi."
        }
        let cleaned = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty ? "Could not pair over Wi-Fi. Check that both devices are on the same network." : cleaned
    }
}

extension WirelessPairingManager: NetServiceBrowserDelegate, NetServiceDelegate {
    nonisolated func netServiceBrowser(
        _ browser: NetServiceBrowser,
        didFind service: NetService,
        moreComing: Bool
    ) {
        Task { @MainActor [weak self] in
            guard let self, self.isActive else { return }
            service.delegate = self
            self.resolvingServices.insert(service)
            service.resolve(withTimeout: 8.0)
        }
    }

    nonisolated func netServiceDidResolveAddress(_ sender: NetService) {
        let type = sender.type
        let name = sender.name
        let endpoint = Self.extractEndpoint(from: sender)
        Task { @MainActor [weak self] in
            guard let self else { return }
            self.resolvingServices.remove(sender)
            sender.delegate = nil
            guard let endpoint else { return }

            if type.contains("_adb-tls-pairing") {
                self.handleResolvedPairingService(name: name, endpoint: endpoint)
            } else if type.contains("_adb-tls-connect") {
                self.handleResolvedConnectService(endpoint: endpoint)
            }
        }
    }

    nonisolated func netService(_ sender: NetService, didNotResolve errorDict: [String: NSNumber]) {
        Task { @MainActor [weak self] in
            guard let self else { return }
            self.resolvingServices.remove(sender)
            sender.delegate = nil
        }
    }
}
