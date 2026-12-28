import Foundation
import NetworkExtension
import Combine

@MainActor final class VPNController: ObservableObject {
    @Published var state = StoreState()
    @Published var status: NEVPNStatus = .invalid
    @Published var live: LiveSnapshot?
    @Published var error: String?
    @Published private(set) var busy = true
    @Published var rollback = false
    @Published private(set) var events = [WorkspaceEvent(kind: .started)]
    var workspaceStatus: WorkspaceStatus {
        switch status {
        case .connected: return .online
        case .connecting: return .starting
        case .reasserting: return .recovering
        case .disconnecting: return .stopping
        default: return .offline
        }
    }
    private func record(_ event: WorkspaceEvent.Kind) {
        events.append(WorkspaceEvent(kind: event))
        if events.count > 50 { events.removeFirst(events.count - 50) }
    }
    func clearEvents() { events = [] }
    private var manager: NETunnelProviderManager?
    private var observer: NSObjectProtocol?
    private var poller: Task<Void, Never>?
    private var foreground = false
    private var lastForegroundRefresh = Date.distantPast
    private var lastStateRead = Date.distantPast
    var selected: Profile? { state.profiles.first { $0.id == state.selectedID } }
    var active: Bool { status == .connected || status == .connecting || status == .reasserting || status == .disconnecting }
    var statusText: String {
        switch status {
        case .connected: return "已连接"
        case .connecting: return "连接中"
        case .reasserting: return "正在恢复连接"
        case .disconnecting: return "正在断开"
        case .disconnected: return "未连接"
        default: return selected == nil ? "尚未配置 VPN" : "未连接"
        }
    }
    init() {
        observer = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.readStatus() }
        }
        Task { [weak self] in
            await self?.load()
            self?.busy = false
            self?.startPollingIfNeeded()
        }
    }
    deinit { if let observer { NotificationCenter.default.removeObserver(observer) }; poller?.cancel() }

    func setForeground(_ visible: Bool) {
        foreground = visible
        startPollingIfNeeded()
    }

    // Finish an in-flight refresh before pausing. The tunnel has its own refresh loop.
    private func startPollingIfNeeded() {
        guard foreground, !busy, poller == nil else { return }
        poller = Task { [weak self] in
            while self?.foreground == true && !Task.isCancelled {
                await self?.poll()
                guard self?.foreground == true else { break }
                try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
            self?.poller = nil
        }
    }

    private func readStatus() {
        let current = manager?.connection.status ?? .invalid
        if current != status {
            let wasActive = active
            status = current
            if current == .connected { record(.connected) }
            else if current == .reasserting { record(.recovering) }
            else if wasActive && !active { record(.disconnected) }
        }
        if current != .connected {
            if live != nil { live = nil }
            if rollback { rollback = false }
        }
    }

    private func load() async {
        do {
            state = try await SecureStore.shared.state()
            lastStateRead = Date()
            let managers: [NETunnelProviderManager] = try await withCheckedThrowingContinuation { continuation in
                NETunnelProviderManager.loadAllFromPreferences { values, error in
                    if let error { continuation.resume(throwing: error) } else { continuation.resume(returning: values ?? []) }
                }
            }
            let bundle = Bundle.main.object(forInfoDictionaryKey: "SBTunnelBundle") as? String
            manager = managers.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == bundle }
            readStatus()
        } catch { self.error = "无法加载 VPN 与安全配置" }
    }
    func run(success: WorkspaceEvent.Kind? = .saved, _ operation: @escaping @MainActor () async throws -> Void) {
        guard !busy else { return }
        busy = true; error = nil
        Task {
            defer {
                busy = false
                startPollingIfNeeded()
            }
            do {
                try await operation()
                if let success { record(success) }
            } catch {
                self.error = (error as? ClientError)?.localizedDescription ?? "操作失败，请检查配置与系统权限"
                record(.failed)
            }
            if let updated = try? await SecureStore.shared.state() { state = updated }
        }
    }
    func selectProfile(_ id: String) { guard !active else { return }; run { try await SecureStore.shared.select(id) } }
    func connect() {
        guard let profile = selected, !active else { return }
        run(success: nil) {
            let (current, credentials) = try await SecureStore.shared.profile(profile.id)
            _ = try Core.runtime(current, credentials: credentials)
            let manager = self.manager ?? NETunnelProviderManager()
            guard let bundle = Bundle.main.object(forInfoDictionaryKey: "SBTunnelBundle") as? String else { throw ClientError.storage }
            let configuration = NETunnelProviderProtocol()
            configuration.providerBundleIdentifier = bundle; configuration.serverAddress = "sb-easy"
            configuration.providerConfiguration = ["profileID": profile.id]
            configuration.disconnectOnSleep = false
            manager.protocolConfiguration = configuration; manager.localizedDescription = "sb-easy · " + profile.name
            manager.isEnabled = true; manager.isOnDemandEnabled = false
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
            self.manager = manager
            try manager.connection.startVPNTunnel()
            self.readStatus()
        }
    }
    func disconnect() { manager?.connection.stopVPNTunnel() }
    func refresh() { refreshSubscription(nil) }
    func refreshSubscription(_ subscriptionID: String?) {
        guard let id = selected?.id else { return }
        run(success: .refreshed) {
            try await Repository.shared.refresh(id, onlySubscriptionID: subscriptionID)
            if self.status == .connected { _ = try await self.message(ProviderRequest(action: "reload")) }
        }
    }
    func removeProfile() {
        guard let id = selected?.id, !active else { return }
        run { try await SecureStore.shared.remove(id) }
    }
    private func message(_ request: ProviderRequest) async throws -> ProviderReply {
        guard let session = manager?.connection as? NETunnelProviderSession, status == .connected else { throw ClientError.unavailable }
        let data = try JSONEncoder().encode(request)
        return try await withCheckedThrowingContinuation { continuation in
            let once = ReplyOnce(continuation)
            do {
                try session.sendProviderMessage(data) { response in
                    guard let response, response.count <= 300 * 1024,
                          let reply = try? JSONDecoder().decode(ProviderReply.self, from: response) else { once.finish(.failure(ClientError.response)); return }
                    if !reply.ok { once.finish(.failure(ClientError.invalid(reply.error ?? "操作失败"))) }
                    else { once.finish(.success(reply)) }
                }
                DispatchQueue.global().asyncAfter(deadline: .now() + 10) { once.finish(.failure(ClientError.unavailable)) }
            } catch { once.finish(.failure(ClientError.unavailable)) }
        }
    }
    private func poll() async {
        readStatus()
        if !active && !busy, let id = selected?.id, Date().timeIntervalSince(lastForegroundRefresh) >= 60 {
            lastForegroundRefresh = Date()
            try? await Repository.shared.refresh(id, dueOnly: true)
            if let current = try? await SecureStore.shared.state() { state = current }
            lastStateRead = Date()
        } else if Date().timeIntervalSince(lastStateRead) >= 30 {
            lastStateRead = Date()
            if let current = try? await SecureStore.shared.state() { state = current }
        }
        guard status == .connected else { return }
        let reply = try? await message(ProviderRequest(action: "state"))
        guard status == .connected else { return }
        live = reply?.snapshot
        if let reply {
            let rolledBack = reply.rollback ?? false
            if rollback != rolledBack {
                rollback = rolledBack
                if rolledBack { record(.rollback) }
            }
        }
    }
    func select(group: String, target: String) {
        run(success: .selected) {
            guard let id = self.selected?.id else { throw ClientError.stale }
            try await Repository.shared.selectChoice(profileID: id, group: group, target: target)
            _ = try await self.message(ProviderRequest(action: "select", group: group, target: target))
            await self.poll()
        }
    }
    func probe(_ group: String) { run(success: .probed) { _ = try await self.message(ProviderRequest(action: "probe", target: group)); await self.poll() } }
}

private final class ReplyOnce {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<ProviderReply, Error>?
    init(_ continuation: CheckedContinuation<ProviderReply, Error>) { self.continuation = continuation }
    func finish(_ result: Result<ProviderReply, Error>) {
        lock.lock(); let current = continuation; continuation = nil; lock.unlock()
        current?.resume(with: result)
    }
}
