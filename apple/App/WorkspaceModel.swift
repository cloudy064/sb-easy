import Foundation

// Only the display document crosses the SDK / web boundary. Commands, profile
// IDs, source JSON, credential references and native editor state stay in Swift.
struct WorkspaceDocument: Encodable, Equatable {
    struct Action: Encodable, Equatable, Identifiable {
        let id: String
        let label: String
        var disabled = false
        var primary = false
        var danger = false
    }
    struct Hero: Encodable, Equatable {
        let title: String
        let detail: String
        let tone: String
        let action: Action?
    }
    struct Stat: Encodable, Equatable {
        let label: String
        let value: String
    }
    struct Item: Encodable, Equatable {
        var id: String?
        let label: String
        var detail: String?
        var value: String?
        var checked: Bool?
        var disabled = false
        var danger = false
    }
    struct Section: Encodable, Equatable {
        let title: String
        let items: [Item]
    }
    struct Row: Encodable, Equatable, Identifiable {
        let id: String
        let name: String
        var detail: String?
        var group: String?
        var latency: Int?
        var disabled = false
    }

    let mode = "workspace"
    let locale = "zh"
    var screen = ""
    var title = ""
    var subtitle: String?
    var tabs: [Action] = []
    var active = ""
    var back: Action?
    var hero: Hero?
    var stats: [Stat] = []
    var actions: [Action] = []
    var sections: [Section] = []
    var rows: [Row] = []
    var selected: String?
    var action: String?
    var searchable = false
    var empty: String?

    func dictionary() throws -> [String: Any] {
        let bytes = try JSONEncoder().encode(self)
        guard let object = try JSONSerialization.jsonObject(with: bytes) as? [String: Any] else {
            throw ClientError.response
        }
        return object
    }
}

enum WorkspacePage: Hashable {
    case home, proxies, profiles, subscriptions, routing, traffic, settings, tools, logs
    case group(String), subscription(String), routeTarget(String?)
}

enum WorkspaceCommand: Hashable {
    case open(WorkspacePage)
    case connect, disconnect, addProfile, addSubscription, refresh, removeProfile, checkConfig, clearLogs
    case selectProfile(String), probe(String), selectNode(String, String)
    case refreshSubscription(String), interval(String, Int), removeSubscription(String)
    case reviewSync, showError, showWarnings(String)
    case editRouting, setTarget(String?, String?), removeGroup(String)
    case native
}

enum WorkspaceStatus: String {
    case offline = "未连接", starting = "连接中", online = "已连接", recovering = "正在恢复连接", stopping = "正在断开"
    var active: Bool { self != .offline }
}

struct WorkspaceEvent {
    enum Kind: String {
        case started = "应用启动", connected = "VPN 已连接", disconnected = "VPN 已断开"
        case recovering = "VPN 正在恢复连接", rollback = "已回退到上次成功的配置"
        case refreshed = "配置刷新完成", checked = "本地配置校验通过", selected = "已切换节点"
        case probed = "已请求节点测速", saved = "修改已保存", failed = "操作失败"
    }
    let kind: Kind
    var at = Date()
}

struct WorkspaceInput {
    var store: StoreState
    var status: WorkspaceStatus = .offline
    var busy = false
    var hasError = false
    var rollback = false
    var live: LiveSnapshot?
    var events: [WorkspaceEvent] = []
    var targets: [String]?
    var profile: Profile? { store.profiles.first { $0.id == store.selectedID } }
}

struct WorkspacePlan {
    let document: WorkspaceDocument
    fileprivate let commands: [String: WorkspaceCommand]
    func command(_ id: String) -> WorkspaceCommand? {
        guard !id.isEmpty, id.utf8.count <= 64 else { return nil }
        return commands[id]
    }
}

// Allocate opaque, stable keys for the currently visible choices. A tap queued
// before a refresh cannot select a different item that moved into the same row.
final class WorkspaceSession {
    private var profileID: String?
    private var page: WorkspacePage?
    private var keys: [WorkspaceCommand: String] = [:]
    private static let privateLabel = try! NSRegularExpression(
        pattern: #"(?i)\b(token|secret|password|bearer|authorization)\b|[a-z0-9_-]{32,}"#)

    func plan(_ page: WorkspacePage, _ input: WorkspaceInput) -> WorkspacePlan {
        let reuse = self.page == page && profileID == input.store.selectedID
        let builder = WorkspaceBuilder(input: input, previous: reuse ? keys : [:])
        let result = builder.render(page)
        self.page = page
        profileID = input.store.selectedID
        keys = builder.keys
        return result
    }

    // A pasted subscription URL or URI sometimes doubles as its display name.
    // Keep the provider's raw value in the native layer only.
    static func label(_ value: String, fallback: String = "未命名") -> String {
        var name = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.contains("://") else { return fallback }
        if name.hasPrefix("local-"), let slash = name.firstIndex(of: "/"),
           UUID(uuidString: String(name[..<slash].dropFirst(6))) != nil {
            name = String(name[name.index(after: slash)...])
        }
        guard !name.isEmpty, name.count <= 100,
              name.rangeOfCharacter(from: .controlCharacters) == nil,
              name.rangeOfCharacter(from: CharacterSet(charactersIn: "@?\\=&{}")) == nil,
              privateLabel.firstMatch(in: name, range: NSRange(name.startIndex..., in: name)) == nil else { return fallback }
        return name
    }
}

private final class WorkspaceBuilder {
    typealias Document = WorkspaceDocument
    typealias Action = Document.Action
    typealias Item = Document.Item
    typealias Stat = Document.Stat

    let input: WorkspaceInput
    let previous: [WorkspaceCommand: String]
    var keys: [WorkspaceCommand: String] = [:]
    private var commands: [String: WorkspaceCommand] = [:]
    private var view = Document()
    private let profile: Profile?
    private var locked: Bool { input.busy || input.status.active }
    private var online: Bool { input.status == .online }

    init(input: WorkspaceInput, previous: [WorkspaceCommand: String]) {
        self.input = input
        self.previous = previous
        profile = input.profile
    }

    private func key(_ command: WorkspaceCommand, disabled: Bool) -> String {
        // A command can appear twice, e.g. both a tab and a shortcut. Give
        // each control its own ID, and never grant a disabled item an action.
        let id = keys[command] == nil ? previous[command] ?? UUID().uuidString : UUID().uuidString
        if keys[command] == nil { keys[command] = id }
        if !disabled { commands[id] = command }
        return id
    }
    private func action(_ label: String, _ command: WorkspaceCommand, disabled: Bool = false,
                        primary: Bool = false, danger: Bool = false) -> Action {
        Action(id: key(command, disabled: disabled), label: label, disabled: disabled, primary: primary, danger: danger)
    }
    private func item(_ label: String, _ command: WorkspaceCommand, detail: String? = nil, value: String? = nil,
                      checked: Bool? = nil, disabled: Bool = false, danger: Bool = false) -> Item {
        Item(id: key(command, disabled: disabled), label: label, detail: detail, value: value,
             checked: checked, disabled: disabled, danger: danger)
    }
    private func section(_ title: String, _ items: [Item]) {
        if !items.isEmpty { view.sections.append(.init(title: title, items: items)) }
    }
    private func row(_ name: String, _ command: WorkspaceCommand, group: String, detail: String? = nil,
                     latency: Int? = nil, current: Bool = false, disabled: Bool = false) {
        let blocked = disabled || current
        let id = key(command, disabled: blocked)
        if current { view.selected = id }
        view.rows.append(.init(id: id, name: WorkspaceSession.label(name, fallback: "项目 \(view.rows.count + 1)"),
                               detail: detail, group: group, latency: latency, disabled: blocked))
    }
    private func page(_ screen: String, _ title: String, active: String? = nil, back: WorkspacePage? = nil) {
        view.screen = screen
        view.active = active ?? screen
        view.title = title
        if let back { view.back = action("返回", .open(back)) }
    }
    private func bytes(_ count: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: max(0, count), countStyle: .binary)
    }
    private func trafficStats() {
        guard let live = input.live, online else { return }
        if live.traffic_available {
            view.stats = [Stat(label: "上传", value: bytes(live.upload_total)), Stat(label: "下载", value: bytes(live.download_total))]
        }
        view.stats.append(Stat(label: "活动连接", value: String(live.connections)))
        view.stats.append(Stat(label: "内存", value: bytes(live.memory_bytes)))
    }

    func render(_ requested: WorkspacePage) -> WorkspacePlan {
        let tabs: [(String, String, WorkspacePage)] = [
            ("home", "总览", .home), ("proxies", "代理", .proxies), ("subscriptions", "订阅", .subscriptions),
            ("routing", "路由", .routing), ("traffic", "流量", .traffic), ("settings", "设置", .settings)
        ]
        for (id, title, page) in tabs {
            view.tabs.append(Action(id: id, label: title))
            commands[id] = .open(page)
        }
        if input.rollback { section("配置回退", [Item(label: "更新未通过，正在使用上次成功的配置。")]) }
        if input.hasError {
            section("操作未完成", [item("查看错误详情", .showError, detail: "在原生窗口查看并处理")])
        }
        switch requested {
        case .home: home()
        case .proxies: proxies()
        case .group(let id):
            if online, let group = input.live?.groups.first(where: { $0.id == id }) { nodes(group) }
            else { proxies() }
        case .profiles: profiles()
        case .subscriptions: subscriptions()
        case .subscription(let id):
            if let sub = profile?.subscriptions.first(where: { $0.id == id }) { subscription(sub) }
            else { subscriptions() }
        case .routing: routing()
        case .routeTarget(let id):
            if let profile, id == nil || profile.preferences.local_groups.contains(where: { $0.id == id }) {
                targets(profile, group: id)
            } else { routing() }
        case .traffic: traffic()
        case .settings: settings()
        case .tools: tools()
        case .logs: logs()
        }
        if input.busy { view.subtitle = "正在处理…" }
        return WorkspacePlan(document: view, commands: commands)
    }

    private func home() {
        page("home", "总览")
        let toggle: Action
        if input.status.active {
            toggle = action("断开连接", .disconnect, disabled: input.busy || input.status == .stopping, danger: true)
        } else if profile == nil {
            toggle = action("添加配置", .addProfile, disabled: input.busy, primary: true)
        } else {
            toggle = action("连接 VPN", .connect, disabled: input.busy, primary: true)
        }
        let detail = profile.map { WorkspaceSession.label($0.name, fallback: "当前配置") } ?? "使用管理端注册链接，或导入自己的订阅。"
        view.hero = .init(title: profile == nil && !input.status.active ? "添加首个配置" : input.status.rawValue,
                          detail: detail, tone: online ? "good" : input.status.active || input.busy ? "busy" : "neutral", action: toggle)
        trafficStats()
        view.actions = [action("切换配置", .open(.profiles))]
        if let profile {
            view.actions.append(action("刷新配置", .refresh, disabled: input.busy))
            section("常用操作", [
                item("选择节点与测速", .open(.proxies), value: online ? "\(input.live?.groups.count ?? 0) 个策略组" : "连接后可用"),
                item("配置与订阅", .open(.subscriptions), value: "\(profile.subscriptions.count) 个订阅"),
                item("本地分流", .open(.routing), value: "\(profile.preferences.local_groups.count) 个分组")
            ])
        }
        section("诊断", [item("连接检查与日志", .open(.tools))])
    }

    private func proxies() {
        page("proxies", "代理")
        guard online else {
            view.empty = "连接 VPN 后即可选择节点和测量延迟。"
            view.actions = [action("前往总览", .open(.home))]
            return
        }
        view.empty = input.live == nil ? "正在读取节点状态…" : "当前配置没有策略组。"
        view.searchable = true
        view.action = "查看"
        for group in input.live?.groups ?? [] {
            row(group.tag, .open(.group(group.tag)), group: group.selectable ? "手动选择" : "自动选择",
                detail: "\(WorkspaceSession.label(group.selected, fallback: "未选择")) · \(group.items.count) 个节点")
        }
    }

    private func nodes(_ group: LiveGroup) {
        page("proxy-group", WorkspaceSession.label(group.tag, fallback: "策略组"), active: "proxies", back: .proxies)
        view.subtitle = group.selectable ? "当前节点 · \(WorkspaceSession.label(group.selected))" : "策略组自动选择节点"
        view.actions = [action("整组测速", .probe(group.tag), disabled: input.busy, primary: true)]
        view.action = "选择"
        view.searchable = true
        view.empty = "此策略组暂无节点。"
        for node in group.items {
            row(node.tag, .selectNode(group.tag, node.tag), group: WorkspaceSession.label(node.type, fallback: "节点"),
                latency: node.delay_ms.flatMap { $0 > 0 ? $0 : nil },
                current: group.selected == node.tag, disabled: input.busy || !group.selectable)
        }
    }

    private func profiles() {
        page("profiles", "配置", active: "subscriptions", back: .subscriptions)
        view.subtitle = input.status.active ? "断开 VPN 后可以切换或删除配置。" : "选择当前使用的配置"
        view.actions = [action("添加配置", .addProfile, disabled: input.busy, primary: true)]
        if profile != nil { view.actions.append(action("删除当前配置", .removeProfile, disabled: locked, danger: true)) }
        view.action = "切换"
        view.empty = "暂无配置，添加管理配置或独立订阅后即可连接。"
        view.searchable = true
        for p in input.store.profiles {
            row(p.name, .selectProfile(p.id), group: p.mode == .managed ? "管理模式" : "独立模式",
                detail: "\(p.subscriptions.count) 个订阅", current: p.id == input.store.selectedID, disabled: locked)
        }
    }

    private func subscriptions() {
        page("subscriptions", "订阅")
        view.actions = [action("管理配置", .open(.profiles))]
        guard let profile else {
            view.actions.append(action("添加配置", .addProfile, disabled: input.busy, primary: true))
            view.empty = "暂无配置。"
            return
        }
        view.subtitle = WorkspaceSession.label(profile.name, fallback: "当前配置")
        view.actions += [action("添加订阅", .addSubscription, disabled: input.busy, primary: true),
                         action("刷新全部", .refresh, disabled: input.busy)]
        sync(profile)
        view.empty = "暂无订阅。可添加 HTTPS 地址或粘贴离线节点。"
        view.searchable = !profile.subscriptions.isEmpty
        view.action = "管理"
        for sub in profile.subscriptions {
            let status = sub.lastError == nil ? "\(sub.report.imported) 个节点" : "更新失败，保留了上次的节点"
            row(sub.name, .open(.subscription(sub.id)), group: sub.remote ? "远程订阅" : "离线订阅", detail: status)
        }
    }

    private func sync(_ profile: Profile) {
        guard profile.mode == .managed else { return }
        let state: String
        if profile.configSync?.conflict == true { state = "本机与服务器有冲突" }
        else if profile.configSyncError != nil { state = "同步遇到问题" }
        else if profile.configSync?.pendingPolicy != nil { state = "修改待上传" }
        else { state = "已启用管理模式" }
        section("配置同步", [item("核对服务器版本", .reviewSync, detail: state, disabled: input.busy)])
    }

    private func subscription(_ sub: Subscription) {
        page("subscription", WorkspaceSession.label(sub.name, fallback: "订阅详情"), active: "subscriptions", back: .subscriptions)
        view.subtitle = sub.lastError == nil ? (sub.remote ? "远程订阅" : "离线订阅") : "刷新失败，保留了上次可用的节点。"
        view.stats = [Stat(label: "已导入", value: "\(sub.report.imported) 个节点"),
                      Stat(label: "跳过", value: "\(sub.report.skipped) 项")]
        if sub.remote {
            view.actions.append(action("立即刷新", .refreshSubscription(sub.id), disabled: input.busy, primary: true))
        }
        view.actions.append(action("移除订阅", .removeSubscription(sub.id), disabled: locked, danger: true))
        var history: [Item] = []
        if let date = sub.lastSuccess { history.append(Item(label: "上次更新", value: date.formatted())) }
        if sub.remote, let date = sub.nextRefresh, sub.refreshMinutes > 0 {
            history.append(Item(label: "下次刷新", value: date.formatted()))
        }
        if let warnings = sub.report.warnings, !warnings.isEmpty {
            history.append(item("查看未导入条目", .showWarnings(sub.id), value: "\(warnings.count) 项"))
        }
        section("更新记录", history)
        var quota: [Item] = []
        let metadata = sub.metadata
        for (label, value) in [("已用", metadata.used_bytes), ("剩余", metadata.remaining_bytes), ("总量", metadata.total_bytes)] {
            if let value, let count = Int64(exactly: value.rounded(.towardZero)), count >= 0 {
                quota.append(Item(label: label, value: bytes(count)))
            }
        }
        if let expires = metadata.expires_at, expires > 0, expires.isFinite {
            let date = Date(timeIntervalSince1970: expires)
            quota.append(Item(label: date <= Date() ? "已到期" : "到期日", value: date.formatted(date: .abbreviated, time: .omitted)))
        }
        if metadata.quota_exhausted == true { quota.append(Item(label: "订阅流量已耗尽", danger: true)) }
        section("流量与有效期", quota.isEmpty ? [Item(label: "服务未提供流量与到期信息")] : quota)
        if sub.remote {
            let options = [(0, "关闭"), (60, "每小时"), (360, "每六小时"), (1440, "每天")]
            section("自动刷新", options.map { minutes, label in
                item(label, .interval(sub.id, minutes), checked: sub.refreshMinutes == minutes,
                     disabled: input.busy || sub.refreshMinutes == minutes)
            })
        }
    }

    private func routing() {
        page("routing", "路由")
        guard let profile else {
            view.empty = "先添加配置，再选择默认节点或设置域名分组。"
            view.actions = [action("添加配置", .addProfile, disabled: input.busy, primary: true)]
            return
        }
        let prefs = profile.preferences
        view.subtitle = input.status.active ? "断开 VPN 后可修改分流。" : "域名分组同时决定网站与 DNS 的出口。"
        view.actions = [action("编辑域名分组", .editRouting, disabled: locked, primary: true)]
        let target = prefs.selected_tag.map { WorkspaceSession.label($0) } ?? "跟随策略组"
        section("默认出口", [item("默认节点", .open(.routeTarget(nil)), value: target, disabled: locked)])
        section("域名分组", prefs.local_groups.map { group in
            item(WorkspaceSession.label(group.name, fallback: "域名分组"), .open(.routeTarget(group.id)),
                 detail: "\(group.domains.count) 个域名", value: WorkspaceSession.label(group.outbound), disabled: locked)
        })
        section("优先级", [Item(label: "管理端的精确地址、私有网络与保护规则保持优先。")])
    }

    private func targets(_ profile: Profile, group id: String?) {
        let group = profile.preferences.local_groups.first { $0.id == id }
        page("routing-target", group.map { WorkspaceSession.label($0.name) } ?? "默认节点", active: "routing", back: .routing)
        if let group {
            view.actions = [action("删除分组", .removeGroup(group.id), disabled: locked, danger: true)]
        }
        view.empty = input.targets == nil ? "正在读取可用节点…" : "未找到可用节点。"
        view.searchable = true
        view.action = "选择"
        let selected = group?.outbound ?? profile.preferences.selected_tag
        if group == nil {
            row("跟随策略组", .setTarget(nil, nil), group: "策略", current: selected == nil, disabled: locked)
        }
        for tag in input.targets ?? [] {
            row(tag, .setTarget(id, tag), group: "节点", current: tag == selected, disabled: locked)
        }
    }

    private func traffic() {
        page("traffic", "流量")
        view.subtitle = "当前 VPN 会话"
        guard online, let live = input.live else {
            view.empty = online ? "正在读取实时状态…" : "连接 VPN 后可查看实时流量。"
            view.actions = [action("返回总览", .open(.home))]
            return
        }
        trafficStats()
        if !live.traffic_available { section("流量统计", [Item(label: "隧道暂未提供上传和下载计数。")]) }
        section("策略组出口", live.groups.map { group in
            item(WorkspaceSession.label(group.tag), .open(.group(group.tag)), value: WorkspaceSession.label(group.selected))
        })
        view.actions = [action("查看日志", .open(.logs))]
    }

    private func settings() {
        page("settings", "设置")
        section("配置", [
            item("切换与管理配置", .open(.profiles), value: profile.map { WorkspaceSession.label($0.name) } ?? "未配置"),
            item("添加配置", .addProfile, disabled: input.busy)
        ])
        if let profile { sync(profile) }
        section("应用", [item("诊断工具", .open(.tools)), item("活动日志", .open(.logs)),
                         item("切换到标准界面", .native, detail: "不影响当前 VPN 连接")])
    }

    private func tools() {
        page("tools", "诊断工具", active: "settings", back: .settings)
        view.actions = [action("校验配置", .checkConfig, disabled: input.busy || profile == nil, primary: true),
                        action("活动日志", .open(.logs))]
        section("运行状态", [
            Item(label: "VPN", value: input.status.rawValue),
            Item(label: "使用上次成功配置", value: input.rollback ? "是" : "否"),
            Item(label: "配置校验", detail: "在本机检查节点和 DNS 依赖，不发起网络连接。")
        ])
        if let event = input.events.last {
            section("最近一次操作", [Item(label: event.kind.rawValue, value: event.at.formatted(date: .omitted, time: .standard))])
        }
        if let live = input.live, online {
            section("节点测速", live.groups.map { group in
                item(WorkspaceSession.label(group.tag), .probe(group.id), value: "测速", disabled: input.busy)
            })
        }
    }

    private func logs() {
        page("logs", "活动日志", active: "settings", back: .tools)
        view.subtitle = "仅保留本次打开应用后的最近 50 条操作。"
        view.actions = [action("清空日志", .clearLogs, disabled: input.events.isEmpty)]
        section("最近活动", input.events.suffix(50).reversed().map { event in
            Item(label: event.kind.rawValue, value: event.at.formatted(date: .omitted, time: .standard),
                 danger: event.kind == .failed)
        })
        if input.events.isEmpty { view.empty = "暂无活动记录。" }
    }
}

#if os(macOS) || os(Linux)
struct WorkspaceAsset {
    static let entry = URL(string: "sbeasynsh://app/frame.html")!
    let path: String
    let mime: String

    init?(_ url: URL) {
        guard url.scheme == "sbeasynsh", url.host == "app", url.user == nil, url.password == nil,
              url.port == nil, url.fragment == nil, url.query == nil, !url.absoluteString.contains("%") else { return nil }
        let segments = url.path.split(separator: "/")
        guard !segments.isEmpty, segments.allSatisfy({ !$0.hasPrefix(".") && !$0.contains("\\") }) else { return nil }
        path = segments.joined(separator: "/")
        if url == Self.entry { mime = "text/html; charset=utf-8" }
        else if path.hasSuffix(".js") { mime = "text/javascript; charset=utf-8" }
        else if segments.count == 3 && segments[0] == "assets" && segments[1] == "fonts" && path.hasSuffix(".ttf") {
            mime = "font/ttf"
        }
        else if path.hasSuffix(".wasm") { mime = "application/wasm" }
        else if path.hasSuffix(".wasm.bin") { mime = "application/octet-stream" }
        else { return nil }
    }
}
#endif
