import NetworkExtension
import SwiftUI

@MainActor
struct Workspace: View {
    @ObservedObject var model: VPNController
    @AppStorage("standardInterface") private var standard = false
    @State private var session = WorkspaceSession()
    @State private var page: WorkspacePage = .home
    @State private var sheet: Editor?
    @State private var removal: Removal?
    @State private var fallback = false
    @State private var shellReady = false
    @State private var targets: [String]?
    @State private var loadedRevision: Revision?

    private struct Revision: Equatable {
        let id: String
        let version: Int
    }
    private enum Editor: Identifiable {
        case add(String, Bool), preferences(Profile), sync(String), warnings(String), error
        var id: String {
            switch self {
            case .add: return "add"
            case .preferences: return "preferences"
            case .sync: return "sync"
            case .warnings: return "warnings"
            case .error: return "error"
            }
        }
    }
    private struct Removal {
        let command: WorkspaceCommand
        let revision: Revision
        let title: String
    }

    private var revision: Revision? {
        model.selected.map { Revision(id: $0.id, version: $0.revision) }
    }
    private var targetRequest: Revision? {
        if case .routeTarget = page { return revision }
        return nil
    }
    private var plan: WorkspacePlan {
        session.plan(page, WorkspaceInput(store: model.state, status: model.workspaceStatus, busy: model.busy,
                                          hasError: model.error != nil, rollback: model.rollback, live: model.live,
                                          events: model.events, targets: loadedRevision == revision ? targets : nil))
    }

    var body: some View {
        VStack(spacing: 0) {
            if standard {
                Button("返回统一界面") { standard = false; fallback = false; shellReady = false; page = .home }
                    .padding(8)
                Dashboard(model: model)
            } else {
                if fallback {
                    HStack {
                        Text("已切换到系统界面").font(WorkspaceFont.caption)
                        Spacer()
                        Button("重试") { shellReady = false; fallback = false }
                        Button("使用标准界面") { standard = true }
                    }.padding(10)
                }
                workspace(plan.document)
            }
        }
        .onOpenURL { url in
            guard url.scheme?.lowercased() == "sbeasy" else { return }
            sheet = .add(url.absoluteString, false)
        }
        .sheet(item: $sheet) { editor in editorView(editor) }
        .confirmationDialog(removal?.title ?? "确认删除？",
                            isPresented: Binding(get: { removal != nil }, set: { if !$0 { removal = nil } }),
                            titleVisibility: .visible, presenting: removal) { pending in
            Button("确认删除", role: .destructive) { confirm(pending) }
            Button("取消", role: .cancel) {}
        }
        .task(id: targetRequest) { await loadTargets() }
        .onChange(of: model.state.selectedID) { _ in page = .home }
    }

    @ViewBuilder private func workspace(_ document: WorkspaceDocument) -> some View {
        #if SB_NSH && (os(iOS) || os(macOS))
        if !fallback {
            EmbeddedWorkspace(document: document, choose: choose, loaded: { shellReady = true }, failed: { fallback = true })
                .overlay {
                    if !shellReady {
                        VStack(spacing: 16) {
                            BrandMark()
                            ProgressView("正在载入界面…")
                            Button("使用系统界面") { fallback = true }
                        }
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .background(.regularMaterial)
                    }
                }
        } else {
            SystemWorkspace(document: document, choose: choose)
        }
        #else
        SystemWorkspace(document: document, choose: choose)
        #endif
    }

    @ViewBuilder private func editorView(_ editor: Editor) -> some View {
        switch editor {
        case .add(let link, let current):
            ImportView(model: model, enrollment: link, addingSubscription: current)
        case .preferences(let profile):
            PreferencesView(model: model, profile: profile)
        case .sync(let id):
            nativeDetails("配置同步") {
                if let profile = model.selected, profile.id == id {
                    SyncPanel(model: model, profile: profile)
                } else { Text("配置已变更，请重新选择。") }
            }
        case .warnings(let id):
            nativeDetails("未导入条目") {
                let warnings = model.selected?.subscriptions.first { $0.id == id }?.report.warnings ?? []
                ForEach(Array(warnings.enumerated()), id: \.offset) { warning in Text(warning.element) }
            }
        case .error:
            nativeDetails("操作详情") { Text(model.error ?? "操作已结束") }
        }
    }

    private func nativeDetails<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        NavigationStack {
            ScrollView { VStack(alignment: .leading, spacing: 12) { content() }.padding() }
                .navigationTitle(title)
                .toolbar { Button("关闭") { sheet = nil } }
        }
        #if os(macOS)
        .frame(minWidth: 490, minHeight: 420)
        #endif
    }

    private func loadTargets() async {
        targets = nil
        loadedRevision = nil
        guard let request = targetRequest else { return }
        do {
            let result = try await Repository.shared.outboundTags(profileID: request.id, expectedRevision: request.version)
            guard !Task.isCancelled, targetRequest == request else { return }
            loadedRevision = request
            targets = result
        } catch {
            guard !Task.isCancelled, targetRequest == request else { return }
            loadedRevision = request
            targets = []
            model.error = (error as? ClientError)?.localizedDescription ?? "无法读取可用节点"
        }
    }

    // Rebuild the allowlist at delivery time. SDK callbacks can outlive a
    // profile switch, a network transition, or the list that sent the event.
    private func choose(_ id: String) {
        guard !standard, sheet == nil, removal == nil, let command = plan.command(id) else { return }
        switch command {
        case .open(let target): page = target
        case .native: standard = true
        case .addProfile: sheet = .add("", false)
        case .addSubscription: sheet = .add("", true)
        case .connect: model.connect()
        case .disconnect: model.disconnect()
        case .refresh: model.refresh()
        case .refreshSubscription(let id): model.refreshSubscription(id)
        case .selectProfile(let id): model.selectProfile(id)
        case .selectNode(let group, let tag): model.select(group: group, target: tag)
        case .probe(let group): model.probe(group)
        case .showWarnings(let id): sheet = .warnings(id)
        case .showError: sheet = .error
        case .clearLogs: model.clearEvents()
        default:
            guard let profile = model.selected, let revision else { return }
            switch command {
            case .reviewSync: sheet = .sync(profile.id)
            case .editRouting: sheet = .preferences(profile)
            case .checkConfig:
                model.run(success: .checked) {
                    _ = try await Repository.shared.outboundTags(profileID: profile.id, expectedRevision: profile.revision)
                }
            case .interval(let sub, let minutes):
                model.run {
                    try await Repository.shared.refreshInterval(profileID: profile.id, subscriptionID: sub, minutes: minutes)
                }
            case .setTarget(let group, let target):
                var prefs = profile.preferences
                if let group {
                    guard let target, let index = prefs.local_groups.firstIndex(where: { $0.id == group }) else { return }
                    prefs.local_groups[index].outbound = target
                } else { prefs.selected_tag = target }
                save(prefs, revision)
            case .removeGroup(let id):
                guard let group = profile.preferences.local_groups.first(where: { $0.id == id }) else { return }
                removal = Removal(command: command, revision: revision, title: "删除域名分组“\(group.name)”？")
            case .removeProfile:
                removal = Removal(command: command, revision: revision, title: "删除“\(profile.name)”和本机凭据？")
            case .removeSubscription(let id):
                guard let sub = profile.subscriptions.first(where: { $0.id == id }) else { return }
                removal = Removal(command: command, revision: revision, title: "移除订阅“\(sub.name)”？")
            default: break
            }
        }
    }

    private func save(_ prefs: Preferences, _ revision: Revision) {
        model.run {
            try await Repository.shared.preferences(prefs, profileID: revision.id, expectedRevision: revision.version)
            page = .routing
        }
    }
    private func confirm(_ pending: Removal) {
        guard !model.active, !model.busy, let profile = model.selected, pending.revision == revision else { return }
        switch pending.command {
        case .removeProfile: model.removeProfile()
        case .removeSubscription(let id):
            model.run {
                try await Repository.shared.removeSubscription(profileID: profile.id, subscriptionID: id)
                page = .subscriptions
            }
        case .removeGroup(let id):
            var prefs = profile.preferences
            prefs.local_groups.removeAll { $0.id == id }
            save(prefs, pending.revision)
        default: break
        }
    }
}
