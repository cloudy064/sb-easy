import SwiftUI

@MainActor
struct Profiles: View {
    @ObservedObject var model: VPNController
    let add: () -> Void
    @State private var editing: Profile?
    @State private var removing: Profile?
    #if os(iOS) && SB_NSH
    @State private var choosing = false
    #endif

    var body: some View {
        HStack {
            Button(action: add) { Label("添加配置", systemImage: "plus") }
                .buttonStyle(.borderedProminent)
            Spacer()
            if model.selected != nil {
                Button(action: model.refresh) { Label("刷新", systemImage: "arrow.clockwise") }
            }
        }.disabled(model.busy)
        if model.state.profiles.isEmpty {
            Text("添加管理配置或独立订阅后，就能在这里切换和更新。").panel()
        } else {
            profileList
        }
        if let profile = model.selected {
            if profile.mode == .managed { syncPanel(profile) }
            Text("订阅 · \(profile.subscriptions.count)").font(.headline)
            if profile.subscriptions.isEmpty {
                Text("暂无订阅。添加配置时可选择将订阅加入当前配置。").foregroundStyle(.secondary)
            }
            ForEach(profile.subscriptions) { subscription in
                SubscriptionPanel(model: model, profileID: profile.id, subscription: subscription)
            }
            Button("删除当前配置", role: .destructive) { removing = profile }
                .disabled(model.active || model.busy)
                .confirmationDialog("删除“\(profile.name)”和本机凭据？",
                                    isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
                                    titleVisibility: .visible) {
                    Button("删除配置", role: .destructive) {
                        if removing?.id == model.selected?.id { model.removeProfile() }
                    }
                }
        }
    }

    private var profileList: some View {
        VStack(alignment: .leading, spacing: 12) {
            #if os(iOS) && SB_NSH
            if model.state.profiles.count > 1 {
                Button("搜索并切换配置") { choosing = true }
                    .disabled(model.active || model.busy)
                    .sheet(isPresented: $choosing) {
                        DirectorySheet(model: model, source: .profiles) { choosing = false }
                    }
            }
            #endif
            ForEach(model.state.profiles) { profile in
                let current = profile.id == model.state.selectedID
                ChoiceRow(title: profile.name, detail: profile.modeTitle, selected: current,
                          enabled: !model.active && !model.busy && !current) {
                    model.selectProfile(profile.id)
                }
            }
            if let profile = model.selected {
                Divider()
                Button { editing = profile } label: {
                    Label("默认节点与域名分组", systemImage: "point.3.connected.trianglepath.dotted")
                }.disabled(model.active || model.busy)
            }
            if model.active {
                Text("断开 VPN 后可以切换、编辑或删除配置。").font(.caption).foregroundStyle(.secondary)
            }
        }
        .panel()
        .sheet(item: $editing) { profile in PreferencesView(model: model, profile: profile) }
    }

    private func syncPanel(_ profile: Profile) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("配置同步", systemImage: "arrow.triangle.2.circlepath").font(.headline)
            if let error = profile.configSyncError { Text(error).foregroundStyle(.orange) }
            if let sync = profile.configSync, sync.conflict {
                Text("服务器和本机修改冲突，待提交的修改已保留。").foregroundStyle(.orange)
                Expandable("核对服务器版本") { Text(sync.remote ?? "").font(.caption) }
                Button("保留本机修改并重试") { resolve(profile, keepLocal: true) }
                Button("采用服务器版本") { resolve(profile, keepLocal: false) }
            } else {
                Text(profile.configSync?.pendingPolicy != nil ? "修改待同步到服务器" : "配置由服务器保存，未修改的字段继承默认配置。")
                    .font(.subheadline).foregroundStyle(.secondary)
            }
        }
        .disabled(model.busy)
        .panel()
    }

    private func resolve(_ profile: Profile, keepLocal: Bool) {
        model.run {
            try await Repository.shared.resolveConfig(profileID: profile.id, expectedRevision: profile.revision, keepLocal: keepLocal)
        }
    }
}

@MainActor
private struct SubscriptionPanel: View {
    @ObservedObject var model: VPNController
    let profileID: String
    let subscription: Subscription
    @State private var removing = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(subscription.name).font(.headline)
            Text("\(subscription.report.imported) 个节点 · 跳过 \(subscription.report.skipped) 项")
                .font(.subheadline)
            if let warnings = subscription.report.warnings, !warnings.isEmpty {
                Expandable("未导入条目") {
                    ForEach(Array(warnings.enumerated()), id: \.offset) { entry in Text(entry.element).font(.caption) }
                }
            }
            if let success = subscription.lastSuccess {
                Text("更新于 \(success.formatted())").font(.caption).foregroundStyle(.secondary)
            }
            if let error = subscription.lastError { Text(error).foregroundStyle(.orange) }
            if subscription.remote {
                Picker("自动刷新", selection: interval) {
                    Text("关闭").tag(0)
                    Text("每小时").tag(60)
                    Text("每六小时").tag(360)
                    Text("每天").tag(1440)
                }.disabled(model.busy)
            }
            Divider()
            quota.font(.caption)
            Button("移除此订阅", role: .destructive) { removing = true }
                .disabled(model.active || model.busy)
                .confirmationDialog("移除“\(subscription.name)”？", isPresented: $removing, titleVisibility: .visible) {
                    Button("移除订阅", role: .destructive) {
                        guard !model.active, profileID == model.selected?.id else { return }
                        model.run { try await Repository.shared.removeSubscription(profileID: profileID, subscriptionID: subscription.id) }
                    }
                }
        }.panel()
    }

    private var interval: Binding<Int> {
        Binding(get: { subscription.refreshMinutes }, set: { minutes in
            model.run {
                try await Repository.shared.refreshInterval(profileID: profileID, subscriptionID: subscription.id, minutes: minutes)
            }
        })
    }

    @ViewBuilder private var quota: some View {
        let metadata = subscription.metadata
        if metadata.available {
            if let used = bytes(metadata.used_bytes) { Text("已用 \(used)") }
            if let remaining = bytes(metadata.remaining_bytes) { Text("剩余 \(remaining)") }
            if let expires = metadata.expires_at, expires > 0 {
                Text("到期 \(Date(timeIntervalSince1970: expires).formatted(date: .abbreviated, time: .omitted))")
                if expires <= Date().timeIntervalSince1970 { Text("订阅已到期").foregroundStyle(.orange) }
            }
            if metadata.quota_exhausted == true { Text("订阅流量已耗尽").foregroundStyle(.orange) }
        } else { Text("服务未提供流量与到期信息").foregroundStyle(.secondary) }
    }

    private func bytes(_ value: Double?) -> String? {
        guard let value, let count = Int64(exactly: value.rounded(.towardZero)), count >= 0 else { return nil }
        return ByteCountFormatter.string(fromByteCount: count, countStyle: .binary)
    }
}

private struct Expandable<Content: View>: View {
    let title: String
    let content: Content
    @State private var expanded = false

    init(_ title: String, @ViewBuilder content: () -> Content) {
        self.title = title
        self.content = content()
    }

    var body: some View {
        Button { expanded.toggle() } label: {
            Label(title, systemImage: expanded ? "chevron.down" : "chevron.right")
        }
        if expanded { content }
    }
}
