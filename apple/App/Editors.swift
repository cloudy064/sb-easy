import NetworkExtension
import SwiftUI

private enum Source: String, CaseIterable {
    case enrollment = "注册链接"
    case remote = "HTTPS 订阅"
    case local = "离线订阅"

    var hint: String {
        switch self {
        case .enrollment: return "粘贴管理端生成的一次性注册链接。"
        case .remote: return "远程订阅默认每六小时更新。连接期间由 VPN 扩展检查更新。"
        case .local: return "支持 URI、Clash YAML 和 sing-box JSON，导入代理节点及其专用 DNS。"
        }
    }
}

@MainActor
struct ImportView: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var model: VPNController
    let enrollment: String
    @State private var source = Source.enrollment
    @State private var name = ""
    @State private var content = ""
    @State private var addToCurrent = false

    init(model: VPNController, enrollment: String, addingSubscription: Bool = false) {
        self.model = model
        self.enrollment = enrollment
        _source = State(initialValue: addingSubscription ? .remote : .enrollment)
        _addToCurrent = State(initialValue: addingSubscription)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("导入方式") {
                    Picker("来源", selection: $source) {
                        ForEach(Source.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                    }
                    Text(source.hint).font(WorkspaceFont.subheadline).foregroundStyle(.secondary)
                    TextField("名称（可选）", text: $name)
                }
                Section(source.rawValue) {
                    #if os(tvOS)
                    TextField(source == .enrollment ? "sbeasy://enroll…" : "订阅地址或内容", text: $content)
                    #else
                    TextEditor(text: $content)
                        .frame(minHeight: 130).font(.body.monospaced())
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                    #endif
                    if source != .enrollment, let current = model.selected {
                        Toggle("添加到「\(current.name)」", isOn: $addToCurrent)
                    }
                }
                if model.active {
                    Text("导入可能切换当前配置，请先断开 VPN。").foregroundStyle(.secondary)
                    Button("断开连接", action: model.disconnect).disabled(model.busy || model.status == .disconnecting)
                }
                Button(action: submit) {
                    Label("确认导入", systemImage: "square.and.arrow.down")
                }
                .buttonStyle(.borderedProminent)
                .disabled(model.busy || model.active || content.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                if model.busy { ProgressView() }
                if let error = model.error { Text(error).foregroundStyle(.red) }
            }
            .navigationTitle("添加配置")
            .toolbar { Button("关闭") { dismiss() } }
            .onAppear { if content.isEmpty && source == .enrollment { content = enrollment } }
        }
        #if os(macOS)
        .formStyle(.grouped).frame(width: 500, height: 550)
        #endif
    }

    private func submit() {
        let value = content.trimmingCharacters(in: .whitespacesAndNewlines)
        let currentID = addToCurrent ? model.selected?.id : nil
        model.run { [name, source] in
            if source == .enrollment {
                try await Repository.shared.enroll(value, name: name)
            } else if let id = currentID {
                try await Repository.shared.addSubscription(profileID: id, name: name, content: value, remote: source == .remote)
            } else {
                try await Repository.shared.createIndependent(name: name, content: value, remote: source == .remote)
            }
            dismiss()
        }
    }
}

@MainActor
struct PreferencesView: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var model: VPNController
    let profile: Profile
    @State private var preferences = Preferences()
    @State private var nodes: [String] = []
    @State private var groupName = ""
    @State private var domains = ""
    @State private var target = ""

    private var domainList: [String] {
        domains.split(whereSeparator: { $0 == "," || $0 == "，" || $0.isWhitespace }).map { $0.lowercased() }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section(profile.name) {
                    Picker("默认节点", selection: Binding(get: { preferences.selected_tag ?? "" },
                                                        set: { preferences.selected_tag = $0.isEmpty ? nil : $0 })) {
                        Text("跟随策略组").tag("")
                        ForEach(nodes, id: \.self) { Text($0).tag($0) }
                    }
                }
                Section("域名分组") {
                    ForEach(preferences.local_groups) { group in
                        VStack(alignment: .leading, spacing: 6) {
                            Text(group.name).font(WorkspaceFont.headline)
                            Text(group.domains.joined(separator: ", ")).font(WorkspaceFont.caption)
                            Label(group.outbound, systemImage: "network").font(WorkspaceFont.caption).foregroundStyle(.secondary)
                            Button("删除分组", role: .destructive) { preferences.local_groups.removeAll { $0.id == group.id } }
                        }
                    }
                    Text("分组同时决定 DNS 出口，管理端的精确地址、私有网络与保护规则保持优先。")
                        .font(WorkspaceFont.caption).foregroundStyle(.secondary)
                }
                Section("新建分组") {
                    TextField("分组名称", text: $groupName)
                    TextField("域名，以逗号分隔", text: $domains)
                    Picker("分组节点", selection: $target) {
                        Text("选择节点").tag("")
                        ForEach(nodes, id: \.self) { Text($0).tag($0) }
                    }
                    Button("添加分组") {
                        preferences.local_groups.append(LocalGroup(name: groupName, domains: domainList, outbound: target))
                        groupName = ""
                        domains = ""
                    }.disabled(groupName.isEmpty || domainList.isEmpty || target.isEmpty)
                }
                Button("保存设置") {
                    model.run { [preferences] in
                        try await Repository.shared.preferences(preferences, profileID: profile.id)
                        dismiss()
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(model.busy || model.active || profile.id != model.selected?.id)
                if let error = model.error { Text(error).foregroundStyle(.red) }
            }
            .navigationTitle("本地设置")
            .toolbar { Button("关闭") { dismiss() } }
            .task {
                preferences = profile.preferences
                if let (_, credentials) = try? await SecureStore.shared.profile(profile.id),
                   let runtime = try? Core.runtime(profile, credentials: credentials) {
                    nodes = (try? Core.outboundTags(runtime)) ?? []
                }
            }
        }
        #if os(macOS)
        .formStyle(.grouped).frame(width: 500, height: 550)
        #endif
    }
}
