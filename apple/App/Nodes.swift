import NetworkExtension
import SwiftUI

@MainActor
struct Nodes: View {
    @ObservedObject var model: VPNController
    @State private var search = ""
    #if os(iOS) && SB_NSH
    @State private var picker: LiveGroup?
    @State private var useNativeList = false
    #endif

    private var groups: [LiveGroup] {
        let groups = model.live?.groups ?? []
        let query = search.trimmingCharacters(in: .whitespacesAndNewlines)
        if query.isEmpty { return groups }
        return groups.compactMap { group in
            if group.tag.localizedCaseInsensitiveContains(query) { return group }
            var match = group
            match.items = group.items.filter { $0.tag.localizedCaseInsensitiveContains(query) }
            return match.items.isEmpty ? nil : match
        }
    }

    private func delayText(_ delay: Int?) -> String? {
        guard let delay, delay > 0 else { return nil }
        return "\(delay) ms"
    }

    private func nativeChoices(_ group: LiveGroup) -> some View {
        LazyVStack(spacing: 4) {
            ForEach(group.items) { item in
                ChoiceRow(title: item.tag, detail: delayText(item.delay_ms),
                          selected: group.selected == item.tag, enabled: group.selectable && !model.busy) {
                    model.select(group: group.tag, target: item.tag)
                }
            }
        }.panel()
    }

    var body: some View {
        if let live = model.live {
            if live.groups.isEmpty {
                Text("当前配置没有策略组。").panel()
            } else {
                HStack {
                    Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                    TextField("搜索节点或策略组", text: $search)
                    if !search.isEmpty {
                        Button { search = "" } label: { Image(systemName: "xmark.circle.fill") }
                            .accessibilityLabel("清空搜索")
                    }
                }.panel()
                let matches = groups
                if matches.isEmpty { Text("没有匹配的节点或策略组。").foregroundStyle(.secondary) }
                ForEach(matches) { group in
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text(group.tag).font(.headline)
                            Spacer()
                            Button { model.probe(group.tag) } label: {
                                Label("测速", systemImage: "speedometer")
                            }.disabled(model.busy)
                        }
                        Text(group.selectable ? "当前节点 · \(group.selected)" : "自动选择 · \(group.selected)")
                            .font(.subheadline).foregroundStyle(.secondary)
                    }
                    #if os(iOS) && SB_NSH
                    if group.selectable && !useNativeList && search.isEmpty {
                        Button("选择节点（\(group.items.count)）") { picker = group }
                            .disabled(model.busy)
                    } else {
                        nativeChoices(group)
                    }
                    #else
                    nativeChoices(group)
                    #endif
                }
                #if os(iOS) && SB_NSH
                .sheet(item: $picker) { group in
                    DirectorySheet(model: model, source: .nodes(group.id)) { useNativeList = true }
                }
                #endif
            }
        } else {
            Label(model.status == .connected ? "正在读取节点状态…" : "请在首页连接 VPN，再选择节点或测量延迟。", systemImage: "network")
                .panel()
        }
    }
}
