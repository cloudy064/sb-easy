#if os(iOS) && SB_NSH
import NativeShell
import NetworkExtension
import SwiftUI

@MainActor
struct DirectorySheet: View {
    enum Source {
        case nodes(String)
        case profiles
    }

    @ObservedObject var model: VPNController
    let source: Source
    let fallback: () -> Void
    @Environment(\.dismiss) private var dismiss

    private var directory: Directory? {
        switch source {
        case .nodes(let id):
            guard let group = model.live?.groups.first(where: { $0.id == id && $0.selectable }) else { return nil }
            return .nodes(group, busy: model.busy || model.status != .connected)
        case .profiles:
            let choices = model.state.profiles.map {
                Directory.ProfileChoice(id: $0.id, name: $0.name, mode: $0.modeTitle)
            }
            return .profiles(choices, selected: model.state.selectedID, busy: model.busy || model.active)
        }
    }

    private func showNativeList() {
        fallback()
        dismiss()
    }

    private func choose(_ id: String) {
        guard !model.busy else { return }
        // The model may have changed since the tap crossed the JS bridge.
        switch source {
        case .nodes(let groupID):
            guard model.status == .connected,
                  let group = model.live?.groups.first(where: { $0.id == groupID && $0.selectable }),
                  group.items.contains(where: { $0.tag == id }) else { return }
            model.select(group: group.tag, target: id)
        case .profiles:
            guard !model.active, id != model.state.selectedID,
                  model.state.profiles.contains(where: { $0.id == id }) else { return }
            model.selectProfile(id)
        }
        dismiss()
    }

    var body: some View {
        VStack {
            HStack {
                Button("使用原生列表", action: showNativeList)
                Spacer()
                Button("取消") { dismiss() }
            }.padding(.horizontal).padding(.top)
            if let directory {
                EmbeddedDirectory(directory: directory, choose: choose, fallback: showNativeList)
            } else {
                Text("策略组已不可用，请返回重新选择。")
                Spacer()
            }
        }
    }
}

// This value never holds the profile's subscription, configuration or credentials.
private enum Directory: Equatable {
    struct ProfileChoice: Equatable {
        let id: String
        let name: String
        let mode: String
    }

    case nodes(LiveGroup, busy: Bool)
    case profiles([ProfileChoice], selected: String?, busy: Bool)

    var snapshot: [String: Any] {
        switch self {
        case .nodes(let group, let busy):
            let rows = group.items.map { item -> [String: Any] in
                var row: [String: Any] = ["id": item.tag, "name": item.tag, "group": item.type, "disabled": busy]
                if let delay = item.delay_ms, delay > 0 { row["latency"] = delay }
                return row
            }
            return ["title": group.tag, "selected": group.selected, "rows": rows]
        case .profiles(let profiles, let selected, let busy):
            let rows = profiles.map { profile -> [String: Any] in
                ["id": profile.id, "name": profile.name, "group": profile.mode,
                 "disabled": busy || profile.id == selected]
            }
            return ["title": "切换配置", "selected": selected ?? "", "action": "切换", "rows": rows]
        }
    }
}

@MainActor
private struct EmbeddedDirectory: UIViewRepresentable {
    let directory: Directory
    let choose: (String) -> Void
    let fallback: () -> Void

    // Avoid rebuilding and sending rows when only traffic counters changed.
    final class Coordinator {
        var directory: Directory?
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeUIView(context: Context) -> NshAppView {
        let view = NshAppView()
        context.coordinator.directory = directory
        view.params = directory.snapshot
        view.handle("select") { data, _ in
            if let id = (data as? [String: Any])?["id"] as? String { choose(id) }
        }
        view.onError = { _ in DispatchQueue.main.async { fallback() } }
        do {
            guard let url = Bundle.main.url(forResource: "bundle", withExtension: "nshc", subdirectory: "nsh")
            else { throw CocoaError(.fileNoSuchFile) }
            try view.grantCapabilities(#"{"host":["select"]}"#)
            try view.loadBundle(at: url)
        } catch {
            DispatchQueue.main.async { fallback() }
        }
        return view
    }

    func updateUIView(_ view: NshAppView, context: Context) {
        guard context.coordinator.directory != directory else { return }
        context.coordinator.directory = directory
        view.send("snapshot", directory.snapshot)
    }

    static func dismantleUIView(_ view: NshAppView, coordinator: Coordinator) {
        view.removeHandler("select")
        view.onError = nil
    }
}
#endif
