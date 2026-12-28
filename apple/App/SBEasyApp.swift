import NetworkExtension
import SwiftUI

@main struct SBEasyApp: App {
    @StateObject private var model = VPNController()
    @Environment(\.scenePhase) private var phase

    var body: some Scene {
        WindowGroup {
            Workspace(model: model)
                .font(WorkspaceFont.body)
                .tint(Brand.blue)
                .onAppear { model.setForeground(phase == .active) }
                .onChange(of: phase) { model.setForeground($0 == .active) }
                #if os(macOS)
                .frame(minWidth: 470, minHeight: 560)
                #endif
        }
    }
}

private enum Page: Hashable { case home, nodes, profiles }
private struct ImportRequest: Identifiable {
    let id = UUID()
    var link = ""
}

@MainActor
struct Dashboard: View {
    @ObservedObject var model: VPNController
    @State private var page = Page.home
    @State private var request: ImportRequest?

    var body: some View {
        TabView(selection: $page) {
            Screen(model: model, title: "sb-easy", symbol: nil) {
                ConnectionCard(model: model, add: add)
                if let live = model.live {
                    TrafficPanel(live: live)
                } else if model.status == .connected {
                    ProgressView("正在读取实时状态…")
                }
                if let profile = model.selected {
                    shortcuts(profile)
                } else {
                    Text("使用管理端的注册链接，或导入自己的 HTTPS 订阅和离线节点。")
                        .foregroundStyle(.secondary)
                }
            }
            .tabItem { Label("总览", systemImage: "house") }.tag(Page.home)

            Screen(model: model, title: "代理", symbol: "network") {
                Nodes(model: model)
            }
            .tabItem { Label("代理", systemImage: "network") }.tag(Page.nodes)

            Screen(model: model, title: "配置", symbol: "slider.horizontal.3") {
                Profiles(model: model, add: add)
            }
            .tabItem { Label("配置", systemImage: "slider.horizontal.3") }.tag(Page.profiles)
        }
        .sheet(item: $request) { input in ImportView(model: model, enrollment: input.link) }
    }

    private func add() { request = ImportRequest() }

    private func shortcuts(_ profile: Profile) -> some View {
        VStack(spacing: 12) {
            HStack {
                Text("常用操作").font(WorkspaceFont.headline)
                Spacer()
                Button(action: model.refresh) {
                    Label("刷新配置", systemImage: "arrow.clockwise").font(WorkspaceFont.subheadline)
                }.disabled(model.busy)
            }
            Button { page = .nodes } label: {
                Shortcut(title: "切换节点与测速", icon: "network",
                         detail: model.live.map { "\($0.groups.count) 个策略组" } ?? "连接后可查看节点和延迟")
            }
            Button { page = .profiles } label: {
                Shortcut(title: "配置与订阅", icon: "square.stack.3d.up",
                         detail: "\(profile.modeTitle) · \(profile.subscriptions.count) 个订阅")
            }
        }
        .buttonStyle(.plain)
    }
}

@MainActor
private struct Screen<Content: View>: View {
    @ObservedObject var model: VPNController
    let title: String
    let symbol: String?
    @ViewBuilder let content: () -> Content
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 16) {
                HStack {
                    if let symbol {
                        Image(systemName: symbol).foregroundStyle(Brand.blue).font(.title2)
                    } else { BrandMark() }
                    Text(title).font(WorkspaceFont.title.bold()).foregroundStyle(scheme == .dark ? Color.white : Brand.ink)
                    Spacer()
                    if model.busy { ProgressView().accessibilityLabel("操作中") }
                }
                if model.rollback {
                    Label("更新未通过，正在使用上次成功的配置。", systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange)
                }
                if let error = model.error {
                    Label(error, systemImage: "exclamationmark.circle").foregroundStyle(.red)
                }
                content()
            }
            .padding(20)
            .frame(maxWidth: 780)
            .frame(maxWidth: .infinity)
        }
        .background(scheme == .dark ? Brand.ink : Brand.mist)
    }
}

@MainActor
private struct ConnectionCard: View {
    @ObservedObject var model: VPNController
    let add: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            HStack(spacing: 12) {
                Circle()
                    .fill(model.status == .connected ? Brand.green : Color.white.opacity(0.75))
                    .frame(width: 10, height: 10)
                    .padding(4).background(Color.white.opacity(0.85), in: Circle())
                    .accessibilityHidden(true)
                Text(model.selected == nil ? "添加首个配置" : model.statusText)
                    .font(WorkspaceFont.title.bold())
            }
            Label(model.selected?.name ?? "还没有可用的 VPN 配置", systemImage: "shield")
                .font(WorkspaceFont.subheadline).lineLimit(2)
            Button(action: toggle) {
                Label(buttonTitle, systemImage: model.selected == nil ? "plus" : "power")
                    .font(WorkspaceFont.headline)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 12)
                    .foregroundStyle(Brand.blue)
                    .background(.white, in: RoundedRectangle(cornerRadius: 12))
            }
            .buttonStyle(.plain)
            .disabled(model.busy || model.status == .disconnecting)
        }
        .foregroundStyle(.white)
        .padding(22)
        .background(LinearGradient(colors: [Brand.blue, Color(red: 0.12, green: 0.23, blue: 0.78)],
                                   startPoint: .topLeading, endPoint: .bottomTrailing),
                    in: RoundedRectangle(cornerRadius: 20))
    }

    private var buttonTitle: String {
        if model.active { return "断开连接" }
        return model.selected == nil ? "添加配置" : "连接 VPN"
    }

    private func toggle() {
        if model.active { model.disconnect() }
        else if model.selected == nil { add() }
        else { model.connect() }
    }
}

private struct TrafficPanel: View {
    let live: LiveSnapshot

    var body: some View {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 136), spacing: 12)], alignment: .leading, spacing: 18) {
            if live.traffic_available {
                metric("上传", "arrow.up.circle", ByteCountFormatter.string(fromByteCount: live.upload_total, countStyle: .binary))
                metric("下载", "arrow.down.circle", ByteCountFormatter.string(fromByteCount: live.download_total, countStyle: .binary))
            }
            metric("活动连接", "link", String(live.connections))
            metric("内存", "memorychip", ByteCountFormatter.string(fromByteCount: live.memory_bytes, countStyle: .memory))
        }
        .panel()
    }

    private func metric(_ title: String, _ icon: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Label(title, systemImage: icon).font(WorkspaceFont.caption).foregroundStyle(.secondary)
            Text(value).font(WorkspaceFont.headline).monospacedDigit()
        }
        .accessibilityElement(children: .combine)
    }
}

private struct Shortcut: View {
    let title: String
    let icon: String
    let detail: String

    var body: some View {
        HStack(spacing: 14) {
            Image(systemName: icon)
                .font(.title3).foregroundStyle(Brand.blue)
                .padding(10).background(Brand.blue.opacity(0.10), in: RoundedRectangle(cornerRadius: 12))
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(WorkspaceFont.headline)
                Text(detail).font(WorkspaceFont.subheadline).foregroundStyle(.secondary)
            }
            Spacer()
            Image(systemName: "chevron.right").foregroundStyle(.secondary)
        }
        .panel()
        .contentShape(Rectangle())
    }
}
