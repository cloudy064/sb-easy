import SwiftUI

// tvOS has neither a NativeShell slice nor WKWebView. The same display model
// drives focusable TV controls and the offline fallback for both other apps.
struct SystemWorkspace: View {
    let document: WorkspaceDocument
    let choose: (String) -> Void
    @Environment(\.colorScheme) private var scheme
    @State private var search = ""
    @State private var category = ""
    @State private var byDelay = false
    #if os(tvOS)
    @ScaledMetric(relativeTo: .body) private var cellWidth: CGFloat = 285
    #else
    @ScaledMetric(relativeTo: .body) private var cellWidth: CGFloat = 145
    #endif

    private var categories: [String] {
        var seen = Set<String>()
        return document.rows.compactMap(\.group).filter { seen.insert($0).inserted }
    }
    private var rows: [WorkspaceDocument.Row] {
        let query = search.trimmingCharacters(in: .whitespacesAndNewlines)
        let filtered = document.rows.filter { row in
            (category.isEmpty || row.group == category) &&
            (query.isEmpty || [row.name, row.group, row.detail].compactMap { $0 }
                .contains { $0.localizedCaseInsensitiveContains(query) })
        }
        return byDelay ? filtered.sorted { ($0.latency ?? .max) < ($1.latency ?? .max) } : filtered
    }

    var body: some View {
        #if os(tvOS)
        if let back = document.back {
            layout.onExitCommand { choose(back.id) }
        } else if document.active != "home" {
            layout.onExitCommand { choose("home") }
        } else { layout }
        #else
        layout
        #endif
    }

    private var layout: some View {
        VStack(spacing: 0) {
            tabs
            ScrollViewReader { reader in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 18) {
                        header.id("top")
                        if let hero = document.hero { heroCard(hero) }
                        if !document.stats.isEmpty { stats }
                        if !document.actions.isEmpty { actions }
                        sections
                        if document.searchable { filters }
                        directory
                    }
                    .padding(24)
                    .frame(maxWidth: 1080)
                    .frame(maxWidth: .infinity)
                }
                .onChange(of: document.screen) { _ in
                    search = ""
                    category = ""
                    byDelay = false
                    reader.scrollTo("top", anchor: .top)
                }
                .onChange(of: categories) { groups in
                    if !groups.contains(category) { category = "" }
                }
            }
        }
        .background(scheme == .dark ? Brand.ink : Brand.mist)
    }

    private var tabs: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 14) {
                ForEach(document.tabs) { action in
                    Button(action.label) { choose(action.id) }
                        .disabled(action.disabled)
                        .accessibilityAddTraits(document.active == action.id ? .isSelected : [])
                        .padding(.vertical, 8)
                        .overlay(alignment: .bottom) {
                            if document.active == action.id { Capsule().fill(Brand.blue).frame(height: 3) }
                        }
                }
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 10)
        }
        #if os(tvOS)
        .focusSection()
        #endif
    }
    private var header: some View {
        HStack(spacing: 14) {
            if let back = document.back { button(back) } else { BrandMark() }
            VStack(alignment: .leading, spacing: 5) {
                Text(document.title).font(WorkspaceFont.title.bold())
                if let subtitle = document.subtitle { Text(subtitle).foregroundStyle(.secondary) }
            }
            Spacer()
        }
    }
    private func heroCard(_ hero: WorkspaceDocument.Hero) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 10) {
                Circle().fill(hero.tone == "good" ? Brand.green : Color.white.opacity(0.5))
                    .frame(width: 12, height: 12)
                Text(hero.title).font(WorkspaceFont.title2.bold())
            }
            Text(hero.detail).font(WorkspaceFont.headline)
            if let primary = hero.action { button(primary).tint(Brand.ink) }
        }
        .foregroundStyle(Color.white)
        .padding(24)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Brand.blue, in: RoundedRectangle(cornerRadius: 22))
    }
    private var stats: some View {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: cellWidth), spacing: 16)], alignment: .leading, spacing: 16) {
            ForEach(document.stats, id: \.label) { stat in
                VStack(alignment: .leading, spacing: 6) {
                    Text(stat.label).font(WorkspaceFont.caption).foregroundStyle(.secondary)
                    Text(stat.value).font(WorkspaceFont.headline.monospacedDigit())
                }
                .accessibilityElement(children: .combine)
            }
        }.panel()
    }
    @ViewBuilder private func button(_ action: WorkspaceDocument.Action) -> some View {
        if action.primary {
            Button(action.label) { choose(action.id) }.buttonStyle(.borderedProminent).disabled(action.disabled)
        } else {
            Button(action.label, role: action.danger ? .destructive : nil) { choose(action.id) }
                .buttonStyle(.bordered).disabled(action.disabled)
        }
    }
    private var actions: some View {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: cellWidth), spacing: 16)], alignment: .leading, spacing: 16) {
            ForEach(document.actions) { action in button(action) }
        }
    }
    private var sections: some View {
        ForEach(Array(document.sections.enumerated()), id: \.offset) { _, section in
            VStack(alignment: .leading, spacing: 12) {
                Text(section.title).font(WorkspaceFont.headline)
                ForEach(Array(section.items.enumerated()), id: \.offset) { _, item in
                    if let id = item.id {
                        Button(role: item.danger ? .destructive : nil) { choose(id) } label: { info(item) }
                            .disabled(item.disabled)
                    } else { info(item) }
                }
            }.panel()
        }
    }
    private func info(_ item: WorkspaceDocument.Item) -> some View {
        HStack(spacing: 12) {
            if let checked = item.checked {
                Image(systemName: checked ? "checkmark.circle.fill" : "circle")
            }
            VStack(alignment: .leading, spacing: 4) {
                Text(item.label)
                if let detail = item.detail { Text(detail).font(WorkspaceFont.caption).foregroundStyle(.secondary) }
            }
            Spacer()
            if let value = item.value { Text(value).font(WorkspaceFont.subheadline).foregroundStyle(.secondary) }
            if item.id != nil && item.checked == nil { Image(systemName: "chevron.right") }
        }
        .multilineTextAlignment(.leading)
        .frame(minHeight: 44)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }
    private var filters: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                TextField("搜索名称或分组", text: $search)
                if document.rows.contains(where: { $0.latency != nil }) {
                    Button(byDelay ? "默认顺序" : "低延迟优先") { byDelay.toggle() }
                }
            }
            if categories.count > 1 {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 12) {
                        ForEach([""] + categories, id: \.self) { option in
                            Button { category = option } label: {
                                if option == category { Image(systemName: "checkmark") }
                                Text(option.isEmpty ? "全部" : option)
                            }
                        }
                    }.padding(8)
                }
            }
        }.panel()
    }
    @ViewBuilder private var directory: some View {
        let matches = rows
        if matches.isEmpty {
            if !document.rows.isEmpty { Text("暂无匹配项").foregroundStyle(.secondary) }
            else if let empty = document.empty { Text(empty).foregroundStyle(.secondary) }
        }
        ForEach(matches) { row in
            Button {
                choose(row.id)
            } label: {
                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(row.name).font(WorkspaceFont.headline)
                        Text([row.group, row.detail].compactMap { $0 }.joined(separator: " · "))
                            .font(WorkspaceFont.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    if let delay = row.latency { Text("\(delay) ms").monospacedDigit() }
                    if row.id == document.selected { Label("当前", systemImage: "checkmark.circle.fill") }
                    else if !row.disabled { Text(document.action ?? "选择") }
                }
                .frame(minHeight: 54)
                .contentShape(Rectangle())
            }
            .disabled(row.disabled)
        }
    }
}
