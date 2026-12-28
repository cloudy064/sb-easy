import Foundation
import XCTest

final class WorkspaceTests: XCTestCase {
    private func input() -> WorkspaceInput {
        var profile = Profile(name: "办公室", mode: .managed)
        profile.sourceConfig = "not-for-display"
        profile.lastGoodRuntime = "not-for-display"
        profile.configSync = ManagedConfigSync(remote: "not-for-display", conflict: true)
        profile.configSyncError = "not-for-display"
        profile.preferences = Preferences(selected_tag: "A", local_groups: [
            LocalGroup(id: "rule", name: "工作", domains: ["not-for-display.test"], outbound: "B")
        ])
        var subscription = Subscription(name: "https://example.test/not-for-display", nodesJSON: "not-for-display",
            report: ImportReport(imported: 2, skipped: 1, notice: "not-for-display", warnings: ["not-for-display"]),
            metadata: Quota(available: true, used_bytes: 1024, total_bytes: 2048, remaining_bytes: 1024), remote: true)
        subscription.lastError = "not-for-display"
        profile.subscriptions = [subscription]
        let store = StoreState(profiles: [profile, Profile(name: "旅行", mode: .independent)], selectedID: profile.id)
        let a = LiveItem(tag: "A", type: "http", delay_ms: 21)
        let b = LiveItem(tag: "B", type: "socks")
        let live = LiveSnapshot(traffic_available: true, upload_total: 512, download_total: 8192,
            connections: 3, memory_bytes: 1048576, groups: [
                LiveGroup(tag: "日本", type: "selector", selected: "A", selectable: true, items: [a, b]),
                LiveGroup(tag: "自动", type: "urltest", selected: "B", selectable: false, items: [b, a])
            ])
        return WorkspaceInput(store: store, status: .online, live: live, targets: ["A", "B"])
    }
    private func controls(_ doc: WorkspaceDocument) -> [(String, Bool)] {
        var result = (doc.tabs + doc.actions).map { ($0.id, $0.disabled) }
        if let back = doc.back { result.append((back.id, back.disabled)) }
        if let toggle = doc.hero?.action { result.append((toggle.id, toggle.disabled)) }
        for item in doc.sections.flatMap(\.items) {
            if let id = item.id { result.append((id, item.disabled)) }
        }
        return result + doc.rows.map { ($0.id, $0.disabled) }
    }

    func testDocumentsAndActionAllowlist() throws {
        let state = input()
        let profile = try XCTUnwrap(state.profile)
        let session = WorkspaceSession()
        let pages: [WorkspacePage] = [.home, .profiles, .proxies, .group("日本"), .subscriptions,
            .subscription(profile.subscriptions[0].id), .routing, .routeTarget("rule"), .routeTarget(nil),
            .traffic, .settings, .tools, .logs]
        for page in pages {
            let plan = session.plan(page, state)
            let document = plan.document
            let data = try document.dictionary()
            XCTAssertEqual(data["mode"] as? String, "workspace")
            XCTAssertTrue(document.tabs.contains { $0.id == document.active })
            XCTAssertEqual(document.tabs.map(\.label), ["总览", "代理", "订阅", "路由", "流量", "设置"])
            XCTAssertEqual(document, session.plan(page, state).document, "A poll should not invalidate visible choices")
            let encoded = try Core.json(document)
            for forbidden in ["not-for-display", profile.id, profile.credentialRef, profile.subscriptions[0].id,
                              "nodesJSON", "agent_settings", "sourceConfig", "https://"] {
                XCTAssertFalse(encoded.contains(forbidden))
            }
            let buttons = controls(document)
            XCTAssertEqual(Set(buttons.map { $0.0 }).count, buttons.count)
            for (id, disabled) in buttons { XCTAssertEqual(plan.command(id) == nil, disabled) }
            XCTAssertNil(plan.command("removeProfile"))
            XCTAssertNil(plan.command(profile.id))
        }
    }

    func testConnectionAndProfileLock() throws {
        let session = WorkspaceSession()
        var state = input()
        let empty = session.plan(.home, WorkspaceInput(store: StoreState()))
        XCTAssertEqual(empty.command(try XCTUnwrap(empty.document.hero?.action?.id)), .addProfile)
        let home = session.plan(.home, state)
        let disconnect = try XCTUnwrap(home.document.hero?.action?.id)
        XCTAssertEqual(home.command(disconnect), .disconnect)
        state.status = .stopping
        XCTAssertNil(session.plan(.home, state).command(disconnect))
        XCTAssertTrue(session.plan(.profiles, state).document.rows.allSatisfy(\.disabled))
        state.status = .offline
        let offline = session.plan(.home, state)
        XCTAssertEqual(offline.command(try XCTUnwrap(offline.document.hero?.action?.id)), .connect)
        XCTAssertNil(offline.command(disconnect))
        let profiles = session.plan(.profiles, state)
        let choice = try XCTUnwrap(profiles.document.rows.last?.id)
        XCTAssertEqual(profiles.command(choice), .selectProfile(state.store.profiles[1].id))
        state.busy = true
        XCTAssertNil(session.plan(.profiles, state).command(choice))
    }

    func testSelectorDoesNotRetargetAfterRefresh() throws {
        var state = input()
        let session = WorkspaceSession()
        let plan = session.plan(.group("日本"), state)
        let row = try XCTUnwrap(plan.document.rows.last)
        XCTAssertEqual(plan.command(row.id), .selectNode("日本", "B"))
        XCTAssertEqual(plan.document.rows.first?.latency, 21)
        state.live?.groups[0].items.reverse()
        XCTAssertEqual(session.plan(.group("日本"), state).command(row.id), .selectNode("日本", "B"))
        state.live?.groups[0].items.removeFirst()
        XCTAssertNil(session.plan(.group("日本"), state).command(row.id))
        let automatic = session.plan(.group("自动"), state)
        XCTAssertTrue(automatic.document.rows.allSatisfy(\.disabled))
        let probe = try XCTUnwrap(automatic.document.actions.first?.id)
        XCTAssertEqual(automatic.command(probe), .probe("自动"))
        state.status = .offline
        XCTAssertNil(session.plan(.group("自动"), state).command(probe))
    }

    func testReusedTagsAndUntrustedDisplayNames() throws {
        var state = input()
        let session = WorkspaceSession()
        let first = session.plan(.group("日本"), state)
        let choice = try XCTUnwrap(first.document.rows.last?.id)
        state.store.selectedID = state.store.profiles[1].id
        let second = session.plan(.group("日本"), state)
        XCTAssertNil(second.command(choice))
        XCTAssertNotEqual(second.document.rows.last?.id, choice)
        let id = UUID().uuidString.lowercased()
        XCTAssertEqual(WorkspaceSession.label("local-\(id)/东京"), "东京")
        for name in ["https://example.test/sub", "local-\(id)/https://example.test/sub", "A\nB", id] {
            XCTAssertEqual(WorkspaceSession.label(name), "未命名")
        }
    }

    func testSubscriptionsAndRouting() throws {
        var state = input()
        let session = WorkspaceSession()
        let subscription = try XCTUnwrap(state.profile?.subscriptions.first)
        let detail = session.plan(.subscription(subscription.id), state)
        let commands = controls(detail.document).compactMap { detail.command($0.0) }
        XCTAssertTrue(commands.contains(.refreshSubscription(subscription.id)))
        XCTAssertTrue(commands.contains(.interval(subscription.id, 60)))
        XCTAssertFalse(commands.contains(.interval(subscription.id, 360)))
        XCTAssertFalse(commands.contains(.removeSubscription(subscription.id)))
        XCTAssertTrue(commands.contains(.showWarnings(subscription.id)))
        XCTAssertTrue(session.plan(.routeTarget(nil), state).document.rows.allSatisfy(\.disabled))
        state.status = .offline
        let group = session.plan(.routeTarget("rule"), state)
        let target = try XCTUnwrap(group.document.rows.first?.id)
        XCTAssertEqual(group.command(target), .setTarget("rule", "A"))
        state.store.profiles[0].preferences.local_groups = []
        XCTAssertNil(session.plan(.routeTarget("rule"), state).command(target))
        let defaults = session.plan(.routeTarget(nil), state)
        XCTAssertEqual(defaults.command(try XCTUnwrap(defaults.document.rows.first?.id)), .setTarget(nil, nil))
        let unlocked = session.plan(.subscription(subscription.id), state)
        XCTAssertTrue(controls(unlocked.document).contains { unlocked.command($0.0) == .removeSubscription(subscription.id) })
    }

    func testLiveTrafficAndLogs() {
        var state = input()
        let session = WorkspaceSession()
        XCTAssertEqual(session.plan(.traffic, state).document.stats.count, 4)
        state.live?.traffic_available = false
        XCTAssertEqual(session.plan(.traffic, state).document.stats.count, 2)
        state.events = Array(repeating: WorkspaceEvent(kind: .checked), count: 56)
        let logs = session.plan(.logs, state)
        XCTAssertEqual(logs.document.sections.first?.items.count, 50)
        XCTAssertNil(logs.document.empty)
        state.events = []
        XCTAssertTrue(session.plan(.logs, state).document.actions[0].disabled)
    }

    func testWebResourcesAreLocalAndBounded() throws {
        XCTAssertNotNil(WorkspaceAsset(WorkspaceAsset.entry))
        for (path, mime) in [("facades/app.js", "text/javascript; charset=utf-8"),
                             ("assets/fonts/Vibe42Sans-Variable.0123456789.ttf", "font/ttf"),
                             ("app.wasm", "application/wasm"), ("app.wasm.bin", "application/octet-stream")] {
            XCTAssertEqual(WorkspaceAsset(try XCTUnwrap(URL(string: "sbeasynsh://app/" + path)))?.mime, mime)
        }
        for value in ["https://example.test/frame.html", "file:///app/frame.html", "sbeasynsh://remote/frame.html",
                      "sbeasynsh://app/../app.js", "sbeasynsh://app/%2e%2e/app.js", "sbeasynsh://app/a.js?q=1",
                      "sbeasynsh://app/data.db", "sbeasynsh://app/a.html", "sbeasynsh://app/custom.ttf",
                      "sbeasynsh://app/assets/fonts/extra/file.ttf", "sbeasynsh://app/assets/fonts/../file.ttf",
                      "sbeasynsh://app/assets/fonts/face.ttf?v=1"] {
            XCTAssertNil(WorkspaceAsset(try XCTUnwrap(URL(string: value))))
        }
    }
}

#if os(Linux)
@main enum LinuxWorkspaceTests {
    static func main() {
        XCTMain([testCase([
            ("testDocumentsAndActionAllowlist", WorkspaceTests.testDocumentsAndActionAllowlist),
            ("testConnectionAndProfileLock", WorkspaceTests.testConnectionAndProfileLock),
            ("testSelectorDoesNotRetargetAfterRefresh", WorkspaceTests.testSelectorDoesNotRetargetAfterRefresh),
            ("testReusedTagsAndUntrustedDisplayNames", WorkspaceTests.testReusedTagsAndUntrustedDisplayNames),
            ("testSubscriptionsAndRouting", WorkspaceTests.testSubscriptionsAndRouting),
            ("testLiveTrafficAndLogs", WorkspaceTests.testLiveTrafficAndLogs),
            ("testWebResourcesAreLocalAndBounded", WorkspaceTests.testWebResourcesAreLocalAndBounded)
        ])])
    }
}
#endif
