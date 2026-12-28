#if SB_NSH && (os(iOS) || os(macOS))
import SwiftUI
#if os(iOS)
import NativeShell
#else
import WebKit
#endif

@MainActor
struct EmbeddedWorkspace {
    let document: WorkspaceDocument
    let choose: (String) -> Void
    let loaded: () -> Void
    let failed: () -> Void
    @Environment(\.colorScheme) var scheme

    @MainActor
    final class Coordinator: NSObject {
        var parent: EmbeddedWorkspace
        var ready = false
        var closed = false
        var last: WorkspaceDocument?
        var timeout: Task<Void, Never>?

        init(_ parent: EmbeddedWorkspace) { self.parent = parent }

        func startTimer() {
            timeout = Task { [weak self] in
                do { try await Task.sleep(nanoseconds: 20_000_000_000) } catch { return }
                if self?.ready == false { self?.fail() }
            }
        }

        func fail() {
            guard !closed else { return }
            close()
            let fallback = parent.failed
            DispatchQueue.main.async { fallback() }
        }
        func didLoad() {
            ready = true
            timeout?.cancel()
            DispatchQueue.main.async { [weak self] in
                guard let self, !self.closed else { return }
                self.parent.loaded()
            }
        }
        func close() {
            timeout?.cancel()
            closed = true
        }
        func receive(_ id: String) {
            guard !closed, ready, !id.isEmpty, id.utf8.count <= 64 else { return }
            parent.choose(id)
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator(self) }
}

#if os(iOS)
extension EmbeddedWorkspace: UIViewRepresentable {
    func makeUIView(context: Context) -> NshAppView {
        let view = NshAppView()
        let coordinator = context.coordinator
        coordinator.startTimer()
        view.handle("select") { [weak coordinator] data, _ in
            if let id = (data as? [String: Any])?["id"] as? String { coordinator?.receive(id) }
        }
        view.handle("ready") { [weak coordinator, weak view] data, _ in
            guard let coordinator, let view, !coordinator.closed, !coordinator.ready,
                  (data as? [String: Any])?["version"] as? Int == 1 else { return }
            coordinator.didLoad()
            coordinator.parent.update(view, coordinator: coordinator)
        }
        view.onError = { [weak coordinator] _ in coordinator?.fail() }
        do {
            guard let url = Bundle.main.url(forResource: "bundle", withExtension: "nshc", subdirectory: "nsh")
            else { throw CocoaError(.fileNoSuchFile) }
            view.params = try document.dictionary()
            coordinator.last = document
            try view.grantCapabilities(#"{"host":["select","ready"]}"#)
            try view.loadBundle(at: url)
        } catch { coordinator.fail() }
        return view
    }

    private func update(_ view: NshAppView, coordinator: Coordinator) {
        guard coordinator.ready, !coordinator.closed, document != coordinator.last else { return }
        do {
            view.send("snapshot", try document.dictionary())
            coordinator.last = document
        } catch { coordinator.fail() }
    }

    func updateUIView(_ view: NshAppView, context: Context) {
        context.coordinator.parent = self
        update(view, coordinator: context.coordinator)
    }

    static func dismantleUIView(_ view: NshAppView, coordinator: Coordinator) {
        coordinator.close()
        view.removeHandler("select")
        view.removeHandler("ready")
        view.onError = nil
    }
}
#else
// Serve only signed, packaged resources. No file URL access, loopback server,
// bearer tokens, remote navigation or host API for arbitrary JavaScript.
private final class WorkspaceScheme: NSObject, WKURLSchemeHandler {
    func webView(_ webView: WKWebView, start task: WKURLSchemeTask) {
        guard task.request.httpMethod == "GET",
              let url = task.request.url, let resource = WorkspaceAsset(url),
              let root = Bundle.main.url(forResource: "web", withExtension: nil)?.resolvingSymlinksInPath()
        else { task.didFailWithError(URLError(.unsupportedURL)); return }
        let file = root.appendingPathComponent(resource.path).resolvingSymlinksInPath()
        let policy = "default-src 'none'; script-src sbeasynsh: blob: 'unsafe-eval'; connect-src sbeasynsh:; " +
                     "style-src sbeasynsh: 'unsafe-inline'; font-src sbeasynsh: data:; img-src sbeasynsh: data: blob:"
        guard file.path.hasPrefix(root.path + "/"),
              let data = try? Data(contentsOf: file, options: .mappedIfSafe),
              let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: [
                "Content-Type": resource.mime, "Content-Length": String(data.count),
                "Access-Control-Allow-Origin": "*", "Content-Security-Policy": policy
              ]) else { task.didFailWithError(URLError(.fileDoesNotExist)); return }
        task.didReceive(response)
        task.didReceive(data)
        task.didFinish()
    }
    func webView(_ webView: WKWebView, stop task: WKURLSchemeTask) {}
}

extension EmbeddedWorkspace: NSViewRepresentable {
    func makeNSView(context: Context) -> WKWebView {
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = .nonPersistent()
        configuration.preferences.javaScriptCanOpenWindowsAutomatically = false
        configuration.setURLSchemeHandler(WorkspaceScheme(), forURLScheme: "sbeasynsh")
        configuration.userContentController.add(context.coordinator, name: "selection")
        let view = WKWebView(frame: .zero, configuration: configuration)
        view.navigationDelegate = context.coordinator
        context.coordinator.startTimer()
        view.load(URLRequest(url: WorkspaceAsset.entry))
        return view
    }

    func updateNSView(_ view: WKWebView, context: Context) {
        let coordinator = context.coordinator
        let changed = coordinator.parent.scheme != scheme
        coordinator.parent = self
        coordinator.send(view, themeChanged: changed)
    }

    static func dismantleNSView(_ view: WKWebView, coordinator: Coordinator) {
        coordinator.close()
        view.navigationDelegate = nil
        view.configuration.userContentController.removeScriptMessageHandler(forName: "selection")
        view.stopLoading()
        view.evaluateJavaScript("window.sbPlayer?.stop()")
    }
}

extension EmbeddedWorkspace.Coordinator: WKScriptMessageHandler, WKNavigationDelegate {
    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.name == "selection", message.frameInfo.isMainFrame,
              message.webView?.url == WorkspaceAsset.entry,
              message.frameInfo.request.url == WorkspaceAsset.entry,
              let id = message.body as? String else { return }
        receive(id)
    }
    func webView(_ webView: WKWebView, decidePolicyFor navigation: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        let allowed = !closed && !ready && navigation.targetFrame?.isMainFrame == true &&
                      navigation.request.url == WorkspaceAsset.entry
        decisionHandler(allowed ? .allow : .cancel)
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        guard !closed, webView.url == WorkspaceAsset.entry else { return }
        guard let data = try? parent.document.dictionary() else { fail(); return }
        last = parent.document
        let start = """
        window.sbPlayer = await window.startDirectory(snapshot,
            id => window.webkit.messageHandlers.selection.postMessage(id), dark)
        return true
        """
        webView.callAsyncJavaScript(start, arguments: ["snapshot": data, "dark": parent.scheme == .dark],
                                    in: nil, in: .page) { [weak self, weak webView] result in
            guard let self, let webView, !self.closed else { return }
            guard case .success = result else { self.fail(); return }
            self.didLoad()
            self.send(webView, themeChanged: true)
        }
    }

    func send(_ view: WKWebView, themeChanged: Bool) {
        guard ready, !closed, themeChanged || parent.document != last else { return }
        guard let data = try? parent.document.dictionary() else { fail(); return }
        last = parent.document
        let script = """
        if (themeChanged) window.sbPlayer.setDark(dark)
        window.sbPlayer.hostEvent("snapshot", snapshot)
        return true
        """
        let args: [String: Any] = ["snapshot": data, "dark": parent.scheme == .dark, "themeChanged": themeChanged]
        view.callAsyncJavaScript(script, arguments: args, in: nil, in: .page) { [weak self] result in
            if case .failure = result { self?.fail() }
        }
    }
    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) { fail() }
    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) { fail() }
    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) { fail() }
}
#endif
#endif
