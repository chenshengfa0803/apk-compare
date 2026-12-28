import AppKit
import CryptoKit
import SwiftUI
import UniformTypeIdentifiers
import WebKit

struct ReportView: View {
    let url: URL
    let onBack: () -> Void
    @StateObject private var reader = ReportReader()

    init(url: URL, onBack: @escaping () -> Void) {
        self.url = url
        self.onBack = onBack
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 14) {
                Button(action: onBack) {
                    Label("返回对比", systemImage: "chevron.left")
                }
                .keyboardShortcut("[", modifiers: .command)
                Divider().frame(height: 18)
                Text(url.lastPathComponent)
                    .lineLimit(1).truncationMode(.middle)
                    .foregroundStyle(.secondary)
                    .help(url.path)
                Spacer(minLength: 0)
                HStack(spacing: 16) {
                    Button(action: reader.printReport) {
                        Label("打印", systemImage: "printer")
                    }
                    .help("打印概览及当前明细页")
                    .keyboardShortcut("p")
                    Button(action: reader.exportJSON) {
                        Label("导出 JSON", systemImage: "square.and.arrow.down")
                    }
                    Divider().frame(height: 18)
                    Button {
                        NSWorkspace.shared.activateFileViewerSelecting([url])
                    } label: {
                        Label("在访达中显示", systemImage: "folder")
                    }
                    Button(action: reader.openInBrowser) {
                        Label("在浏览器中打开", systemImage: "safari")
                    }
                }
                .buttonStyle(.borderless)
                .disabled(!reader.ready)
                .fixedSize()
            }
            .padding(.horizontal, 18)
            .frame(height: 48)
            Divider()
            ZStack {
                ReportCanvas(webView: reader.webView)
                if !reader.ready {
                    Color(nsColor: .windowBackgroundColor)
                    if let problem = reader.failure {
                        VStack(spacing: 12) {
                            Image(systemName: "doc.badge.ellipsis").font(.largeTitle)
                            Text("无法显示报告").font(.headline)
                            Text(problem).foregroundStyle(.secondary)
                            Button("返回对比", action: onBack)
                        }
                        .padding()
                    } else {
                        ProgressView("正在载入报告…")
                    }
                }
            }
        }
        .task(id: url) { await reader.load(url) }
    }
}

private struct ReportCanvas: NSViewRepresentable {
    let webView: WKWebView
    func makeNSView(context: Context) -> WKWebView { webView }
    func updateNSView(_ nsView: WKWebView, context: Context) {}
}

// Only the bundled template or the exact original v1 template may run. Report
// data sits inside a non-executable JSON script and must never end that tag.
struct ReportDocument {
    let url: URL
    let json: Data
    let html: Data

    init(_ url: URL, resource: URL? = Bundle.main.url(forResource: "report", withExtension: "html")) throws {
        let invalid = CocoaError(.fileReadCorruptFile)
        guard url.isFileURL, url.host == nil || url.host == "",
              ["html", "htm"].contains(url.pathExtension.lowercased()), let resource
        else { throw invalid }
        let info = try url.resourceValues(forKeys: [.isRegularFileKey, .volumeIsLocalKey])
        guard info.isRegularFile == true, info.volumeIsLocal == true else { throw invalid }
        var page = try Data(contentsOf: url)
        let template = try Data(contentsOf: resource)
        let marker = Data("<!--REPORT_DATA-->".utf8)
        guard let slot = template.range(of: marker) else { throw invalid }
        var head = slot.lowerBound
        var tail = template.count - slot.upperBound
        if page.count <= head + tail || page.prefix(head) != template.prefix(head)
            || page.suffix(tail) != template.suffix(tail) {
            // The v1 prefix and suffix have fixed byte counts. Hash only those
            // trusted regions with the original placeholder, never the payload.
            head = 21_419
            tail = 11_221
            guard page.count > head + tail else { throw invalid }
            let legacy = page.prefix(head) + marker + page.suffix(tail)
            let digest = SHA256.hash(data: legacy).map { String(format: "%02x", $0) }.joined()
            guard digest == "d7a3e11d34e230b76dd28d5a159081d82fdaf69a1c2f8e660bf33a10b47fff4d"
            else { throw invalid }
        }
        let end = page.count - tail
        guard page[head] == 123, page[end - 1] == 125,
              page.range(of: Data("<".utf8), in: head..<end) == nil,
              let style = page.range(of: Data("</style>".utf8), in: 0..<head)
        else { throw invalid }
        let css = Data("""
        header .actions{display:none}
        header .wrap{min-height:48px}
        html{scroll-padding-top:64px}
        """.utf8)
        page.insert(contentsOf: css, at: style.lowerBound)
        // Data slices share storage. Avoid multiple full-size String replacements.
        html = page
        json = page[(head + css.count)..<(end + css.count)]
        self.url = url
    }

    var page: String { String(decoding: html, as: UTF8.self) }
}

// WKUserContentController retains handlers. Keep the link back to its owner weak.
@MainActor
private final class StringsHandler: NSObject, WKScriptMessageHandler {
    weak var reader: ReportReader?

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        guard let reader, message.webView === reader.webView, message.frameInfo.isMainFrame,
              message.name == "exportStrings", let flag = message.body as? NSNumber,
              CFGetTypeID(flag) == CFBooleanGetTypeID(), flag.boolValue else { return }
        reader.saveJSON(stringsOnly: true)
    }
}

@MainActor
private final class ReportReader: NSObject, ObservableObject, WKNavigationDelegate {
    @Published private(set) var ready = false
    @Published private(set) var failure: String?
    private var document: ReportDocument?
    private lazy var configuration: WKWebViewConfiguration = {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.preferences.javaScriptCanOpenWindowsAutomatically = false
        let handler = StringsHandler()
        handler.reader = self
        config.userContentController.add(handler, name: "exportStrings")
        return config
    }()
    lazy var webView: WKWebView = {
        let web = WKWebView(frame: .zero, configuration: configuration)
        web.navigationDelegate = self
        return web
    }()

    func load(_ url: URL) async {
        ready = false
        failure = nil
        document = nil
        do {
            let (doc, page) = try await Task.detached(priority: .userInitiated) {
                let doc = try ReportDocument(url)
                return (doc, doc.page)
            }.value
            guard !Task.isCancelled else { return }
            document = doc
            webView.loadHTMLString(page, baseURL: nil)
        } catch {
            if !Task.isCancelled { failure = "请检查本地报告文件是否完整，或重新生成报告。" }
        }
    }

    // No file access or network navigation. Section links only change the fragment.
    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        let target = action.request.url?.absoluteString ?? ""
        let local = target == "about:blank" || target.hasPrefix("about:blank#")
        decisionHandler(action.targetFrame?.isMainFrame == true && local ? .allow : .cancel)
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        webView.evaluateJavaScript("!!document.getElementById('found')?.textContent") { [weak self] result, _ in
            if result as? Bool == true { self?.ready = true }
            else { self?.failure = "报告数据不完整，请重新生成报告。" }
        }
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        failure = error.localizedDescription
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        failure = error.localizedDescription
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        ready = false
        failure = "报告预览已停止，请返回后重新打开。"
    }

    func printReport() {
        guard let window = webView.window else { return }
        let operation = webView.printOperation(with: .shared)
        operation.printInfo.horizontalPagination = .fit
        operation.runModal(for: window, delegate: nil, didRun: nil, contextInfo: nil)
    }

    func exportJSON() { saveJSON(stringsOnly: false) }

    func saveJSON(stringsOnly: Bool) {
        guard ready, let window = webView.window, window.attachedSheet == nil, let document else { return }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.json]
        let suffix = stringsOnly ? "-字符串.json" : ".json"
        panel.nameFieldStringValue = document.url.deletingPathExtension().lastPathComponent + suffix
        panel.directoryURL = document.url.deletingLastPathComponent()
        Task {
            guard await panel.beginSheetModal(for: window) == .OK, let target = panel.url else { return }
            do {
                if stringsOnly {
                    guard ready, self.document?.url == document.url,
                          let text = try await webView.evaluateJavaScript("window.apkStringsExport()") as? String,
                          text.first == "[" || text.first == "{"
                    else { throw CocoaError(.fileReadCorruptFile) }
                    try await Task.detached { try Data(text.utf8).write(to: target, options: .atomic) }.value
                } else {
                    try await Task.detached { try document.json.write(to: target, options: .atomic) }.value
                }
            } catch { NSApp.presentError(error) }
        }
    }

    func openInBrowser() {
        guard let document else { return }
        Task {
            do {
                // Refuse to open a different page if the file changed after preview.
                let unchanged = try await Task.detached {
                    try ReportDocument(document.url).html == document.html
                }.value
                guard unchanged else { throw CocoaError(.fileReadCorruptFile) }
                NSWorkspace.shared.open([document.url], withApplicationAt: try defaultBrowser(),
                                        configuration: .init()) { _, error in
                    if let error { DispatchQueue.main.async { NSApp.presentError(error) } }
                }
            } catch { NSApp.presentError(error) }
        }
    }

    private func defaultBrowser() throws -> URL {
        // Resolve the system's HTTPS handler without opening or fetching any site.
        guard let scheme = URL(string: "https://example.invalid"),
              let browser = NSWorkspace.shared.urlForApplication(toOpen: scheme)
        else { throw CocoaError(.fileNoSuchFile) }
        return browser
    }
}
