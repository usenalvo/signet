import SwiftUI
import UniformTypeIdentifiers
import WebKit
import WidgetKit

/// Signet for iOS: the web app from ../web, bundled in the app and served
/// from a custom signet:// scheme (a secure context, so Web Crypto works).
/// No network access is used. The page can post to one message handler,
/// "signetWidget", to choose which accounts the widget may show.
@main
struct SignetApp: App {
    var body: some Scene {
        WindowGroup {
            WebAppView().ignoresSafeArea(.container, edges: .bottom)
        }
    }
}

struct WebAppView: UIViewRepresentable {
    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.setURLSchemeHandler(BundleSchemeHandler(), forURLScheme: "signet")
        config.userContentController.add(context.coordinator, name: "signetWidget")
        config.allowsInlineMediaPlayback = true // camera preview for QR scanning
        config.websiteDataStore = .default()
        let web = WKWebView(frame: .zero, configuration: config)
        web.navigationDelegate = context.coordinator
        web.uiDelegate = context.coordinator
        web.isOpaque = false
        web.backgroundColor = .systemBackground
        web.load(URLRequest(url: URL(string: "signet://app/index.html")!))
        return web
    }

    func updateUIView(_ view: WKWebView, context: Context) {}

    final class Coordinator: NSObject, WKScriptMessageHandler, WKNavigationDelegate, WKUIDelegate, WKDownloadDelegate {
        private var downloadURL: URL?

        func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
            guard message.name == "signetWidget", let json = message.body as? String else { return }
            WidgetVault.save(json: json)
            WidgetCenter.shared.reloadAllTimelines()
        }

        // Stay inside the app; exports (blob: links with download) become downloads.
        func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction, preferences: WKWebpagePreferences) async -> (WKNavigationActionPolicy, WKWebpagePreferences) {
            if action.shouldPerformDownload { return (.download, preferences) }
            let scheme = action.request.url?.scheme
            return (scheme == "signet" || scheme == "blob" || scheme == "about" ? .allow : .cancel, preferences)
        }

        func webView(_ webView: WKWebView, navigationAction: WKNavigationAction, didBecome download: WKDownload) {
            download.delegate = self
        }

        func download(_ download: WKDownload, decideDestinationUsing response: URLResponse, suggestedFilename: String) async -> URL? {
            let url = FileManager.default.temporaryDirectory.appendingPathComponent(suggestedFilename)
            try? FileManager.default.removeItem(at: url)
            downloadURL = url
            return url
        }

        func downloadDidFinish(_ download: WKDownload) {
            guard let url = downloadURL else { return }
            // Let the user choose where the export goes (Files, AirDrop, …), then delete our copy.
            let sheet = UIActivityViewController(activityItems: [url], applicationActivities: nil)
            sheet.completionWithItemsHandler = { _, _, _, _ in try? FileManager.default.removeItem(at: url) }
            UIApplication.shared.connectedScenes.compactMap { ($0 as? UIWindowScene)?.keyWindow }.first?
                .rootViewController?.present(sheet, animated: true)
        }

        // Camera access for QR scanning is granted to our own origin only.
        func webView(_ webView: WKWebView, requestMediaCapturePermissionFor origin: WKSecurityOrigin, initiatedByFrame frame: WKFrameInfo, type: WKMediaCaptureType) async -> WKPermissionDecision {
            origin.protocol == "signet" && type == .camera ? .prompt : .deny
        }
    }
}

/// Serves files from the bundled "web" folder for signet://app/<path>.
final class BundleSchemeHandler: NSObject, WKURLSchemeHandler {
    private let root = Bundle.main.resourceURL!.appendingPathComponent("web", isDirectory: true)

    func webView(_ webView: WKWebView, start task: WKURLSchemeTask) {
        guard let url = task.request.url else { return }
        var path = url.path.isEmpty || url.path == "/" ? "/index.html" : url.path
        if path.hasSuffix("/") { path += "index.html" }
        let file = root.appendingPathComponent(String(path.dropFirst())).standardizedFileURL
        guard file.path.hasPrefix(root.standardizedFileURL.path), let data = try? Data(contentsOf: file) else {
            task.didReceive(HTTPURLResponse(url: url, statusCode: 404, httpVersion: "HTTP/1.1", headerFields: nil)!)
            task.didFinish()
            return
        }
        let type = UTType(filenameExtension: file.pathExtension)?.preferredMIMEType ?? "application/octet-stream"
        let mime = file.pathExtension == "js" || file.pathExtension == "mjs" ? "text/javascript" : file.pathExtension == "webmanifest" ? "application/manifest+json" : type
        let headers = ["Content-Type": mime, "Content-Length": String(data.count), "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"]
        task.didReceive(HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: headers)!)
        task.didReceive(data)
        task.didFinish()
    }

    func webView(_ webView: WKWebView, stop task: WKURLSchemeTask) {}
}
