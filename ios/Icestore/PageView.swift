import SwiftUI
import WebKit

struct PageView: UIViewRepresentable {
    let home: URL
    func makeCoordinator() -> Navigation { Navigation(home) }
    func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.allowsInlineMediaPlayback = true
        config.allowsPictureInPictureMediaPlayback = true
        let view = WKWebView(frame: .zero, configuration: config)
        view.navigationDelegate = context.coordinator
        view.scrollView.contentInsetAdjustmentBehavior = .never
        view.load(URLRequest(url: home))
        return view
    }
    func updateUIView(_ view: WKWebView, context: Context) {}

    @MainActor
    final class Navigation: NSObject, WKNavigationDelegate {
        let home: URL
        init(_ url: URL) { home = url }
        func local(_ url: URL) -> Bool {
            url.scheme == "http" && url.host == "127.0.0.1" && url.port == home.port &&
                url.user == nil && url.password == nil && url.path == home.path
        }
        func webView(_ view: WKWebView, decidePolicyFor action: WKNavigationAction,
                     decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
            if let url = action.request.url {
                if local(url) { decisionHandler(.allow); return }
                if action.navigationType == .linkActivated && url.scheme == "https" {
                    UIApplication.shared.open(url)
                }
            }
            decisionHandler(.cancel)
        }
        func webViewWebContentProcessDidTerminate(_ view: WKWebView) {
            view.load(URLRequest(url: home))
        }
        func webView(_ view: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!,
                     withError error: Error) {
            guard (error as NSError).code != NSURLErrorCancelled else { return }
            PythonRuntime.shared.problem = "The local page couldn’t load. Reopen Icestore."
        }
    }
}
