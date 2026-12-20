import UIKit
import WebKit

final class WebViewController: UIViewController, WKScriptMessageHandler, WKNavigationDelegate, WKUIDelegate {
    private var webView: WKWebView!
    private let fixedServerUrl = "https://pos-software-production-2ea4918b.up.railway.app"
    private let brandMaroon = UIColor(red: 74.0 / 255.0, green: 24.0 / 255.0, blue: 29.0 / 255.0, alpha: 1.0)

    override var preferredStatusBarStyle: UIStatusBarStyle {
        return .lightContent
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = brandMaroon

        let contentController = WKUserContentController()
        let bridgeNames = ["saveFile", "printPage", "sendEmail", "setKioskMode", "exitApp"]
        for name in bridgeNames {
            contentController.add(self, name: name)
        }

        let bridgeScript = """
        window.iOSBridge = {
            getServerUrl: function() { return "https://pos-software-production-2ea4918b.up.railway.app"; },
            saveFile: function(name, mime, content) {
                window.webkit.messageHandlers.saveFile.postMessage({
                    name: String(name || "pos_export.txt"),
                    mime: String(mime || "text/plain"),
                    content: String(content || "")
                });
            },
            printPage: function() {
                window.webkit.messageHandlers.printPage.postMessage({});
            },
            sendEmail: function(to, subject, body) {
                window.webkit.messageHandlers.sendEmail.postMessage({
                    to: String(to || ""),
                    subject: String(subject || ""),
                    body: String(body || "")
                });
            },
            setKioskMode: function(enabled) {
                window.webkit.messageHandlers.setKioskMode.postMessage({ enabled: !!enabled });
            },
            exitApp: function() {
                window.webkit.messageHandlers.exitApp.postMessage({});
            }
        };
        """
        let userScript = WKUserScript(source: bridgeScript, injectionTime: .atDocumentStart, forMainFrameOnly: true)
        contentController.addUserScript(userScript)

        let config = WKWebViewConfiguration()
        config.userContentController = contentController
        config.websiteDataStore = .default()
        config.allowsInlineMediaPlayback = true

        webView = WKWebView(frame: .zero, configuration: config)
        webView.translatesAutoresizingMaskIntoConstraints = false
        webView.navigationDelegate = self
        webView.uiDelegate = self
        webView.backgroundColor = brandMaroon
        webView.isOpaque = false
        webView.scrollView.bounces = false
        webView.scrollView.contentInsetAdjustmentBehavior = .never

        view.addSubview(webView)
        NSLayoutConstraint.activate([
            webView.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
            webView.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            webView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            webView.trailingAnchor.constraint(equalTo: view.trailingAnchor)
        ])

        loadBundledApp()
    }

    private func loadBundledApp() {
        if let url = Bundle.main.url(forResource: "index", withExtension: "html", subdirectory: "www")
            ?? Bundle.main.url(forResource: "index", withExtension: "html") {
            webView.loadFileURL(url, allowingReadAccessTo: url.deletingLastPathComponent())
        } else {
            let fallback = "<html><body style='font-family:-apple-system;padding:32px;'><h2>POS Tracker</h2><p>App bundle index.html missing.</p></body></html>"
            webView.loadHTMLString(fallback, baseURL: nil)
        }
    }

    // MARK: - WKScriptMessageHandler
    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        let payload = message.body as? [String: Any] ?? [:]
        switch message.name {
        case "saveFile":
            let rawName = (payload["name"] as? String) ?? "pos_export.txt"
            let safeName = URL(fileURLWithPath: rawName).lastPathComponent
            let content = (payload["content"] as? String) ?? ""
            handleSaveFile(name: safeName.isEmpty ? "pos_export.txt" : safeName, content: content)
        case "printPage":
            handlePrintPage()
        case "sendEmail":
            let to = (payload["to"] as? String) ?? ""
            let subject = (payload["subject"] as? String) ?? ""
            let body = (payload["body"] as? String) ?? ""
            handleSendEmail(to: to, subject: subject, body: body)
        case "setKioskMode":
            let enabled = (payload["enabled"] as? Bool) ?? true
            UIApplication.shared.isIdleTimerDisabled = enabled
        case "exitApp":
            // iOS HIG discourages programmatic termination; return cleanly to login state
            break
        default:
            break
        }
    }

    private func handleSaveFile(name: String, content: String) {
        let fileURL = FileManager.default.temporaryDirectory.appendingPathComponent(name)
        do {
            try content.write(to: fileURL, atomically: true, encoding: .utf8)
            DispatchQueue.main.async {
                let vc = UIActivityViewController(activityItems: [fileURL], applicationActivities: nil)
                if let pop = vc.popoverPresentationController {
                    pop.sourceView = self.view
                    pop.sourceRect = CGRect(x: self.view.bounds.midX, y: self.view.bounds.midY, width: 1, height: 1)
                }
                self.present(vc, animated: true)
            }
        } catch {
            showAlert(title: "Save Failed", message: error.localizedDescription)
        }
    }

    private func handlePrintPage() {
        DispatchQueue.main.async {
            let printInfo = UIPrintInfo(dictionary: nil)
            printInfo.jobName = "POS Tracker Receipt"
            printInfo.outputType = .general
            let controller = UIPrintInteractionController.shared
            controller.printInfo = printInfo
            controller.printFormatter = self.webView.viewPrintFormatter()
            controller.present(animated: true, completionHandler: nil)
        }
    }

    private func handleSendEmail(to: String, subject: String, body: String) {
        var comps = URLComponents()
        comps.scheme = "mailto"
        comps.path = to
        comps.queryItems = [
            URLQueryItem(name: "subject", value: subject),
            URLQueryItem(name: "body", value: body)
        ]
        if let url = comps.url {
            DispatchQueue.main.async {
                UIApplication.shared.open(url, options: [:], completionHandler: nil)
            }
        }
    }

    // MARK: - WKNavigationDelegate
    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
    ) {
        if let url = navigationAction.request.url {
            if url.scheme == "mailto" || url.scheme == "tel" {
                UIApplication.shared.open(url, options: [:], completionHandler: nil)
                decisionHandler(.cancel)
                return
            }
        }
        decisionHandler(.allow)
    }

    // MARK: - WKUIDelegate
    func webView(
        _ webView: WKWebView,
        runJavaScriptAlertPanelWithMessage message: String,
        initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping () -> Void
    ) {
        let alert = UIAlertController(title: "POS Tracker", message: message, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "OK", style: .default) { _ in completionHandler() })
        present(alert, animated: true)
    }

    func webView(
        _ webView: WKWebView,
        runJavaScriptConfirmPanelWithMessage message: String,
        initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping (Bool) -> Void
    ) {
        let alert = UIAlertController(title: "POS Tracker", message: message, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "Cancel", style: .cancel) { _ in completionHandler(false) })
        alert.addAction(UIAlertAction(title: "OK", style: .default) { _ in completionHandler(true) })
        present(alert, animated: true)
    }

    private func showAlert(title: String, message: String) {
        DispatchQueue.main.async {
            let alert = UIAlertController(title: title, message: message, preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: "OK", style: .default))
            self.present(alert, animated: true)
        }
    }
}
