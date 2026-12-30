import UIKit

final class ShareController: UIViewController {
    private var started = false
    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        guard !started else { return }
        started = true
        let type = "com.apple.itunes.ipa"
        let items = extensionContext?.inputItems as? [NSExtensionItem] ?? []
        guard let provider = items.flatMap({ $0.attachments ?? [] }).first(where: { $0.hasItemConformingToTypeIdentifier(type) }),
              let group = Bundle.main.object(forInfoDictionaryKey: "IceGroup") as? String,
              let root = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group)
        else { finish(false); return }
        provider.loadFileRepresentation(forTypeIdentifier: type) { url, _ in
            let id = UUID().uuidString
            let part = root.appendingPathComponent(id + ".part")
            var saved = false
            do {
                guard let url else { throw CocoaError(.fileReadUnknown) }
                let info = try url.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey, .isSymbolicLinkKey])
                guard info.isRegularFile == true, info.isSymbolicLink != true, let size = info.fileSize,
                      size > 0, size <= 8 << 30 else { throw CocoaError(.fileReadCorruptFile) }
                try FileManager.default.copyItem(at: url, to: part)
                try FileManager.default.moveItem(at: part, to: root.appendingPathComponent(id + ".ipa"))
                saved = true
            } catch { try? FileManager.default.removeItem(at: part) }
            let success = saved
            DispatchQueue.main.async { self.finish(success) }
        }
    }
    private func finish(_ saved: Bool) {
        let alert = UIAlertController(title: saved ? "Open Icestore to review the IPA" : "Could not save this IPA",
                                      message: nil, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "Done", style: .default) { _ in
            self.extensionContext?.completeRequest(returningItems: nil)
        })
        present(alert, animated: true)
    }
}
