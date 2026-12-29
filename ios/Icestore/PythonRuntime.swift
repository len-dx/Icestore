import Foundation
import Combine

@MainActor
final class PythonRuntime: ObservableObject {
    static let shared = PythonRuntime()
    @Published var page: URL?
    @Published var failed = false
    @Published var problem: String?

    func start() {
        let worker = Thread {
            _ = ice_start()
            DispatchQueue.main.async {
                PythonRuntime.shared.page = nil
                PythonRuntime.shared.failed = true
            }
        }
        worker.stackSize = 8 << 20
        worker.start()
        DispatchQueue.main.asyncAfter(deadline: .now() + 30) {
            if self.page == nil { self.failed = true }
        }
    }

    func receive(_ url: URL) {
        if url.scheme?.lowercased() == "icestore", url.absoluteString.utf8.count <= 8192 {
            Events.shared.push(["url": url.absoluteString])
        } else if url.isFileURL && url.pathExtension.lowercased() == "ipa" {
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let name = try Incoming.copy(url, to: Events.data)
                    Events.shared.push(["file": name])
                } catch {
                    DispatchQueue.main.async { self.problem = "Couldn’t copy the IPA. Check file access and free space." }
                }
            }
        } else {
            problem = "Choose an IPA or an Icestore link."
        }
    }
}

enum Incoming {
    static func copy(_ url: URL, to folder: URL) throws -> String {
        let access = url.startAccessingSecurityScopedResource()
        defer { if access { url.stopAccessingSecurityScopedResource() } }
        let info = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
        guard info.isRegularFile == true, info.isSymbolicLink != true, let size = info.fileSize,
              size > 0, size <= 8 << 30 else { throw CocoaError(.fileReadCorruptFile) }
        let inbox = folder.appendingPathComponent("Incoming")
        try FileManager.default.createDirectory(at: inbox, withIntermediateDirectories: true)
        let file = inbox.appendingPathComponent(UUID().uuidString + ".ipa")
        try FileManager.default.copyItem(at: url, to: file)
        return file.lastPathComponent
    }
}
