import UIKit
import Darwin

final class Events {
    static let shared = Events()
    static let data = URL.applicationSupportDirectory.appendingPathComponent("Icestore")
    private let lock = NSLock()
    private var queue = [[String: String]]()

    func push(_ item: [String: String]) {
        lock.lock()
        defer { lock.unlock() }
        // A suspended interpreter may never have seen the refresh request.
        if let token = item["expire"], let index = queue.firstIndex(where: { $0["refresh"] == token }) {
            queue.remove(at: index)
            return
        }
        queue.append(item)
    }

    func next() -> [String: String] {
        lock.lock()
        defer { lock.unlock() }
        return queue.isEmpty ? [:] : queue.removeFirst()
    }
}

private func networks() -> String {
    var first: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&first) == 0, let head = first else { return "" }
    defer { freeifaddrs(head) }
    func numeric(_ address: UnsafeMutablePointer<sockaddr>) -> String {
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        guard getnameinfo(address, socklen_t(address.pointee.sa_len), &host, socklen_t(NI_MAXHOST),
                          nil, 0, NI_NUMERICHOST) == 0 else { return "" }
        return String(cString: host)
    }
    var byName = [String: String]()
    var cursor = first
    while let row = cursor?.pointee {
        cursor = row.ifa_next
        guard row.ifa_flags & UInt32(IFF_UP) != 0, let address = row.ifa_addr else { continue }
        let family = Int32(address.pointee.sa_family)
        guard family == AF_INET || family == AF_INET6 else { continue }
        let name = String(cString: row.ifa_name)
        var line = (family == AF_INET ? "inet " : "inet6 ") + numeric(address)
        if family == AF_INET, let mask = row.ifa_netmask { line += " netmask " + numeric(mask) }
        byName[name, default: "\(name): flags=1<UP>\n"] += line + "\n"
    }
    return byName.values.joined()
}

private func answer(_ message: [String: Any]) throws -> [String: Any] {
    let text = message["text"] as? String ?? ""
    switch message["do"] as? String {
    case "about":
        var data = Events.data
        try FileManager.default.createDirectory(at: data, withIntermediateDirectories: true)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try data.setResourceValues(values)
        let bundle = Bundle.main
        let os = ProcessInfo.processInfo.operatingSystemVersion
        return ["data": data.path, "documents": URL.documentsDirectory.path, "bundle": bundle.bundlePath,
                "version": bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "",
                "identifier": bundle.bundleIdentifier ?? "", "ios": "\(os.majorVersion).\(os.minorVersion).\(os.patchVersion)"]
    case "interfaces": return ["text": networks()]
    case "next": return Events.shared.next()
    case "lock":
        UserDefaults.standard.set(message["enabled"] as? Bool == true, forKey: "lockInterface")
    #if ICE_EXTRAS
    case "status":
        let expiry = message["expiry"] as? Double ?? 0
        let count = message["count"] as? Int ?? 0
        DispatchQueue.main.async { Extras.status(expiry, count: count) }
    #endif
    case "show":
        guard let value = message["url"] as? String, let url = URL(string: value),
              url.scheme == "http", url.host == "127.0.0.1", url.port != nil else { return [:] }
        DispatchQueue.main.async { PythonRuntime.shared.page = url }
    case "open":
        guard let value = message["url"] as? String, let url = URL(string: value),
              ["https", "clashmi", "livecontainer"].contains(url.scheme ?? ""),
              !(url.scheme == "livecontainer" && url.host == "certificate") else { return [:] }
        let done = DispatchSemaphore(value: 0)
        let result = Events()
        DispatchQueue.main.async {
            UIApplication.shared.open(url, options: [:]) { ok in
                if ok { result.push(["success": "1"]) }
                done.signal()
            }
        }
        return ["ok": done.wait(timeout: .now() + 4) == .success && !result.next().isEmpty]
    case "copy":
        DispatchQueue.main.async { UIPasteboard.general.string = text }
    case "error":
        DispatchQueue.main.async { PythonRuntime.shared.problem = text }
    case "notify":
        Notifications.send(message["title"] as? String ?? "Icestore", text)
    case "remind":
        Notifications.replace(message["moments"] as? [[String: Any]] ?? [])
    case "finished":
        guard let token = message["token"] as? String else { return [:] }
        let ok = message["ok"] as? Bool == true
        DispatchQueue.main.async { BackgroundWork.shared.finish(token, ok) }
    default: return [:]
    }
    return ["ok": true]
}

@_cdecl("ice_app")
public func iceApp(_ input: UnsafeRawPointer, _ count: Int, _ output: UnsafeMutableRawPointer, _ room: Int) -> Int64 {
    autoreleasepool {
        do {
            let data = Data(bytes: input, count: count)
            guard let request = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { return -1 }
            let reply = try JSONSerialization.data(withJSONObject: answer(request))
            guard reply.count <= room else { return -3 }
            reply.copyBytes(to: output.assumingMemoryBound(to: UInt8.self), count: reply.count)
            return Int64(reply.count)
        } catch { return -1 }
    }
}
