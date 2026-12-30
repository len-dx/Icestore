#if ICE_EXTRAS
import ActivityKit
import WidgetKit
import UIKit

enum Extras {
    static let group = Bundle.main.object(forInfoDictionaryKey: "IceGroup") as? String
    static func collect() {
        guard let group else { return }
        DispatchQueue.global(qos: .utility).async {
            let fm = FileManager.default
            guard let root = fm.containerURL(forSecurityApplicationGroupIdentifier: group),
                  let files = try? fm.contentsOfDirectory(at: root, includingPropertiesForKeys: nil) else { return }
            for file in files where file.pathExtension == "ipa" && UUID(uuidString: file.deletingPathExtension().lastPathComponent) != nil {
                do {
                    let name = try Incoming.copy(file, to: Events.data)
                    try fm.removeItem(at: file)
                    Events.shared.push(["file": name])
                } catch {
                    DispatchQueue.main.async { PythonRuntime.shared.problem = "Unable to import the shared IPA." }
                }
                break
            }
        }
    }
    @MainActor static func status(_ expiry: Double, count: Int) {
        if let group, let prefs = UserDefaults(suiteName: group), prefs.double(forKey: "expiry") != expiry {
            prefs.set(expiry, forKey: "expiry")
            WidgetCenter.shared.reloadAllTimelines()
        }
        for activity in Activity<RefreshStatus>.activities {
            Task { await activity.end(nil, dismissalPolicy: .immediate) }
        }
        if count > 0 && UIApplication.shared.applicationState == .active {
            let content = ActivityContent(state: RefreshStatus.ContentState(count: count),
                                          staleDate: Date(timeIntervalSinceNow: 600))
            _ = try? Activity.request(attributes: RefreshStatus(), content: content, pushType: nil)
        }
    }
}
#endif
