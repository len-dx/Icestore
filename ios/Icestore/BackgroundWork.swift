import BackgroundTasks
import Foundation

@MainActor
final class BackgroundWork {
    static let id = "icestore.check"
    static let shared = BackgroundWork()
    private var pending: (String, BGTask)?

    func schedule() {
        let request = BGAppRefreshTaskRequest(identifier: Self.id)
        request.earliestBeginDate = Date(timeIntervalSinceNow: 6 * 3600)
        try? BGTaskScheduler.shared.submit(request)
    }

    func begin(_ task: BGTask) {
        schedule()
        guard pending == nil else { task.setTaskCompleted(success: false); return }
        let token = UUID().uuidString
        pending = (token, task)
        task.expirationHandler = { DispatchQueue.main.async { self.expire(token) } }
        DispatchQueue.main.asyncAfter(deadline: .now() + 24) { self.expire(token) }
        Events.shared.push(["refresh": token])
    }

    private func expire(_ token: String) {
        guard token == pending?.0 else { return }
        Events.shared.push(["expire": token])
        finish(token, false)
    }

    func finish(_ token: String, _ ok: Bool) {
        guard let (key, task) = pending, key == token else { return }
        pending = nil
        task.expirationHandler = nil
        task.setTaskCompleted(success: ok)
    }
}
