import UserNotifications

enum Notifications {
    private static let ids = ["expiry.0", "expiry.1"]
    private static let center = UNUserNotificationCenter.current()

    static func send(_ title: String, _ text: String) {
        center.requestAuthorization(options: [.alert, .sound]) { allowed, _ in
            if allowed { add("pair", title, text, nil) }
        }
    }

    static func replace(_ moments: [[String: Any]]) {
        center.removePendingNotificationRequests(withIdentifiers: ids)
        guard !moments.isEmpty else { return }
        center.requestAuthorization(options: [.alert, .sound]) { allowed, _ in
            guard allowed else { return }
            for (id, item) in zip(ids, moments) {
                guard let time = item["at"] as? Double, let title = item["title"] as? String,
                      let text = item["text"] as? String else { continue }
                let delay = time - Date().timeIntervalSince1970
                if delay > 0 { add(id, title, text, UNTimeIntervalNotificationTrigger(timeInterval: delay, repeats: false)) }
            }
        }
    }

    private static func add(_ id: String, _ title: String, _ text: String, _ trigger: UNNotificationTrigger?) {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = text
        content.sound = .default
        center.add(UNNotificationRequest(identifier: id, content: content, trigger: trigger), withCompletionHandler: nil)
    }
}
