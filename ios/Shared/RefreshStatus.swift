import ActivityKit
import Foundation

struct RefreshStatus: ActivityAttributes {
    struct ContentState: Codable, Hashable {
        let count: Int
    }
}
