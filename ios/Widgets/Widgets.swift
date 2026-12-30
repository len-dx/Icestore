import ActivityKit
import SwiftUI
import WidgetKit

struct Expiry: TimelineEntry {
    let date: Date
    let expiration: Date?
}

struct ExpiryProvider: TimelineProvider {
    func placeholder(in context: Context) -> Expiry {
        Expiry(date: .now, expiration: Date(timeIntervalSinceNow: 86400))
    }
    func current() -> Expiry {
        let group = Bundle.main.object(forInfoDictionaryKey: "IceGroup") as? String
        let seconds = group.flatMap { UserDefaults(suiteName: $0)?.double(forKey: "expiry") } ?? 0
        return Expiry(date: .now, expiration: seconds > 0 ? Date(timeIntervalSince1970: seconds) : nil)
    }
    func getSnapshot(in context: Context, completion: @escaping (Expiry) -> Void) {
        completion(current())
    }
    func getTimeline(in context: Context, completion: @escaping (Timeline<Expiry>) -> Void) {
        let entry = current()
        let next = entry.expiration.flatMap { $0 > entry.date ? $0 : nil } ?? Date(timeIntervalSinceNow: 3600)
        completion(Timeline(entries: [entry], policy: .after(next)))
    }
}

struct ExpiryWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "IcestoreExpiry", provider: ExpiryProvider()) { entry in
            VStack(alignment: .leading) {
                Label("Icestore", systemImage: "snowflake").font(.caption)
                if let date = entry.expiration {
                    if date <= entry.date { Text("Refresh due").bold() }
                    else { Text(date, style: .relative).bold() }
                } else { Text("No apps") }
            }.containerBackground(.fill.tertiary, for: .widget)
        }
        .configurationDisplayName("Next expiration")
        .description("Time until the first managed app expires.")
        .supportedFamilies([.systemSmall, .systemMedium, .accessoryRectangular])
    }
}

struct RefreshActivity: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: RefreshStatus.self) { context in
            Label("Icestore · Refreshing \(context.state.count) apps", systemImage: "arrow.clockwise").padding()
        } dynamicIsland: { context in
            DynamicIsland {
                DynamicIslandExpandedRegion(.center) { Text("Refreshing \(context.state.count) apps") }
            } compactLeading: { Image(systemName: "snowflake") }
              compactTrailing: { Text("\(context.state.count)") }
              minimal: { Image(systemName: "arrow.clockwise") }
        }
    }
}

@main struct IceWidgets: WidgetBundle {
    var body: some Widget { ExpiryWidget(); RefreshActivity() }
}
