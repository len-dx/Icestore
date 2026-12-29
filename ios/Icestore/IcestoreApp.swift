import SwiftUI
import BackgroundTasks

@main
struct IcestoreApp: App {
    @UIApplicationDelegateAdaptor(Delegate.self) var delegate
    @ObservedObject private var runtime = PythonRuntime.shared

    var body: some Scene {
        WindowGroup {
            Group {
                if let url = runtime.page {
                    PageView(home: url).ignoresSafeArea(.container)
                } else if runtime.failed {
                    ContentUnavailableView("Icestore couldn’t start", systemImage: "exclamationmark.triangle",
                                           description: Text("Close and reopen the app. If this continues, reinstall the same version."))
                } else {
                    ProgressView("Opening Icestore…")
                }
            }
            .onOpenURL { runtime.receive($0) }
            .alert("Icestore", isPresented: Binding(get: { runtime.problem != nil },
                                                  set: { if !$0 { runtime.problem = nil } })) {
                Button("OK") { runtime.problem = nil }
            } message: { Text(runtime.problem ?? "") }
        }
    }
}

final class Delegate: NSObject, UIApplicationDelegate {
    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        BGTaskScheduler.shared.register(forTaskWithIdentifier: BackgroundWork.id, using: .main) { task in
            DispatchQueue.main.async { BackgroundWork.shared.begin(task) }
        }
        BackgroundWork.shared.schedule()
        PythonRuntime.shared.start()
        return true
    }
}
