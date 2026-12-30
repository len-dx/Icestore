import SwiftUI
import BackgroundTasks
import LocalAuthentication
import AppIntents

struct RefreshExpiring: AppIntent {
    static var title: LocalizedStringResource = "Refresh expiring apps"
    static var openAppWhenRun = true
    static var authenticationPolicy: IntentAuthenticationPolicy = .requiresLocalDeviceAuthentication
    func perform() async throws -> some IntentResult {
        Events.shared.push(["due": "1"])
        return .result()
    }
}

@main
struct IcestoreApp: App {
    @UIApplicationDelegateAdaptor(Delegate.self) var delegate
    @ObservedObject private var runtime = PythonRuntime.shared
    @Environment(\.scenePhase) private var phase
    @AppStorage("lockInterface") private var protected = false
    @State private var unlocked = false
    @State private var context: LAContext?

    var body: some Scene {
        WindowGroup {
            Group {
                if protected && !unlocked {
                    Button("Unlock Icestore") {
                        let attempt = LAContext()
                        context = attempt
                        Task { @MainActor in
                            let ok = try? await attempt.evaluatePolicy(.deviceOwnerAuthentication,
                                localizedReason: "Unlock Icestore")
                            if context === attempt { unlocked = ok == true; context = nil }
                        }
                    }.disabled(context != nil)
                } else if let url = runtime.page {
                    PageView(home: url).ignoresSafeArea(.container)
                } else if runtime.failed {
                    ContentUnavailableView("Icestore couldn’t start", systemImage: "exclamationmark.triangle",
                                           description: Text("Close and reopen the app. If this continues, reinstall the same version."))
                } else {
                    ProgressView("Opening Icestore…")
                }
            }
            .onOpenURL { runtime.receive($0) }
            .onChange(of: phase, initial: true) { _, value in
                if value == .background {
                    context?.invalidate()
                    context = nil
                    unlocked = false
                }
                #if ICE_EXTRAS
                if value == .active && (!protected || unlocked) { Extras.collect() }
                #endif
            }
            .onChange(of: unlocked) { _, value in
                #if ICE_EXTRAS
                if value { Extras.collect() }
                #endif
            }
            .alert("Icestore", isPresented: Binding(get: { (!protected || unlocked) && runtime.problem != nil },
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
