import XCTest
import WebKit
@testable import Icestore

final class NativeTests: XCTestCase {
    func testExpiredRefreshCannotStartLater() {
        let queue = Events()
        queue.push(["refresh": "first"])
        queue.push(["file": "keep.ipa"])
        queue.push(["expire": "first"])
        XCTAssertEqual(queue.next(), ["file": "keep.ipa"])
        XCTAssertTrue(queue.next().isEmpty)
        queue.push(["refresh": "second"])
        XCTAssertEqual(queue.next(), ["refresh": "second"])
        queue.push(["expire": "second"])
        XCTAssertEqual(queue.next(), ["expire": "second"])
    }

    @MainActor
    func testWebProcessEndReloads() throws {
        let home = try XCTUnwrap(URL(string: "http://127.0.0.1:8080/key/"))
        let view = WKWebView()
        PageView.Navigation(home).webViewWebContentProcessDidTerminate(view)
        XCTAssertTrue(view.isLoading)
        view.stopLoading()
    }

    @MainActor
    func testPythonStartsAndPageLoads() async throws {
        for _ in 0..<150 where PythonRuntime.shared.page == nil {
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        let url = try XCTUnwrap(PythonRuntime.shared.page)
        let (data, _) = try await URLSession.shared.data(from: url)
        XCTAssertTrue(String(decoding: data, as: UTF8.self).contains("<title>Icestore</title>"))
        let (state, _) = try await URLSession.shared.data(from: url.appendingPathComponent("api/state"))
        let response = try JSONSerialization.jsonObject(with: state) as? [String: Any]
        XCTAssertEqual(response?["native"] as? Bool, true)
    }

    @MainActor
    func testExternalLinkLeavesApp() throws {
        let home = try XCTUnwrap(URL(string: "http://127.0.0.1:8080/key/"))
        let nav = PageView.Navigation(home)
        XCTAssertTrue(nav.local(home))
        for address in ["https://example.org", "http://127.0.0.1:8081/key/", "file:///key/", "http://127.0.0.1:8080/"] {
            XCTAssertFalse(nav.local(try XCTUnwrap(URL(string: address))))
        }
    }

    func testIncomingFileIsCopied() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("original.ipa")
        try Data([1, 2, 3]).write(to: file)
        let name = try Incoming.copy(file, to: folder)
        try FileManager.default.removeItem(at: file)
        XCTAssertEqual(try Data(contentsOf: folder.appendingPathComponent("Incoming/" + name)), Data([1, 2, 3]))
    }
}
