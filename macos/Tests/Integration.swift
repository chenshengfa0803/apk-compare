import Foundation
import AppKit

private struct Failure: Error, CustomStringConvertible {
    let description: String
    init(_ reason: String) { description = reason }
}

private func check(_ condition: Bool, _ failure: String) throws {
    if !condition { throw Failure(failure) }
}

@main @MainActor
enum Integration {
    static func main() async {
        do {
            try await run()
            print("PASS: input pairing, drop, swap, validation, HTML/JSON, string inventory toggle, recommendations, history, corrupt APK, cancellation")
        } catch {
            FileHandle.standardError.write(Data("FAIL: \(error)\n".utf8))
            exit(1)
        }
    }

    static func wait(_ model: Comparison) async throws {
        for _ in 0..<600 {
            if !model.busy { return }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        model.cancel()
        throw Failure("Engine did not finish within 30 seconds")
    }

    static func run() async throws {
        let bundle = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
        let temp = URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true)
        let folder = temp.appendingPathComponent("临时 reports", isDirectory: true)
        let suite = "APKCompare.Tests." + UUID().uuidString
        let prefs = UserDefaults(suiteName: suite)!
        defer { prefs.removePersistentDomain(forName: suite) }

        let model = Comparison(bundle: bundle, defaults: prefs)
        model.setFolder(folder)
        model.writeJSON = true
        model.example()
        guard model.ready, let a = model.left, let b = model.right,
              a.lastPathComponent == "tide.apk", b.lastPathComponent == "harbor.apk"
        else { throw Failure(model.message ?? "Missing bundled samples") }
        model.swapInputs()
        try check(model.left == b && model.right == a, "Swap failed")
        let providers = [a,b].map { NSItemProvider(object: $0 as NSURL) }
        let accepted = model.drop(providers, at: .b)
        try check(accepted, "File drop rejected")
        for _ in 0..<100 {
            if model.left == a && model.right == b { break }
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        try check(model.left == a && model.right == b, "Dropped URL loading or order failed")
        model.clear(.a)
        model.clear(.b)
        model.accept([a])
        try check(!model.ready && model.left == a, "Single input was not assigned to A")
        model.accept([b])
        let bad = temp.appendingPathComponent("wrong.aab")
        try Data("invalid".utf8).write(to: bad)
        model.accept([b, bad])
        try check(model.message != nil && model.ready && model.left == a && model.right == b,
                  "Wrong extension accepted or existing selection modified")
        model.message = nil
        model.start()
        try check(model.busy && !model.ready, model.message ?? "Engine did not start")
        model.swapInputs()
        try check(model.left == a && model.right == b, "Busy model accepted a swap")
        try await wait(model)
        guard let html = model.report, model.message == nil else {
            throw Failure(model.message ?? "Missing report URL")
        }
        try check(html.deletingLastPathComponent() == folder, "Unexpected output directory")
        try verifyReport(html, strings: true)
        _ = try ReportDocument(html, resource: bundle.appendingPathComponent("Contents/Resources/report.html"))

        let restored = Comparison(bundle: bundle, defaults: prefs)
        guard restored.folder == folder, restored.writeJSON, restored.history.count == 1,
              let item = restored.history.first, item.url == html else {
            throw Failure("Report history or settings did not persist")
        }
        restored.reopen(item)
        try check(restored.report == html, "Cannot reopen saved report")
        restored.clearHistory()
        try check(Comparison(bundle: bundle, defaults: prefs).history.isEmpty, "History not cleared")

        restored.example()
        restored.includeStrings = false
        try check(!Comparison(bundle: bundle, defaults: prefs).includeStrings, "String setting not saved")
        restored.start()
        try await wait(restored)
        guard let noStrings = restored.report else { throw Failure("No report with string inventory disabled") }
        try verifyReport(noStrings, strings: false)
        restored.clearHistory()

        let corrupt = temp.appendingPathComponent("损坏.apk")
        try FileManager.default.copyItem(at: bad, to: corrupt)
        restored.accept([corrupt, b])
        restored.start()
        try await wait(restored)
        try check(restored.message?.contains("安装包 A") == true && restored.report == nil
                  && restored.history.isEmpty, restored.message ?? "Corrupt APK was not rejected")

        restored.message = nil
        restored.example()
        restored.start()
        restored.cancel()
        try check(restored.stopping, "Cancellation was not requested")
        try await wait(restored)
        try check(!restored.stopping && restored.ready && restored.message == nil && restored.report == nil,
                  "Cancellation did not return to a ready state")
    }

    static func verifyReport(_ url: URL, strings: Bool) throws {
        let text = try String(contentsOf: url, encoding: .utf8)
        let json = try Data(contentsOf: url.deletingPathExtension().appendingPathExtension("json"))
        guard text.trimmingCharacters(in: .whitespacesAndNewlines).hasSuffix("</html>"),
              let start = text.range(of: #"<script id="data" type="application/json">"#)?.upperBound,
              let end = text[start...].range(of: "</script>")?.lowerBound,
              let embedded = try JSONSerialization.jsonObject(with: Data(text[start..<end].utf8)) as? NSDictionary,
              let result = try JSONSerialization.jsonObject(with: json) as? NSDictionary,
              result == embedded, let advice = result["recommendations"] as? [[String: Any]],
              !advice.isEmpty, advice.allSatisfy({ $0["check"] != nil && $0["action"] != nil }),
              let apps = result["apps"] as? [[String: Any]],
              apps.compactMap({ $0["package"] as? String }) == ["org.example.tide", "org.example.harbor"],
              let verdict = result["verdict"] as? [String: Any], verdict["title"] != nil
        else { throw Failure("HTML and JSON are incomplete, inconsistent or for the wrong APKs") }
        if strings {
            guard let inventory = result["strings"] as? [String: Any],
                  let summary = inventory["summary"] as? [String: NSNumber],
                  let rows = inventory["rows"] as? [[Any]],
                  summary["union"]?.intValue == rows.count,
                  (summary["common"]?.intValue ?? 0) > 0,
                  rows.contains(where: { ($0.first as? String)?.contains("/api/note/") == true })
            else { throw Failure("String records or statistics missing") }
        } else {
            try check(result["strings"] is NSNull, "String inventory was not disabled")
        }
    }
}
