// Compile with macos/ReportView.swift. Arguments: current template, optional v1 report.
import Foundation

@main
enum ReportDocumentTests {
    static func main() throws {
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: dir) }
        let template = URL(fileURLWithPath: CommandLine.arguments[1])
        let report = dir.appendingPathComponent("report.html")
        let text = try String(contentsOf: template, encoding: .utf8)
        let marker = "<!--REPORT_DATA-->"
        let payload = #"{"sample":"\u003c/script\u003e 你好"}"#
        let page = text.replacingOccurrences(of: marker, with: payload)
        try page.write(to: report, atomically: true, encoding: .utf8)
        let doc = try ReportDocument(report, resource: template)
        precondition(doc.json == Data(payload.utf8) && doc.page.contains("header .actions{display:none}"))

        func reject(_ html: String, against resource: URL) throws {
            try html.write(to: report, atomically: true, encoding: .utf8)
            do {
                _ = try ReportDocument(report, resource: resource)
                fatalError("Unexpectedly accepted a modified report")
            } catch CocoaError.fileReadCorruptFile { }
        }
        try reject("!" + page, against: template)
        try reject(page + "!", against: template)
        try reject(text.replacingOccurrences(of: marker, with: #"{"x":"</script>"}"#), against: template)

        if CommandLine.arguments.count > 2 {
            // Force the legacy branch even if the current template still equals v1.
            let other = dir.appendingPathComponent("changed.html")
            try (text + "\n").write(to: other, atomically: true, encoding: .utf8)
            let old = URL(fileURLWithPath: CommandLine.arguments[2])
            let legacy = try ReportDocument(old, resource: other)
            precondition(legacy.json.first == 123 && legacy.json.last == 125)
            let source = try String(contentsOf: old, encoding: .utf8)
            try reject("!" + source.dropFirst(), against: other)
            try reject(source.dropLast() + "!", against: other)
        }
        print("Report template checks passed")
    }
}
