import AppKit
import Foundation
import SwiftUI
import UniformTypeIdentifiers

enum Side { case a, b }

struct RecentReport: Identifiable, Codable {
    let url: URL
    let label: String
    var id: URL { url }
}

struct AnalysisStep {
    let title: String
    let current: Int

    static let starting = Self(title: "正在启动本地分析引擎…", current: 0)

    static func reading(_ line: String) -> Self? {
        if line.hasPrefix("[报告]") {
            return Self(title: "正在计算重合度并生成报告…", current: 5)
        }
        guard line.hasPrefix("[A]") || line.hasPrefix("[B]") else { return nil }
        let side = line.hasPrefix("[A]") ? "A" : "B"
        let offset = side == "A" ? 0 : 2
        return Self(title: "安装包 \(side) · " + line.dropFirst(4),
                    current: offset + (line.contains("签名") ? 1 : 2))
    }
}

@MainActor
final class Comparison: ObservableObject {
    static let shared = Comparison()
    @Published var left: URL?
    @Published var right: URL?
    @Published var report: URL?
    @Published var message: String?
    @Published private(set) var step: AnalysisStep?
    @Published private(set) var stopping = false
    @Published private(set) var history: [RecentReport]
    @Published private(set) var folder: URL
    @Published var includeStrings: Bool { didSet { prefs.set(!includeStrings, forKey: "skipStrings") } }
    @Published var pictures: Bool { didSet { prefs.set(!pictures, forKey: "skipPictures") } }
    @Published var writeJSON: Bool { didSet { prefs.set(writeJSON, forKey: "writeJSON") } }

    private var process: Process?
    private let prefs: UserDefaults
    private let resources: URL
    private let engine: URL
    private let fm = FileManager.default
    var busy: Bool { step != nil }
    var ready: Bool { left != nil && right != nil && !busy }

    init(bundle: URL = Bundle.main.bundleURL, defaults: UserDefaults = .standard) {
        prefs = defaults
        resources = bundle.appendingPathComponent("Contents/Resources")
        engine = bundle.appendingPathComponent("Contents/Helpers/apk-engine")
        let root = bundle.deletingLastPathComponent()
        let local = root.appendingPathComponent("reports", isDirectory: true)
        let downloads = fm.urls(for: .downloadsDirectory, in: .userDomainMask).first
            ?? fm.homeDirectoryForCurrentUser
        let portable = downloads.appendingPathComponent("APK 对比报告", isDirectory: true)
        let original = fm.fileExists(atPath: root.appendingPathComponent("compare.py").path)
            && fm.isWritableFile(atPath: root.path)
        if let directory = defaults.string(forKey: "folder") {
            folder = URL(fileURLWithPath: directory, isDirectory: true)
        } else {
            folder = original ? local : portable
        }
        includeStrings = !defaults.bool(forKey: "skipStrings")
        pictures = !defaults.bool(forKey: "skipPictures")
        writeJSON = defaults.bool(forKey: "writeJSON")
        let data = defaults.data(forKey: "recent") ?? Data()
        history = (try? JSONDecoder().decode([RecentReport].self, from: data)) ?? []
    }

    func accept(_ urls: [URL], at side: Side? = nil) {
        guard !busy else { return }
        guard (1...2).contains(urls.count) else {
            message = "一次可以放入一个或两个 APK 文件。"
            return
        }
        for file in urls {
            guard file.isFileURL, file.pathExtension.lowercased() == "apk",
                  (try? file.resolvingSymlinksInPath().resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true,
                  fm.isReadableFile(atPath: file.path) else {
                message = "请选择可读取的独立 APK 文件。暂不支持 AAB、APKS、XAPK 或文件夹。"
                return
            }
        }
        report = nil
        if urls.count == 2 {
            left = urls[0]
            right = urls[1]
        } else if (side ?? (left == nil || right != nil ? .a : .b)) == .a {
            left = urls[0]
        } else {
            right = urls[0]
        }
    }

    func drop(_ providers: [NSItemProvider], at side: Side) -> Bool {
        guard !busy else { return false }
        guard (1...2).contains(providers.count) else {
            message = "一次最多拖入两个 APK 文件。"
            return false
        }
        Task {
            var files: [URL] = []
            for provider in providers {
                let file: URL? = await withCheckedContinuation { continuation in
                    provider.loadDataRepresentation(forTypeIdentifier: UTType.fileURL.identifier) { bytes, _ in
                        let url = bytes.flatMap { URL(dataRepresentation: $0, relativeTo: nil) }
                        continuation.resume(returning: url)
                    }
                }
                guard let url = file else {
                    message = "未能读取拖入的文件，请点按“选择文件”重试。"
                    return
                }
                files.append(url)
            }
            accept(files, at: side)
        }
        return true
    }

    func choose(_ side: Side? = nil) {
        guard !busy else { return }
        let panel = NSOpenPanel()
        panel.message = "选择一个或两个完整的 APK 文件"
        panel.prompt = "选择"
        panel.allowsMultipleSelection = true
        panel.canChooseDirectories = false
        panel.allowedContentTypes = [UTType(filenameExtension: "apk") ?? .data]
        if panel.runModal() == .OK { accept(panel.urls, at: side) }
    }

    func example() {
        accept(["tide", "harbor"].map { resources.appendingPathComponent("Examples/\($0).apk") })
    }

    func swapInputs() {
        guard !busy else { return }
        (left, right) = (right, left)
    }

    func clear(_ side: Side) {
        guard !busy else { return }
        if side == .a { left = nil } else { right = nil }
    }

    func chooseReport() {
        guard !busy else { return }
        let panel = NSOpenPanel()
        panel.message = "选择由 APK 对比生成的 HTML 报告"
        panel.canChooseDirectories = false
        panel.allowedContentTypes = [.html]
        panel.directoryURL = folder
        if panel.runModal() == .OK, let url = panel.url { report = url }
    }

    func chooseFolder() {
        guard !busy else { return }
        let panel = NSOpenPanel()
        panel.message = "选择存放对比报告的文件夹"
        panel.prompt = "保存至此处"
        panel.canChooseDirectories = true
        panel.canCreateDirectories = true
        panel.canChooseFiles = false
        panel.directoryURL = folder
        guard panel.runModal() == .OK, let url = panel.url else { return }
        setFolder(url)
    }

    func setFolder(_ url: URL) {
        folder = url
        prefs.set(url.path, forKey: "folder")
    }

    func showFolder() {
        do {
            try fm.createDirectory(at: folder, withIntermediateDirectories: true)
            if !NSWorkspace.shared.open(folder) { message = "无法在访达中打开报告目录。" }
        } catch {
            message = "无法打开报告目录。请点按“更改”选择其他目录。"
        }
    }

    private func saveHistory() {
        prefs.set(try? JSONEncoder().encode(history), forKey: "recent")
    }

    func clearHistory() {
        history.removeAll()
        saveHistory()
    }

    func reopen(_ item: RecentReport) {
        guard !busy else { return }
        guard item.url.isFileURL, fm.isReadableFile(atPath: item.url.path) else {
            message = "报告已被移动或删除。"
            history.removeAll { $0.url == item.url }
            saveHistory()
            return
        }
        report = item.url
    }

    func start() {
        guard ready, let a = left, let b = right else { return }
        guard fm.isExecutableFile(atPath: engine.path) else {
            message = "缺少本地分析引擎，请使用完整的 APK 对比.app。"
            return
        }
        let time = DateFormatter()
        time.locale = Locale(identifier: "en_US_POSIX")
        time.dateFormat = "yyyy-MM-dd HH.mm.ss.SSS"
        let base = "APK 对比 " + time.string(from: Date())
        let output = folder.appendingPathComponent(base + ".html")
        let child = Process()
        child.executableURL = engine
        var arguments = [a.path, b.path, "-o", output.path]
        if !includeStrings { arguments.append("--no-strings") }
        if !pictures { arguments.append("--no-images") }
        if writeJSON { arguments += ["--json", folder.appendingPathComponent(base + ".json").path] }
        child.arguments = arguments
        child.currentDirectoryURL = resources
        var env = ProcessInfo.processInfo.environment
        env["PYTHONUTF8"] = "1"
        env["LANG"] = "en_US.UTF-8"
        child.environment = env
        let pipe = Pipe()
        child.standardInput = FileHandle.nullDevice
        child.standardOutput = pipe
        child.standardError = pipe
        do {
            try fm.createDirectory(at: folder, withIntermediateDirectories: true)
            try child.run()
        } catch {
            message = "无法启动分析，请确认报告目录可写。\n" + error.localizedDescription
            return
        }
        step = .starting
        process = child
        stopping = false
        let label = a.lastPathComponent + "  ↔  " + b.lastPathComponent
        // Drain before waiting for exit. Neither the OS pipe nor a large APK can stall the UI.
        Task.detached(priority: .userInitiated) { [weak self] in
            var failure = ""
            do {
                for try await line in pipe.fileHandleForReading.bytes.lines {
                    if let phase = AnalysisStep.reading(line) {
                        await self?.progress(phase)
                    } else if line.hasPrefix("无法生成报告") {
                        failure = String(line.prefix(500))
                    }
                }
            } catch {
                failure = error.localizedDescription
            }
            child.waitUntilExit()
            await self?.finish(code: child.terminationStatus, output: output, label: label, failure: failure)
        }
    }

    private func progress(_ value: AnalysisStep) {
        if !stopping { step = value }
    }

    func cancel() {
        guard let child = process, child.isRunning, !stopping else { return }
        stopping = true
        child.terminate()
    }

    private func finish(code: Int32, output: URL, label: String, failure: String) {
        process = nil
        step = nil
        let cancelled = stopping
        stopping = false
        let complete = fm.isReadableFile(atPath: output.path)
        if complete {
            history.insert(RecentReport(url: output, label: label), at: 0)
            history = Array(history.prefix(10))
            saveHistory()
        }
        guard !cancelled else { return }
        guard code == 0, complete else {
            let detail = failure.isEmpty ? "本地引擎未能完成分析（退出码 \(code)）。请检查文件是否完整、目录是否可写。" : failure
            message = complete ? detail + "\nHTML 已保存在最近报告中。" : detail
            return
        }
        report = output
    }
}
