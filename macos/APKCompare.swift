import AppKit
import SwiftUI

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    func applicationWillTerminate(_ notification: Notification) {
        Comparison.shared.cancel()
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        Comparison.shared.accept(urls)
        application.activate(ignoringOtherApps: true)
    }
}

@main
struct APKCompare: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var model = Comparison.shared

    private static let accent = Color(nsColor: NSColor(name: nil) { appearance in
        if appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua {
            return NSColor(srgbRed: 0.39, green: 0.87, blue: 0.76, alpha: 1)
        }
        return NSColor(srgbRed: 0.025, green: 0.45, blue: 0.38, alpha: 1)
    })

    var body: some Scene {
        Window("APK 对比", id: "main") {
            Group {
                if let url = model.report {
                    ReportView(url: url) { model.report = nil }.id(url)
                } else {
                    HomeView(model: model)
                }
            }
            .tint(Self.accent)
            .frame(minWidth: 800, minHeight: 610)
            .alert("APK 对比", isPresented: Binding(get: { model.message != nil },
                                                   set: { if !$0 { model.message = nil } })) {
                Button("好", role: .cancel) { model.message = nil }
            } message: {
                Text(model.message ?? "")
            }
        }
        .defaultSize(width: 940, height: 664)
        .windowResizability(.contentMinSize)
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("选择 APK…") { model.choose() }
                    .keyboardShortcut("o").disabled(model.busy)
                Button("载入示例", action: model.example).disabled(model.busy)
                Divider()
                Button("打开已有报告…", action: model.chooseReport).disabled(model.busy)
                Button("打开报告文件夹", action: model.showFolder)
                    .keyboardShortcut("r", modifiers: [.command, .shift])
            }
            CommandGroup(replacing: .help) {
                Button("APK 对比使用说明") {
                    let panel = NSAlert()
                    panel.messageText = "如何比较两个 APK"
                    panel.informativeText = """
                    把两个完整的 APK 一起拖进任一卡片，或分别选择 A 和 B。点按“开始对比”后，可在应用里查看差异，或在报告目录打开独立 HTML。

                    报告中的“整改建议”提供处理和复查步骤。“列出全部字符串”会保存原文，分享报告前请检查敏感信息。

                    工具不会安装或上传 APK。自动判断仅依据静态特征。缺少 Android SDK 或 Java 时，部分资源和签名信息不可用。
                    """
                    panel.runModal()
                }
            }
        }
    }
}
