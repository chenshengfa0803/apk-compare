import AppKit
import SwiftUI
import UniformTypeIdentifiers

private extension Color {
    static let jade = Color(red: 0.025, green: 0.49, blue: 0.41)
    static let lilac = Color(red: 0.41, green: 0.33, blue: 0.74)
    static let paper = Color(red: 0.959, green: 0.971, blue: 0.968)
    static let ink = Color(red: 0.085, green: 0.16, blue: 0.15)
}

private struct Surface: ViewModifier {
    @Environment(\.colorScheme) var scheme
    func body(content: Content) -> some View {
        content
            .background(scheme == .dark ? Color.white.opacity(0.05) : .white,
                        in: RoundedRectangle(cornerRadius: 15, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 15, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.09), lineWidth: 1))
    }
}

private struct QuietButton: ButtonStyle {
    @Environment(\.isEnabled) var enabled
    @Environment(\.colorScheme) var scheme
    var tint: Color?
    func makeBody(configuration: Configuration) -> some View {
        let color = tint ?? Color.primary
        return configuration.label
            .font(.system(size: 13, weight: .medium))
            .foregroundStyle(scheme == .dark && tint != nil ? .white : color)
            .padding(.horizontal, 14)
            .frame(height: 32)
            .background(color.opacity(configuration.isPressed ? 0.30 : (tint == nil ? 0.055 : (scheme == .dark ? 0.23 : 0.10))),
                        in: RoundedRectangle(cornerRadius: 8))
            .opacity(enabled ? 1 : 0.48)
            .contentShape(Rectangle())
    }
}

private struct StartButton: ButtonStyle {
    @Environment(\.isEnabled) var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 15, weight: .semibold))
            .foregroundStyle(.white)
            .frame(width: 166, height: 43)
            .background(Color.jade.opacity(enabled ? (configuration.isPressed ? 0.75 : 1) : 0.45),
                        in: RoundedRectangle(cornerRadius: 11))
            .shadow(color: .jade.opacity(enabled ? 0.16 : 0), radius: 5, y: 2)
            .contentShape(Rectangle())
    }
}

// Draw each package at the display scale, keeping the icon sharp when resizing.
private struct Parcel: View {
    let tint: Color
    let loaded: Bool

    var body: some View {
        ZStack {
            Canvas { context, _ in
                func layer(_ shift: CGFloat, strength: Double) {
                    let top = Path { p in
                        p.move(to: CGPoint(x: 9, y: 24 + shift))
                        p.addLine(to: CGPoint(x: 45, y: 5 + shift))
                        p.addQuadCurve(to: CGPoint(x: 53, y: 5 + shift), control: CGPoint(x: 49, y: 3 + shift))
                        p.addLine(to: CGPoint(x: 89, y: 24 + shift))
                        p.addQuadCurve(to: CGPoint(x: 89, y: 30 + shift), control: CGPoint(x: 95, y: 27 + shift))
                        p.addLine(to: CGPoint(x: 53, y: 49 + shift))
                        p.addQuadCurve(to: CGPoint(x: 45, y: 49 + shift), control: CGPoint(x: 49, y: 51 + shift))
                        p.addLine(to: CGPoint(x: 9, y: 30 + shift))
                        p.addQuadCurve(to: CGPoint(x: 9, y: 24 + shift), control: CGPoint(x: 3, y: 27 + shift))
                        p.closeSubpath()
                    }
                    let edge = top.applying(.init(translationX: 0, y: 5))
                    context.fill(edge, with: .color(tint.opacity(strength)))
                    context.fill(top, with: .color(.white))
                    context.fill(top, with: .linearGradient(Gradient(colors: [
                        tint.opacity(strength * 0.35), tint.opacity(strength * 0.84)
                    ]), startPoint: CGPoint(x: 5, y: shift), endPoint: CGPoint(x: 84, y: 48 + shift)))
                    context.stroke(top, with: .color(tint.opacity(0.5)), lineWidth: 1)
                }
                layer(30, strength: 0.99)
                layer(15, strength: 0.68)
                layer(0, strength: 0.23)
                var line = Path()
                line.move(to: CGPoint(x: 27, y: 14.5))
                line.addLine(to: CGPoint(x: 71, y: 39.5))
                context.stroke(line, with: .color(tint.opacity(0.65)), style: .init(lineWidth: 5, lineCap: .round))
            }
            if loaded {
                Image(systemName: "checkmark")
                    .font(.system(size: 13, weight: .bold))
                    .foregroundStyle(.white).frame(width: 26, height: 26)
                    .background(tint, in: Circle())
                    .overlay(Circle().stroke(.white, lineWidth: 2.5))
                    .offset(x: 33, y: 22)
            }
        }
        .frame(width: 98, height: 90)
        .shadow(color: tint.opacity(0.11), radius: 7, y: 4)
        .accessibilityHidden(true)
    }
}

private struct DropCard: View {
    @ObservedObject var model: Comparison
    let side: Side
    @State private var focused = false
    @State private var hover = false
    @Environment(\.colorScheme) var scheme

    private var file: URL? { side == .a ? model.left : model.right }
    private var letter: String { side == .a ? "A" : "B" }
    private var color: Color { side == .a ? .jade : .lilac }
    private var active: Bool { (focused || hover) && !model.busy }

    private func size(_ file: URL) -> String {
        guard let bytes = try? file.resourceValues(forKeys: [.fileSizeKey]).fileSize else { return "文件不可用" }
        return ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .file)
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 9) {
                Text(letter).font(.system(size: 13, weight: .bold, design: .rounded))
                    .foregroundStyle(scheme == .dark ? .white : color)
                    .frame(width: 25, height: 25)
                    .background(color.opacity(scheme == .dark ? 0.48 : 0.12), in: RoundedRectangle(cornerRadius: 7))
                Text(side == .a ? "基准安装包" : "对比安装包")
                    .font(.system(size: 14, weight: .medium))
                Spacer()
                if file != nil {
                    Button { model.clear(side) } label: {
                        Image(systemName: "xmark.circle.fill").font(.system(size: 16))
                            .symbolRenderingMode(.hierarchical).foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("移除安装包 " + letter)
                    .help("移除此安装包")
                }
            }
            .padding(.horizontal, 18).padding(.top, 15)
            Spacer(minLength: 0)
            Parcel(tint: color, loaded: file != nil)
                .scaleEffect(focused ? 1.06 : 1)
            VStack(spacing: 4) {
                Text(focused ? "松开以添加安装包" : (file?.lastPathComponent ?? "拖入 APK 文件"))
                    .font(.system(size: 16, weight: .semibold))
                    .lineLimit(1).truncationMode(.middle)
                if let url = file {
                    Text(size(url) + "  ·  " + url.deletingLastPathComponent().lastPathComponent)
                        .lineLimit(1).truncationMode(.middle)
                        .font(.system(size: 12)).foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 25)
            .padding(.top, 8)
            Button(file == nil ? "选择文件" : "更换文件") { model.choose(side) }
                .buttonStyle(QuietButton(tint: color))
                .accessibilityLabel((file == nil ? "选择" : "更换") + "安装包 " + letter)
                .padding(.top, 14)
            Spacer(minLength: 12)
            Color.clear.frame(height: 9)
        }
        .frame(maxWidth: .infinity, minHeight: 245, maxHeight: 320)
        .background(scheme == .dark ? Color.white.opacity(0.05) : .white)
        .overlay(color.opacity(active ? 0.055 : 0).allowsHitTesting(false))
        .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .strokeBorder(color.opacity(active ? 0.85 : 0.38),
                              style: StrokeStyle(lineWidth: active ? 1.8 : 1.2, dash: file != nil ? [] : [6, 5]))
                .allowsHitTesting(false)
        )
        .contentShape(Rectangle())
        .onTapGesture { model.choose(side) }
        .onHover { hover = $0 }
        .onDrop(of: [UTType.fileURL], isTargeted: $focused) { model.drop($0, at: side) }
        .animation(.easeOut(duration: 0.15), value: active)
        .help(file?.path ?? "一次可拖入两个 APK，或点击选取文件")
        .accessibilityElement(children: .contain)
        .accessibilityLabel("选择安装包 " + letter)
        .accessibilityAction { model.choose(side) }
    }
}

struct HomeView: View {
    @ObservedObject var model: Comparison
    @Environment(\.colorScheme) private var scheme

    private var path: String {
        let path = model.folder.path
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return path.hasPrefix(home + "/") ? "~" + path.dropFirst(home.count) : path
    }

    private var header: some View {
        HStack(alignment: .center, spacing: 14) {
            VStack(alignment: .leading, spacing: 6) {
                Text("安装包对比").font(.system(size: 27, weight: .semibold))
                Text("拖入两个 APK，对比代码、资源和签名，评估换皮嫌疑。")
                    .font(.system(size: 13)).foregroundStyle(.secondary)
            }
            Spacer()
            Button(action: model.example) {
                Label("载入示例", systemImage: "square.stack")
            }
            .buttonStyle(QuietButton(tint: .jade))
            .help("使用两个随附的测试 APK 体验对比")
            Menu {
                if model.history.isEmpty {
                    Text("暂无历史报告")
                } else {
                    ForEach(model.history) { item in
                        Button(item.url.deletingPathExtension().lastPathComponent + "   " + String(item.label.prefix(55))) {
                            model.reopen(item)
                        }
                    }
                    Divider()
                    Button("清空最近记录", action: model.clearHistory)
                }
                Button("打开已有报告…", action: model.chooseReport).disabled(model.busy)
                Button("打开报告文件夹", action: model.showFolder)
            } label: {
                Label("最近报告", systemImage: "clock.arrow.circlepath")
            }
            .menuStyle(.borderlessButton).fixedSize()
            .padding(.horizontal, 12).frame(height: 32)
            .background(Color.primary.opacity(0.055), in: RoundedRectangle(cornerRadius: 8))
        }
    }

    private var choices: some View {
        ZStack {
            HStack(spacing: 24) {
                DropCard(model: model, side: .a)
                DropCard(model: model, side: .b)
            }
            Button(action: model.swapInputs) {
                Image(systemName: "arrow.left.arrow.right")
                    .font(.system(size: 15, weight: .medium))
                    .foregroundStyle(.secondary)
                    .frame(width: 39, height: 39)
                    .background(scheme == .dark ? Color(nsColor: .controlBackgroundColor) : .white, in: Circle())
                    .overlay(Circle().strokeBorder(.primary.opacity(0.09)))
                    .shadow(color: .black.opacity(0.07), radius: 4, y: 2)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("交换两个安装包")
            .disabled(model.left == nil && model.right == nil)
            .help("交换两个安装包")
        }
    }

    private var settings: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                Image(systemName: "folder").font(.system(size: 16)).foregroundStyle(.secondary)
                Text("报告位置").fontWeight(.medium)
                Button(action: model.showFolder) {
                    Text(path).lineLimit(1).truncationMode(.middle).foregroundStyle(.secondary)
                }
                .buttonStyle(.plain).help(model.folder.path)
                Spacer(minLength: 8)
                Button("更改…", action: model.chooseFolder).buttonStyle(QuietButton())
            }
            .frame(height: 56)
            Divider()
            HStack(spacing: 26) {
                Toggle("列出全部字符串", isOn: $model.includeStrings)
                    .help("在特征对比中查看字符串原文、来源和统计。关闭此项后新报告不包含这份明细。")
                Toggle("识别近似图片", isOn: $model.pictures)
                    .help("识别改名、缩放或重新压缩后外观相近的图片")
                Toggle("同时保存 JSON", isOn: $model.writeJSON)
                    .help("在 HTML 旁边生成一份同名的 JSON 数据文件")
                Spacer()
                Text(model.includeStrings ? "报告含原文，分享前请检查敏感信息" : "不生成字符串明细")
                    .foregroundStyle(.secondary).font(.system(size: 12))
            }
            .frame(height: 49)
        }
        .padding(.horizontal, 19)
        .modifier(Surface())
    }

    private var footer: some View {
        HStack(spacing: 20) {
            if let phase = model.step {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text(model.stopping ? "正在停止分析…" : phase.title).lineLimit(1)
                        Spacer()
                        if phase.current > 0 {
                            Text("步骤 \(phase.current) / 5").foregroundStyle(.secondary)
                        }
                    }
                    if phase.current == 0 || model.stopping {
                        ProgressView().progressViewStyle(.linear)
                    } else {
                        ProgressView(value: Double(phase.current), total: 6).progressViewStyle(.linear)
                    }
                }
                Button("取消分析", action: model.cancel)
                    .buttonStyle(QuietButton()).keyboardShortcut(.cancelAction).disabled(model.stopping)
            } else {
                let duplicate = model.left != nil && model.left == model.right
                Image(systemName: duplicate ? "exclamationmark.triangle" : "lock.shield")
                    .font(.system(size: 17)).foregroundStyle(duplicate ? Color.orange : Color.accentColor)
                Text(duplicate ? "两侧选择了同一个文件。" : "仅在此 Mac 上分析，不会安装或上传 APK。")
                    .foregroundStyle(.secondary)
                    .padding(.leading, -11)
                Spacer()
                Button(action: model.start) {
                    HStack(spacing: 10) {
                        Text("开始对比")
                        Image(systemName: "arrow.right").font(.system(size: 13, weight: .semibold))
                    }
                }
                .buttonStyle(StartButton()).keyboardShortcut(.return, modifiers: .command)
                .disabled(!model.ready)
                .help("开始对比（⌘↩）")
            }
        }
        .padding(.horizontal, 34).frame(height: 82)
        .background(scheme == .dark ? Color.white.opacity(0.025) : Color.white.opacity(0.8))
    }

    var body: some View {
        VStack(spacing: 0) {
            VStack(spacing: 22) {
                header
                choices
                settings
            }
            .padding(.horizontal, 34).padding(.top, 24).padding(.bottom, 24)
            .frame(maxWidth: 1100, maxHeight: .infinity)
            .disabled(model.busy)
            Divider()
            footer
        }
        .foregroundStyle(scheme == .dark ? .white : Color.ink)
        .background(scheme == .dark ? Color(nsColor: .windowBackgroundColor) : Color.paper)
    }
}
