"""Windows desktop front end. Analysis runs in an isolated, cancellable process."""
import multiprocessing as mp

import ctypes
import os
from contextlib import redirect_stdout
from datetime import datetime
from pathlib import Path
import sys
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

if getattr(sys, "frozen", False):
    ROOT = Path(sys._MEIPASS)
else:
    ROOT = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(ROOT))

import compare

BASE = "#f2f6f5"
INK = "#162f2c"
MUTED = "#566d69"
JADE = "#087461"
LINE = "#d8e5e1"
FONT = "Microsoft YaHei UI"
WHITE = "#ffffff"


def bundled(name):
    return ROOT / "examples" / name


def worker(channel, args):
    class Progress:
        def write(self, text):
            if text.startswith(("[A]", "[B]", "[报告]")):
                channel.send(("step", text.rstrip()))
            return len(text)

        def flush(self):
            pass

    try:
        with redirect_stdout(Progress()):
            compare.main(args)
        channel.send(("ok", "报告已保存"))
    except Exception as exc:
        channel.send(("error", str(exc)[:600]))
    finally:
        channel.close()


def accept_drops(window, callback):
    """Receive Explorer's Unicode file drops using the native Tk top-level HWND."""
    from ctypes import wintypes as wt
    shell, user, common = ctypes.windll.shell32, ctypes.windll.user32, ctypes.windll.comctl32
    result = ctypes.c_ssize_t
    proc = ctypes.WINFUNCTYPE(result, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM, wt.WPARAM, wt.WPARAM)
    user.GetParent.restype, user.GetParent.argtypes = wt.HWND, [wt.HWND]
    common.DefSubclassProc.restype = result
    common.DefSubclassProc.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
    common.SetWindowSubclass.argtypes = [wt.HWND, proc, wt.WPARAM, wt.WPARAM]
    shell.DragAcceptFiles.argtypes = [wt.HWND, wt.BOOL]
    shell.DragQueryFileW.argtypes = [wt.HANDLE, wt.UINT, wt.LPWSTR, wt.UINT]
    shell.DragFinish.argtypes = [wt.HANDLE]

    @proc
    def handle(hwnd, msg, wp, lp, uid, ref):
        if msg != 0x0233:  # WM_DROPFILES
            return common.DefSubclassProc(hwnd, msg, wp, lp)
        try:
            count = shell.DragQueryFileW(wp, 0xffffffff, None, 0)
            paths = []
            for i in range(min(count, 3)):
                n = shell.DragQueryFileW(wp, i, None, 0)
                buf = ctypes.create_unicode_buffer(n + 1)
                shell.DragQueryFileW(wp, i, buf, n + 1)
                paths.append(buf.value)
            window.after_idle(callback, paths)
        finally:
            shell.DragFinish(wp)
        return 0

    window.update_idletasks()
    hwnd = user.GetParent(window.winfo_id())
    if hwnd and common.SetWindowSubclass(hwnd, handle, 1, 0):
        window.drop_handler = handle  # Own the callback until the window is destroyed.
        shell.DragAcceptFiles(hwnd, True)


def label(parent, text, size=10, bold=False, fg=INK, **opts):
    return tk.Label(parent, text=text, bg=parent.cget("bg"), fg=fg,
                    font=(FONT, size, "bold" if bold else "normal"), **opts)


def button(parent, title, command, primary=False):
    return tk.Button(parent, text=title, command=command, font=(FONT, 10, "bold" if primary else "normal"),
                     relief="flat", bd=0, padx=17, pady=8, cursor="hand2",
                     bg=JADE if primary else "#e5f1ed", fg=WHITE if primary else JADE,
                     activebackground="#075648" if primary else "#d4e8e1",
                     activeforeground=WHITE if primary else JADE, disabledforeground="#95aaa4")


def panel(parent):
    return tk.Frame(parent, bg=WHITE, highlightbackground=LINE, highlightthickness=1)


def shorten(path, limit):
    name = str(path)
    if len(name) <= limit:
        return name
    return name[:limit // 3] + "…" + name[-(2 * limit // 3 - 1):]


class App:
    def __init__(self, root, smoke=None):
        self.root = root
        self.smoke = smoke
        self.folder = smoke or Path.home() / "APK 对比报告"
        self.report = self.job = self.outcome = None
        self.inputs = [None, None]
        self.cards, self.controls = [], []
        self.preferences = []
        root.title("APK 对比  ·  马甲包对比工具")
        root.configure(bg=BASE)
        root.resizable(True, False)
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.bind("<Control-Return>", lambda e: self.start())
        root.bind("<Control-o>", lambda e: self.pick(None))
        root.iconphoto(True, tk.PhotoImage(file=str(Path(__file__).with_name("icon.png"))))
        body = tk.Frame(root, bg=BASE, padx=28, pady=24)
        body.pack(fill="both", expand=True)
        top = tk.Frame(body, bg=BASE)
        top.pack(fill="x")
        self.control(top, "载入示例", self.demo).pack(side="right")
        label(top, "安装包对比", 20, True).pack(anchor="w")
        label(top, "拖入两个 APK，或分别选择文件。所有分析均在本机完成。", fg=MUTED).pack(anchor="w", pady=(3, 0))
        pair = tk.Frame(body, bg=BASE)
        pair.pack(fill="x", pady=(18, 14))
        pair.columnconfigure((0, 2), weight=1, uniform="file")
        for i, (letter, title, color) in enumerate([("A", "基准安装包", JADE), ("B", "对比安装包", "#7153a7")]):
            box = panel(pair)
            box.grid(column=2 * i, row=0, sticky="nsew")
            label(box, f"{letter}    {title}", 11, True, color).pack(anchor="w", padx=18, pady=(14, 9))
            title = label(box, "", 12, True, width=27)
            title.pack(padx=10, pady=(6, 0))
            info = label(box, "", 9, fg=MUTED)
            info.pack(pady=(4, 12))
            self.control(box, "选择文件", lambda side=i: self.pick(side)).pack(pady=(0, 18))
            self.cards.append((title, info))
        self.control(pair, "交换", self.swap).grid(column=1, row=0, padx=10)
        settings = panel(body)
        settings.pack(fill="x")
        files = tk.Frame(settings, bg=WHITE)
        files.pack(fill="x", padx=16, pady=12)
        label(files, "报告位置", 10, True).pack(side="left")
        self.control(files, "更改…", self.choose_folder).pack(side="right")
        self.destination = label(files, "", fg=MUTED, anchor="w")
        self.destination.pack(side="left", padx=10, fill="x", expand=True)
        tk.Frame(settings, bg=LINE, height=1).pack(fill="x", padx=18)
        options = tk.Frame(settings, bg=WHITE)
        options.pack(fill="x", padx=14, pady=(11, 6))
        for text, default in [("列出全部字符串", True), ("识别近似图片", True), ("同时保存 JSON", False)]:
            var = tk.BooleanVar(value=default)
            item = tk.Checkbutton(options, text=text, font=(FONT, 10), variable=var, bg=WHITE, fg=INK,
                                  activebackground=WHITE, anchor="w", command=self.update)
            self.preferences.append(var)
            self.controls.append(item)
            item.pack(side="left", padx=(0, 16))
        self.privacy = label(settings, "", 9, fg=MUTED)
        self.privacy.pack(anchor="w", padx=18, pady=(0, 13))
        self.status = label(body, "就绪", fg=MUTED)
        self.status.pack(anchor="w", pady=(14, 7))
        self.progress = ttk.Progressbar(body, mode="indeterminate", maximum=90)
        self.progress.pack(fill="x", pady=(0, 16))
        actions = tk.Frame(body, bg=BASE)
        actions.pack(fill="x")
        button(actions, "报告文件夹", self.open_folder).pack(side="left")
        self.last = button(actions, "打开上次报告", self.open_report)
        self.last.pack(side="left", padx=10)
        self.run = button(actions, "开始对比", self.start, True)
        self.run.pack(side="right")
        self.update()
        if sys.platform == "win32":
            accept_drops(root, self.add)
        root.update_idletasks()
        root.minsize(root.winfo_reqwidth(), root.winfo_reqheight())

    def control(self, parent, title, action):
        widget = button(parent, title, action)
        self.controls.append(widget)
        return widget

    def update(self):
        busy = self.job is not None
        for c in self.controls:
            c.configure(state="disabled" if busy else "normal")
        for path, (title, info) in zip(self.inputs, self.cards):
            title.configure(text=shorten(path.name, 23) if path else "尚未选择文件")
            try:
                detail = f"{path.stat().st_size / 1048576:.2f} MiB" if path else "支持完整的 .apk 文件"
            except OSError:
                detail = "文件已移动，请重新选择"
            info.configure(text=detail)
        self.destination.configure(text=shorten(self.folder, 43))
        self.privacy.configure(text="报告含字符串原文，分享前请检查敏感信息。" if self.preferences[0].get()
                               else "本次报告不保存全部字符串明细。")
        self.run.configure(text="取消分析" if busy else "开始对比",
                           command=self.cancel if busy else self.start,
                           state="normal" if busy or all(self.inputs) else "disabled")
        self.last.configure(state="normal" if self.report and self.report.is_file() else "disabled")

    def add(self, names, side=None):
        if self.job or not names:
            return
        paths = [Path(name).absolute() for name in names]
        if len(paths) > 2 or any(p.suffix.lower() != ".apk" or not p.is_file() for p in paths):
            messagebox.showerror("无法载入", "请一次选择一个或两个本地 APK 文件。")
            return
        if len(paths) == 2:
            self.inputs = paths
        else:
            if side is None:
                side = int(self.inputs[0] is not None and self.inputs[1] is None)
            self.inputs[side] = paths[0]
        self.status.configure(text="确认安装包顺序后，点击「开始对比」。" if all(self.inputs) else "请再选择一个安装包。")
        self.update()

    def pick(self, side):
        if not self.job:
            self.add(filedialog.askopenfilenames(title="选择一个或两个 APK", filetypes=[("Android 安装包", "*.apk")]), side)

    def swap(self):
        self.inputs.reverse()
        self.update()

    def demo(self):
        self.add([bundled("tide.apk"), bundled("harbor.apk")])

    def choose_folder(self):
        path = filedialog.askdirectory(title="选择报告目录", initialdir=self.folder if self.folder.exists() else Path.home())
        if path:
            self.folder = Path(path)
            self.update()

    def open_folder(self):
        try:
            self.folder.mkdir(parents=True, exist_ok=True)
            os.startfile(self.folder)
        except OSError as exc:
            messagebox.showerror("无法打开目录", str(exc))

    def open_report(self):
        try:
            os.startfile(self.report)
        except OSError:
            messagebox.showerror("无法打开报告", f"请使用浏览器手动打开报告。\n{self.report}")

    def start(self):
        if self.job or not all(self.inputs):
            return
        self.output = self.folder / datetime.now().strftime("APK 对比 %Y-%m-%d %H.%M.%S.%f.html")
        args = [str(p) for p in self.inputs] + ["-o", str(self.output)]
        strings, images, export = (var.get() for var in self.preferences)
        if not strings:
            args.append("--no-strings")
        if not images:
            args.append("--no-images")
        if export:
            args += ["--json", str(self.output.with_suffix(".json"))]
        self.rx, tx = mp.Pipe(duplex=False)
        self.job = mp.Process(target=worker, args=(tx, args), daemon=True)
        self.outcome = None
        try:
            self.job.start()
        except OSError as exc:
            self.rx.close()
            self.job = None
            self.fail(str(exc))
            return
        finally:
            tx.close()
        self.status.configure(text="正在启动本地分析引擎…")
        self.progress.start(12)
        self.update()
        self.callback = self.root.after(100, self.poll)

    def poll(self):
        if self.job is None:
            return
        running = self.job.is_alive()
        try:
            while self.rx.poll():
                state, text = self.rx.recv()
                if state == "step":
                    self.status.configure(text=text)
                else:
                    self.outcome = (state, text)
        except EOFError:
            pass
        if running:
            self.callback = self.root.after(100, self.poll)
            return
        self.finish()
        state, text = self.outcome or ("error", "分析进程提前退出，请检查文件或可用内存。")
        if self.output.is_file():
            self.report = self.output
        self.update()
        if state != "ok" or self.report != self.output:
            self.fail(text)
            return
        self.status.configure(text="对比完成，报告已保存。")
        if self.smoke:
            self.root.quit()
        else:
            self.open_report()

    def fail(self, text):
        self.status.configure(text="分析未完成，请检查输入文件和保存目录。")
        if self.smoke:
            self.root.quit()
        else:
            messagebox.showerror("无法生成报告", text)

    def finish(self):
        self.job.join()
        self.job.close()
        self.rx.close()
        self.job = None
        self.progress.stop()

    def cancel(self):
        if self.job:
            self.root.after_cancel(self.callback)
            self.job.terminate()
            self.finish()
            self.status.configure(text="已取消分析。")
            self.update()

    def close(self):
        self.cancel()
        self.root.destroy()


def main():
    if sys.platform == "win32":
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    smoke = len(sys.argv) == 3 and sys.argv[1] == "--self-test"
    root = tk.Tk()
    if smoke:
        root.withdraw()
    app = App(root, Path(sys.argv[2]).absolute() if smoke else None)
    if smoke:
        app.demo()
        app.swap()
        app.swap()
        app.preferences[2].set(True)
        app.run.invoke()
        root.after(90000, root.quit)
    elif sys.argv[1:]:
        app.add(sys.argv[1:])
    root.mainloop()
    if smoke:
        app.close()
        if not app.outcome or app.outcome[0] != "ok":
            raise SystemExit(1)


if __name__ == "__main__":
    mp.freeze_support()
    main()
