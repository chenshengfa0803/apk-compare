#!/usr/bin/env python3
"""Compare two local APKs and write an offline HTML report."""
import argparse
import json
import os
from datetime import datetime
from pathlib import Path
import subprocess
import sys
import tempfile
import webbrowser
from zipfile import BadZipFile, LargeZipFile
from zlib import error as ZlibError

from apkcompare.compare import compare
from apkcompare.report import render
from apkcompare.scan import scan

ROOT = Path(__file__).resolve().parent


def select_file(side):
    response = subprocess.run(["/usr/bin/osascript", "-e",
        f'POSIX path of (choose file with prompt "请选择安装包 {side}（.apk）")'],
        capture_output=True, text=True)
    if response.returncode:
        if "-128" in response.stderr:
            raise KeyboardInterrupt
        raise ValueError("无法打开文件选择器。可从终端传入两个 APK 路径。")
    return Path(response.stdout.rstrip("\n"))


def save(path, data, overwrite):
    """Publish only a complete file. Refuse accidental replacement by default."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False, encoding="utf-8") as tmp:
        staging = Path(tmp.name)
        try:
            tmp.write(data)
            tmp.close()
            if overwrite:
                staging.replace(path)
            elif os.name == "nt":
                # Atomic and no overwrite on Windows, including FAT/exFAT volumes.
                staging.rename(path)
            else:
                os.link(staging, path)
        finally:
            staging.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description="本地比较两个 Android APK，并生成独立的 HTML 差异报告。")
    parser.add_argument("apk", type=Path, metavar="APK", nargs="*", help="安装包 A 和 B 的路径")
    parser.add_argument("-o", "--output", type=Path, metavar="PATH", help="HTML 路径，默认写到工具目录下的 reports/")
    parser.add_argument("--json", type=Path, metavar="PATH", help="另存 JSON 数据")
    parser.add_argument("--open", action="store_true", help="分析完成后用默认浏览器打开报告")
    parser.add_argument("--no-strings", action="store_true", help="不在报告中加入全部字符串原文和明细")
    parser.add_argument("--no-images", action="store_true", help="关闭图片近似匹配，保留文件摘要对比")
    parser.add_argument("--force", action="store_true", help="覆盖已有的指定报告")
    args = parser.parse_args(argv)
    if not args.apk and sys.platform == "darwin":
        args.apk = [select_file(side) for side in ("A", "B")]
        args.open = True
    if len(args.apk) != 2:
        parser.error("请传入两个 APK 路径。")
    a, b = (p.expanduser().resolve() for p in args.apk)
    report = args.output or ROOT / "reports" / datetime.now().strftime("apk-%Y%m%d-%H%M%S-%f.html")
    outputs = [(report, (".html", ".htm"))]
    if args.json:
        outputs.append((args.json, (".json",)))
    for out, extensions in outputs:
        if out.suffix.lower() not in extensions:
            raise ValueError("报告文件后缀应为 " + " 或 ".join(extensions))
        if out.is_symlink() or out.resolve() in (a, b):
            raise ValueError("拒绝写入符号链接或覆盖输入 APK。")
        if out.exists() and not args.force:
            raise ValueError(f"文件已存在：{out}。请更换文件名，或使用 --force 覆盖。")
    def run(path, label):
        def progress(msg):
            print(f"[{label}] {msg}…", flush=True)
        try:
            return scan(path, not args.no_images, progress, strings=not args.no_strings)
        except (BadZipFile, LargeZipFile, ZlibError, EOFError, NotImplementedError) as exc:
            raise ValueError(f"安装包 {label} 不是可读取的 APK，可能已损坏或压缩格式不受支持。") from exc
        except ValueError as exc:
            raise ValueError(f"安装包 {label}：{exc}") from exc

    left = run(a, "A")
    right = left if a == b else run(b, "B")
    print("[报告] 计算重合度和文件差异…", flush=True)
    result = compare(left, right)
    del left, right
    save(report, render(result), args.force)
    if result["strings"] is not None:
        info = result["strings"]["summary"]
        print(f'字符串 · A {info["left"]:,} 项，B {info["right"]:,} 项，共有 {info["common"]:,} 项，'
              f'仅 A {info["only_a"]:,} 项，仅 B {info["only_b"]:,} 项。报告含原文，分享前请检查敏感信息。')
    print(f"\n{result['verdict']['title']} · {result['verdict']['origin']}")
    print(result["verdict"]["reason"])
    print(f"\n整改建议 · {len(result['recommendations'])} 项")
    for row in result["recommendations"]:
        print(f"  [{row['priority']}优先级] {row['title']}　{row['action']}")
    print(f"\nHTML  {report.absolute()}")
    if args.json:
        save(args.json, json.dumps(result, ensure_ascii=False, separators=(",", ":"), allow_nan=False), args.force)
        print(f"JSON  {args.json.absolute()}")
    if args.open and not webbrowser.open(report.resolve().as_uri()):
        print("未能自动打开浏览器，请双击上方 HTML 文件。")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n操作已取消。", file=sys.stderr)
        sys.exit(130)
    except (ValueError, OSError) as exc:
        print(f"无法生成报告：{exc}", file=sys.stderr)
        sys.exit(1)
