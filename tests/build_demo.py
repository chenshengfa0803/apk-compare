"""Build the two small synthetic APKs in examples/ with a fresh shared debug key.

Run python3 tests/build_demo.py with JDK 17+ and Android SDK Build Tools 35+.
Only examples/{tide,harbor}.apk are replaced. No network or emulator is needed.
"""
from itertools import product
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import zipfile
import zlib


ROOT = Path(__file__).resolve().parents[1]
SDK = Path(os.getenv("ANDROID_HOME") or os.getenv("ANDROID_SDK_ROOT") or
           (Path.home() / "Library/Android/sdk" if (Path.home() / "Library/Android/sdk").is_dir()
            else Path.home() / "Android/Sdk"))
PROMPTS = """今天听到了什么声音 暮色中的第一盏灯 画下浪花的形状 路过的陌生风景 早晨阳台的颜色 带一本书去远方
沿着海岸线漫步 想念的一道家常菜 今天值得收藏的小事 一封写给明天的信 风吹树叶的声音 记录今天的天空
发现附近的小巷 一次偶然的相遇 给未来的自己留言 和朋友分享的好消息 周末短途旅行计划 本月最喜欢的时刻""".split()


def picture(i, level):
    """A synthetic gradient with a striped horizon. Re-encode one variant."""
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    header = struct.pack(">IIBBBBB", 48, 48, 8, 2, 0, 0, 0)
    data = b"".join(b"\0" + b"".join(bytes((35 + 38 * i + x, 35 + y * 4,
                    190 if (x // 6 + i) % 2 else y * 3)) for x in range(48)) for y in range(48))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(data, level)) + chunk(b"IEND", b"")


def sources(folder, slug, title):
    harbor = slug == "harbor"
    package = "org.example." + slug
    values, assets = folder / "res/values", folder / "assets"
    values.mkdir(parents=True)
    assets.mkdir()
    strings = {"app_name": title, "welcome": f"欢迎打开{title}"}
    for i, prompt in enumerate(PROMPTS, 1):
        strings[f"prompt_{i}"] = prompt
        path = "review.md" if harbor and i == 18 else f"day_{i:02}.md"
        (assets / path).write_text(f"# {prompt}\n\n第 {i} 天的写作练习。花五分钟，写下当时的感受，"
                                   "回想一个具体的细节，再给这一页加上自己的标题。\n", encoding="utf-8")
    (assets / "palette.txt").write_text("blue" if harbor else "green", encoding="utf-8")
    (assets / ("map.txt" if harbor else "calendar.txt")).write_text(title, encoding="utf-8")
    for i in range(4):
        name = "waves" if i == 3 and harbor else f"cover_{i}"
        (assets / f"{name}.png").write_bytes(picture(i, 1 if i == 3 and harbor else 9))
    entries = "".join(f'<string name="{k}">{v}</string>' for k, v in strings.items())
    (values / "strings.xml").write_text(f"<resources>{entries}</resources>", encoding="utf-8")
    extra = '<uses-permission android:name="android.permission.VIBRATE"/>' if harbor else ""
    (folder / "AndroidManifest.xml").write_text(f"""<manifest xmlns:android="http://schemas.android.com/apk/res/android"
      package="{package}" android:versionName="1.{int(harbor)}" android:versionCode="{1 + harbor}">
      <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="35"/>
      <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE"/>{extra}
      <application android:label="@string/app_name">
        <activity android:name=".NoteActivity" android:exported="true"><intent-filter>
          <action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/>
        </intent-filter></activity>
      </application></manifest>""", encoding="utf-8")
    # Distinct opcode sequences exercise method matching after changing the package.
    ops = list(product("+-*^|", repeat=2))
    methods = "".join(f"""int rank{i}(int[] counts, int weight) {{
        int score = 0;
        for (int count : counts) if (count > 0) score = (score {x} count) {y} weight;
        return Math.max(0, score);
    }}""" for i, (x, y) in enumerate(ops[int(harbor):24 + int(harbor)]))
    endpoints = ["list", "save", "history", "archive", "pin", "unpin", "restore", "tag", slug]
    literals = [f'"/api/note/{name}"' for name in endpoints] + [f'"last_note_{name}"' for name in endpoints]
    (folder / "NoteActivity.java").write_text(f"""package {package};
    public class NoteActivity extends android.app.Activity {{
        protected void onCreate(android.os.Bundle state) {{
            super.onCreate(state);
            android.widget.TextView text = new android.widget.TextView(this);
            text.setText(getTitle()); text.setGravity(17); setContentView(text);
        }}
        String[] demoLiterals() {{ return new String[]{{{",".join(literals)}}}; }}
        {methods}
    }}""", encoding="utf-8")


def main():
    def newest(folder, pattern):
        choices = [p for p in (SDK / folder).glob("*") if re.fullmatch(pattern, p.name)]
        if not choices:
            raise SystemExit(f"Android SDK 中未找到 {folder}，请设置 ANDROID_HOME。")
        return max(choices, key=lambda p: tuple(map(int, re.findall(r"\d+", p.name))))

    tools = newest("build-tools", r"\d+\.\d+\.\d+")
    jar = newest("platforms", r"android-\d+") / "android.jar"
    output = ROOT / "examples"
    output.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT, prefix=".demo-") as tmp:
        root = Path(tmp)
        def run(tool, *args, cwd=root):
            command = tools / tool if tool not in ("javac", "keytool") else tool
            subprocess.run([command, *args], check=True, cwd=cwd, env=dict(os.environ, TMPDIR=tmp), timeout=90)

        key = root / "debug.p12"
        run("keytool", "-genkeypair", "-keystore", key, "-storepass", "android", "-keypass", "android",
            "-alias", "demo", "-keyalg", "RSA", "-validity", "3650", "-dname", "CN=Android Debug,O=Android,C=US")
        for slug, title in (("tide", "潮汐笔记"), ("harbor", "海湾手记")):
            work = root / slug
            sources(work, slug, title)
            run("aapt2", "compile", "--dir", "res", "-o", "res.zip", cwd=work)
            run("aapt2", "link", "--manifest", "AndroidManifest.xml", "-I", jar,
                "-A", "assets", "-o", "unsigned.apk", "res.zip", cwd=work)
            run("javac", "--release", "8", "-Xlint:-options", "-cp", jar, "NoteActivity.java", cwd=work)
            run("d8", "--min-api", "24", "--lib", jar, "NoteActivity.class", cwd=work)
            with zipfile.ZipFile(work / "unsigned.apk", "a") as apk:
                apk.write(work / "classes.dex", "classes.dex", zipfile.ZIP_DEFLATED)
            run("zipalign", "4", "unsigned.apk", "aligned.apk", cwd=work)
            run("apksigner", "sign", "--ks", key, "--ks-pass", "pass:android", "--v4-signing-enabled",
                "false", "--out", "signed.apk", "aligned.apk", cwd=work)
            run("apksigner", "verify", "signed.apk", cwd=work)
            dest = output / (slug + ".apk")
            (work / "signed.apk").replace(dest)
            print(dest)


if __name__ == "__main__":
    main()
