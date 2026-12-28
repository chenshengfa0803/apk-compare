"""Build and test the Windows x64 portable ZIP in a Python 3.12 environment."""
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / ".build" / "windows"
ARCHIVE = ROOT / ".build" / "release" / "APK-Compare-Windows-x64.zip"


def run(*args, **options):
    subprocess.run(args, cwd=ROOT, check=True, **options)


def notices():
    prefix = Path(sys.base_prefix)
    items = [("Python " + platform.python_version(), (prefix / "LICENSE.txt").read_text(encoding="utf-8"))]
    for name in ("Pillow", "PyInstaller", "pyinstaller-hooks-contrib", "packaging"):
        dist = importlib.metadata.distribution(name)
        for path in dist.files or []:
            if ".dist-info/licenses/" in str(path) and path.name.lower().startswith(("license", "copying")):
                items.append((name + " " + dist.version, dist.locate_file(path).read_text(encoding="utf-8")))
    for lib in ("tcl", "tk"):
        licenses = list((prefix / "tcl").glob(lib + "8.*/license.terms"))
        if not licenses:
            licenses = list((prefix / "tcl").glob(lib + "8.*/license*"))
        for path in licenses:
            items.append((lib, path.read_text(encoding="utf-8", errors="replace")))
    if not any(name.startswith("Pillow ") for name, _ in items):
        raise ValueError("Pillow license not found")
    return "\n\n".join(f"{name}\n{'='*60}\n{text.strip()}" for name, text in items)


def verify(zip_path):
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        folder = Path(tmp) / "应用 测试"
        with zipfile.ZipFile(zip_path) as archive:
            assert set(archive.namelist()) == {"APKCompare.exe", "THIRD-PARTY-NOTICES.txt"}
            archive.extractall(folder)
        exe = folder / "APKCompare.exe"
        target = folder / "示例报告"
        run(exe, "--self-test", target, timeout=135)
        html, = target.glob("*.html")
        d = json.loads(html.with_suffix(".json").read_text(encoding="utf-8"))
        payload = html.read_text(encoding="utf-8").split('id="data" type="application/json">')[1].split("</script>")[0]
        assert json.loads(payload) == d
        assert [app["package"] for app in d["apps"]] == ["org.example.tide", "org.example.harbor"]
        assert d["similar"] and d["verdict"]["level"] == "high" and d["recommendations"]
        assert d["strings"]["summary"]["common"] == 169
        assert len(d["strings"]["rows"]) == 186
        print("Packaged Windows GUI passed: samples, HTML, JSON, images, 186 strings and recommendations")


def main():
    if sys.platform != "win32" or platform.machine().lower() != "amd64" or sys.version_info[:2] != (3, 12):
        raise SystemExit("Requires CPython 3.12 for Windows x64")
    from PIL import Image
    WORK.mkdir(parents=True, exist_ok=True)
    ARCHIVE.parent.mkdir(parents=True, exist_ok=True)
    os.environ["PYINSTALLER_CONFIG_DIR"] = str(WORK / "cache")
    icon = WORK / "APKCompare.ico"
    with Image.open(ROOT / "windows" / "icon.png") as image:
        image.save(icon, sizes=[(n, n) for n in (16, 24, 32, 48, 64, 128, 256)])
    run(sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--noupx",
        "--windowed", "--onefile", "--name", "APKCompare", "--icon", icon,
        "--distpath", WORK / "dist", "--specpath", WORK, "--workpath", WORK / "build",
        "--log-level", "WARN", "--paths", ROOT,
        "--add-data", f"{ROOT / 'apkcompare' / 'report.html'}:apkcompare",
        "--add-data", f"{ROOT / 'windows' / 'icon.png'}:.",
        "--add-data", f"{ROOT / 'examples' / 'tide.apk'}:examples",
        "--add-data", f"{ROOT / 'examples' / 'harbor.apk'}:examples",
        ROOT / "windows" / "app.py")
    with zipfile.ZipFile(ARCHIVE, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.write(WORK / "dist" / "APKCompare.exe", "APKCompare.exe")
        z.writestr("THIRD-PARTY-NOTICES.txt", notices())
    verify(ARCHIVE)
    print(hashlib.sha256(ARCHIVE.read_bytes()).hexdigest(), ARCHIVE.name)


if __name__ == "__main__":
    main()
