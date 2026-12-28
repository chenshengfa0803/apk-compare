#!/bin/bash
# Build the arm64 CLI, its embedded report template and redistributable notices.
# Run from any directory. APK_ENGINE_REQUIRE_SDK=1 makes SDK smoke checks mandatory.
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
work="$root/.build/engine-work"
cache="$root/.build/engine-cache"
out="$root/.build/engine-bin"
venv="$root/.build/venv"
stage="$work/dist"
mkdir -p "$stage" "$cache/tmp" "$out"

unset PYTHONPATH PYTHONHOME
export TMPDIR="$cache/tmp" PIP_CACHE_DIR="$cache/pip" PYINSTALLER_CONFIG_DIR="$cache"
export PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1 PYTHONHASHSEED=0
python="${PYTHON:-python3.12}"
if ! "$python" -c 'import platform, sys; sys.exit(not (sys.platform == "darwin" and platform.machine() == "arm64" and sys.version_info[:2] == (3,12)))'; then
    echo '请使用 Apple Silicon 版 CPython 3.12，可通过 PYTHON 设置解释器路径。' >&2
    exit 1
fi
"$python" -m venv "$venv"
py="$venv/bin/python"
# Use a local wheelhouse for offline rebuilds, verifying every wheel against the lock.
mkdir -p "$cache/wheels"
lock="$root/macos/engine-requirements.txt"
deps=(--require-hashes --only-binary=:all: -r "$lock")
install=("$py" -m pip install --quiet --no-index --find-links "$cache/wheels" "${deps[@]}")
if ! "${install[@]}" --dry-run --ignore-installed >/dev/null 2>&1; then
    "$py" -m pip download --quiet --dest "$cache/wheels" "${deps[@]}"
fi
"${install[@]}" --force-reinstall
"$py" -m pip check

# In one-file mode __file__ is temporary. Keep reports when invoked without -o.
cat > "$work/entry.py" <<'PY'
import sys
from pathlib import Path
import compare

compare.ROOT = Path.home() / "Library" / "Application Support" / "APKCompare"
try:
    sys.exit(compare.main())
except KeyboardInterrupt:
    print("\n操作已取消。", file=sys.stderr)
    sys.exit(130)
except (ValueError, OSError) as exc:
    print(f"无法生成报告：{exc}", file=sys.stderr)
    sys.exit(1)
PY

"$py" -m PyInstaller --clean --noconfirm --onefile --console --noupx \
    --name apk-engine --target-architecture arm64 --log-level WARN \
    --paths "$root" --specpath "$work" --workpath "$work/build" --distpath "$stage" \
    --add-data "$root/apkcompare/report.html:apkcompare" \
    --exclude-module tkinter --exclude-module PIL.ImageTk --exclude-module ssl \
    "$work/entry.py"

"$py" - "$stage/THIRD-PARTY-NOTICES.txt" <<'PY'
import importlib.metadata as packages
import platform
import sys
import sysconfig
from pathlib import Path

stdlib = Path(sysconfig.get_path("stdlib"))
items = [("Python " + platform.python_version(), (stdlib / "LICENSE.txt").read_text(encoding="utf-8"))]
extra = Path(sys.base_prefix) / "Resources/English.lproj/Documentation/_sources/license.rst.txt"
if extra.is_file():
    text = extra.read_text(encoding="utf-8").partition(".. _OtherLicenses:")[2]
    if text:
        items.append(("CPython third-party notices", text.strip()))
for name in ("Pillow", "PyInstaller", "pyinstaller-hooks-contrib", "packaging"):
    dist = packages.distribution(name)
    for item in sorted(dist.files or []):
        if ".dist-info/licenses/" in str(item) and item.name.lower().startswith(("license", "copying")):
            items.append((f"{name} {dist.version} — {item.name}", item.read_text(encoding="utf-8")))
if not any(s.startswith("Pillow ") for s, _ in items):
    raise SystemExit("Pillow license is missing")
Path(sys.argv[1]).write_text("\n".join(f"{title}\n{'='*70}\n{text}\n" for title, text in items), encoding="utf-8")
PY

exe="$stage/apk-engine"
/usr/bin/codesign --force --sign - --timestamp=none "$exe"
/usr/bin/codesign --verify --strict "$exe"
[[ "$(/usr/bin/lipo -archs "$exe")" == arm64 ]]
# Exercise the signed binary with the environment of a Finder-launched app.
standalone=(/usr/bin/env -i HOME="$HOME" TMPDIR="$TMPDIR" PATH=/usr/bin:/bin:/usr/sbin:/sbin "$exe")
"${standalone[@]}" --help > "$work/help.txt"
"${standalone[@]}" examples/tide.apk examples/harbor.apk --force \
    -o "$work/demo.html" --json "$work/demo.json"
"$py" - "$work" <<'PY'
import json
import os
import sys
from pathlib import Path

work = Path(sys.argv[1])
report = json.loads((work / "demo.json").read_text(encoding="utf-8"))
html = (work / "demo.html").read_text(encoding="utf-8")
if "org.example.tide" not in html or "org.example.harbor" not in html or "<!--REPORT_DATA-->" in html:
    raise SystemExit("Embedded HTML template check failed")
if not report["similar"] or not all(app["images_valid"] for app in report["apps"]):
    raise SystemExit("Pillow smoke test failed")
sdk = all(app["certs"] and app["label"] for app in report["apps"])
if not sdk and os.getenv("APK_ENGINE_REQUIRE_SDK") == "1":
    raise SystemExit("Android SDK signing or resource smoke check failed")
print("APK engine smoke test passed. Android SDK:", "verified" if sdk else "optional tools unavailable")
PY
mv -f "$stage/THIRD-PARTY-NOTICES.txt" "$exe" "$out/"
echo "$out/apk-engine"
