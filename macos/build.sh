#!/bin/bash
# Local arm64 macOS package. Build outside the source tree of the scanned app.
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
build="$root/.build"
name="APK 对比.app"
app="$root/$name"
mkdir -p "$build/desktop"
stage="$(mktemp -d "$build/desktop/stage.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
if [[ ${1:-} != --reuse-engine ]]; then
    macos/build_engine.sh
fi
if [[ ! -f "$build/icon/AppIcon.icns" || macos/Icon.swift -nt "$build/icon/AppIcon.icns" ]]; then
    macos/build_icon.sh
fi
contents="$stage/$name/Contents"
mkdir -p "$contents/MacOS" "$contents/Resources/Examples" "$contents/Helpers"
cp macos/Info.plist "$contents/Info.plist"
plutil -lint "$contents/Info.plist"
cp "$build/icon/AppIcon.icns" apkcompare/report.html "$build/engine-bin/THIRD-PARTY-NOTICES.txt" "$contents/Resources/"
cp examples/{tide,harbor}.apk "$contents/Resources/Examples/"
cp "$build/engine-bin/apk-engine" "$contents/Helpers/apk-engine"
xcrun swiftc -swift-version 5 -target arm64-apple-macosx13.0 -O -whole-module-optimization \
    -module-cache-path "$build/desktop/modules" \
    macos/{APKCompare,HomeView,Comparison,ReportView}.swift \
    -o "$contents/MacOS/APKCompare"
codesign --verify --strict "$contents/Helpers/apk-engine"
codesign --force --sign - --timestamp=none "$stage/$name"
codesign --verify --deep --strict --verbose=2 "$stage/$name"
macos/test_app.sh "$stage/$name"
if [[ -e "$app" ]]; then
    if [[ "$(plutil -extract CFBundleIdentifier raw "$app/Contents/Info.plist")" != local.apkcompare.desktop ]]; then
        echo "Refusing to replace another application at $app" >&2
        exit 1
    fi
    mv "$app" "$stage/previous.app"
fi
if ! mv "$stage/$name" "$app"; then
    if [[ -d "$stage/previous.app" ]]; then mv "$stage/previous.app" "$app"; fi
    exit 1
fi
ditto -c -k --keepParent --norsrc "$app" "$stage/$name.zip"
mv -f "$stage/$name.zip" "$app.zip"
echo "构建完成  $app"
