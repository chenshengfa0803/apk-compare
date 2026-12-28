#!/bin/bash
# Exercise the Swift model and bundled engine without launching the app or a browser.
set -euo pipefail
if (( $# > 1 )); then echo "Usage: $0 [path/to/APK 对比.app]" >&2; exit 2; fi
app=""
if (( $# )); then app="$(cd "$1" && pwd -P)"; fi
cd "$(dirname "$0")/.."
work="$PWD/.build/integration"
mkdir -p "$work"
run="$(mktemp -d "$work/run.XXXXXX")"
trap 'rm -rf "$run"' EXIT
export TMPDIR="$run"

if [[ -z "$app" ]]; then
    app="$PWD/APK 对比.app"
    if [[ ! -d "$app" ]]; then
        engine="$PWD/.build/engine-bin/apk-engine"
        [[ -x "$engine" ]] || { echo "Run macos/build_engine.sh first." >&2; exit 1; }
        app="$run/Test.app"
        mkdir -p "$app/Contents/Helpers" "$app/Contents/Resources/Examples"
        ln -s "$PWD/apkcompare/report.html" "$app/Contents/Resources/report.html"
        ln -s "$engine" "$app/Contents/Helpers/apk-engine"
        ln -s "$PWD"/examples/*.apk "$app/Contents/Resources/Examples/"
    fi
fi
echo "Testing $app"
xcrun swiftc -swift-version 5 -target arm64-apple-macosx13.0 -module-cache-path "$work/modules" \
    macos/Comparison.swift macos/ReportView.swift macos/Tests/Integration.swift -o "$run/integration"
env -i HOME="$HOME" PATH=/usr/bin:/bin:/usr/sbin:/sbin TMPDIR="$run" \
    "$run/integration" "$app" "$run"

xcrun swiftc -swift-version 5 -target arm64-apple-macosx13.0 -module-cache-path "$work/modules" \
    macos/ReportView.swift macos/Tests/ReportDocument.swift -o "$run/check-template"
"$run/check-template" "$app/Contents/Resources/report.html"
