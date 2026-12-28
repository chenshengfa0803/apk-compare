#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
build="$PWD/.build/icon"
mkdir -p "$build/AppIcon.iconset" "$build/tmp"
export TMPDIR="$build/tmp"
xcrun swiftc -module-cache-path "$build/modules" macos/Icon.swift -o "$build/render-icon"
"$build/render-icon" "$build/AppIcon.iconset"
iconutil -c icns "$build/AppIcon.iconset" -o "$build/AppIcon.icns"
cp "$build/AppIcon.iconset/icon_512x512@2x.png" "$build/preview.png"
