#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
app="$work/Payload/Sticky72.app"
mkdir -p "$app"
sdk=$(xcrun --sdk iphoneos --show-sdk-path)
xcrun --sdk iphoneos swiftc -swift-version 5 -parse-as-library -target arm64-apple-ios16.0 -sdk "$sdk" -module-name Sticky72 -O Sticky72.swift -o "$app/Sticky72"
cp Info.plist "$app/Info.plist"
plutil -lint "$app/Info.plist"
chmod +x "$app/Sticky72"
OUT="$PWD/Sticky72-unsigned.ipa"
(cd "$work"; /usr/bin/ditto -c -k --keepParent Payload "$OUT")
unzip -t "$OUT"
