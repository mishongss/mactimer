#!/bin/zsh
set -e
cd "${0:A:h}"
NAME="맥타이머.app"
# 덜 만들어진 앱이 macOS에 등록되지 않도록, 임시 폴더에서 완성한 뒤 한 번에 옮긴다.
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
APP="$WORK/$NAME"
mkdir -p "$APP/Contents/MacOS"
# 애플 실리콘과 인텔 맥 모두에서 실행되도록 두 가지를 합친다.
swiftc -O -swift-version 5 -target arm64-apple-macos13.0 Sources/main.swift -o "$WORK/arm64" & ARM=$!
swiftc -O -swift-version 5 -target x86_64-apple-macos13.0 Sources/main.swift -o "$WORK/x86_64" & INTEL=$!
wait $ARM
wait $INTEL
lipo -create "$WORK/arm64" "$WORK/x86_64" -output "$APP/Contents/MacOS/MacTimer"
cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>MacTimer</string>
<key>CFBundleIdentifier</key><string>local.mactimer</string>
<key>CFBundleName</key><string>맥타이머</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>CFBundleVersion</key><string>1</string>
<key>CFBundleDevelopmentRegion</key><string>ko</string>
<key>LSMinimumSystemVersion</key><string>13.0</string>
<key>LSUIElement</key><true/>
</dict></plist>
PLIST
codesign --force --sign - "$APP"
rm -rf "$NAME"
mv "$APP" "$NAME"
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$PWD/$NAME"

# 화면을 잠그지 않고, 실제로 열리는지 확인한다.
open -g -n -W --stdout "$WORK/check.txt" "$PWD/$NAME" --args --check
grep -qx OK "$WORK/check.txt" || { echo "실패: 앱이 열리지 않습니다."; exit 1; }
echo "완료: $PWD/$NAME"
