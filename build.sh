#!/bin/zsh
set -e
cd "${0:A:h}"
NAME="맥타이머.app"
# 덜 만들어진 앱이 macOS에 등록되지 않도록, 임시 폴더에서 완성한 뒤 한 번에 옮긴다.
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
APP="$WORK/$NAME"
mkdir -p "$APP/Contents/MacOS"
# 애플 실리콘(macOS 11 이상)과 인텔(OS X 10.11 이상)에서 모두 실행되도록 두 가지를 합친다.
swiftc -O -swift-version 5 -target arm64-apple-macos11.0 Sources/main.swift -o "$WORK/arm64" & ARM=$!
swiftc -O -swift-version 5 -target x86_64-apple-macos10.11 Sources/main.swift -Xlinker -rpath -Xlinker @executable_path/../Frameworks -o "$WORK/x86_64" & INTEL=$!
wait $ARM
wait $INTEL
lipo -create "$WORK/arm64" "$WORK/x86_64" -output "$APP/Contents/MacOS/MacTimer"

# macOS 10.14.4 미만에는 Swift 라이브러리가 없으므로 필요한 것만 앱에 넣는다.
# 새 macOS에서는 /usr/lib/swift 의 것을 먼저 쓴다.
LIBS="$(dirname "$(dirname "$(xcrun --find swiftc)")")/lib/swift-5.0/macosx"
mkdir -p "$APP/Contents/Frameworks"
copy_libs() {
  local lib
  for lib in $(otool -L "$1" | sed -n 's#^[[:space:]]*@rpath/\(libswift[^ ]*\.dylib\).*#\1#p' | sort -u); do
    [[ -e "$APP/Contents/Frameworks/$lib" ]] && continue
    lipo "$LIBS/$lib" -thin x86_64 -output "$APP/Contents/Frameworks/$lib" 2>/dev/null || cp "$LIBS/$lib" "$APP/Contents/Frameworks/$lib"
    copy_libs "$APP/Contents/Frameworks/$lib"
  done
}
copy_libs "$WORK/x86_64"
cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>MacTimer</string>
<key>CFBundleIdentifier</key><string>local.mactimer</string>
<key>CFBundleName</key><string>맥타이머</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>1.2</string>
<key>CFBundleVersion</key><string>3</string>
<key>CFBundleDevelopmentRegion</key><string>ko</string>
<key>LSMinimumSystemVersion</key><string>10.11</string>
<key>LSUIElement</key><true/>
</dict></plist>
PLIST
codesign --force --sign - --digest-algorithm=sha1,sha256 "$APP"/Contents/Frameworks/*.dylib
codesign --force --sign - --digest-algorithm=sha1,sha256 "$APP"
rm -rf "$NAME"
mv "$APP" "$NAME"
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$PWD/$NAME"

# 화면을 잠그지 않고, 실제로 열리는지 확인한다.
open -g -n -W --stdout "$WORK/check.txt" "$PWD/$NAME" --args --check
grep -qx OK "$WORK/check.txt" || { echo "실패: 앱이 열리지 않습니다."; exit 1; }
echo "완료: $PWD/$NAME"
