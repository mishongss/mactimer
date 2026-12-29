#!/bin/zsh
# 배포용 설치 파일(MacTimer.dmg)을 만든다.
set -e
cd "${0:A:h}"
zsh ./build.sh
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
ditto "맥타이머.app" "$STAGE/맥타이머.app"
cp "설치 방법.txt" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
hdiutil create -quiet -ov -volname "맥타이머" -srcfolder "$STAGE" -fs HFS+ -format UDZO MacTimer.dmg
echo "완료: $PWD/MacTimer.dmg"
