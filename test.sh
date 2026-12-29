#!/bin/zsh
# 화면을 잠그지 않고 동작을 확인한다. 결과 이미지는 출력된 폴더에 저장된다.
set -e
cd "${0:A:h}"
OUT="$(mktemp -d)"
swiftc -D TEST -swift-version 5 Sources/main.swift Tests/selftest.swift -o "$OUT/selftest"
"$OUT/selftest" "$OUT"
echo "$OUT"
