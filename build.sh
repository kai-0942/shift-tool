#!/bin/sh
# Windows用exeを作る（Goが必要）
set -e
cd "$(dirname "$0")"
mkdir -p dist
if [ -x "$HOME/workspace/tools/gopath/bin/goversioninfo" ]; then
  (cd src && "$HOME/workspace/tools/gopath/bin/goversioninfo" -64 -icon icon.ico -o resource.syso versioninfo.json)
fi
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags '-H windowsgui -s -w' -o 'dist/シフト表.exe' ./src/
