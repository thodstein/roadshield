#!/usr/bin/env bash
# Builds the usque v5.0.0 MASQUE sidecar for Android arm64 into jniLibs as libusque.so.
# Used by the F-Droid recipe so no prebuilt Go binary is required from the repository.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${WORK_DIR:-${TMPDIR:-/tmp}/roadshield-usque-build}"
OUT="$ROOT/app/src/main/jniLibs/arm64-v8a/libusque.so"

if [ ! -d "$WORK/.git" ]; then
  rm -rf "$WORK"
  git clone --depth 1 --branch v5.0.0 https://github.com/Diniboy1123/usque.git "$WORK"
fi
mkdir -p "$(dirname "$OUT")"
(
  cd "$WORK"
  CGO_ENABLED=0 GOOS=android GOARCH=arm64 \
    go build -trimpath -ldflags "-s -w" -o "$OUT" .
)
echo "[ok] usque Android arm64 built: $OUT"
