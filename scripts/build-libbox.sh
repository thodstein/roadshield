#!/usr/bin/env bash
# Builds app/libs/libbox.aar (sing-box v1.15 + AmneziaWG, arm64-v8a) from source (Linux/macOS/CI).
# Mirrors scripts/build-libbox.ps1 for F-Droid / reproducible source builds.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${WORK_DIR:-${TMPDIR:-/tmp}/roadshield-libbox-build}"
OUT="$ROOT/app/libs/libbox.aar"

: "${ANDROID_HOME:=${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
if [ -z "${ANDROID_NDK_HOME:-}" ]; then
  ANDROID_NDK_HOME="$(ls -d "$ANDROID_HOME"/ndk/* 2>/dev/null | sort | tail -n 1 || true)"
fi
if [ -z "${ANDROID_NDK_HOME:-}" ] || [ ! -d "$ANDROID_NDK_HOME" ]; then
  echo "Android NDK not found; install ndk;30.0.16248370 via sdkmanager" >&2
  exit 1
fi
export ANDROID_HOME ANDROID_NDK_HOME

mkdir -p "$WORK"
SRC="$WORK/src"
if [ ! -f "$SRC/go.mod" ]; then
  rm -rf "$SRC"
  git clone --depth 1 --branch v1.15.0-alpha.13 https://github.com/SagerNet/sing-box.git "$SRC"
  rm -rf "$SRC/submodules/wireguard-go"
  git clone --depth 1 --branch main https://github.com/hb5588973/wireguard-go-awg.git "$SRC/submodules/wireguard-go"
  rm -rf "$WORK/patches"
  git clone --depth 1 https://github.com/hb5588973/sing-box-ext-build.git "$WORK/patches/repo"
  (
    cd "$SRC"
    for patch in 0001-amneziawg.patch 0002-masque-outbound.patch 0003-xhttp-client.patch; do
      git apply "$WORK/patches/repo/patches/$patch"
    done
  )
  # Go 1.27 linkname check: libbox pidfd helper references os.checkPidfdOnce on Android.
  printf 'package libbox\n' > "$SRC/experimental/libbox/pidfd_android.go"
fi

export PATH="$(go env GOPATH)/bin:$PATH"
if [ ! -x "$(go env GOPATH)/bin/gomobile" ]; then
  go install golang.org/x/mobile/cmd/gomobile@latest
  go install golang.org/x/mobile/cmd/gobind@latest
  gomobile init
fi

cd "$SRC"
go get -tool golang.org/x/mobile/cmd/gobind@latest >/dev/null
gomobile bind \
  -target=android/arm64 \
  -androidapi 29 \
  -trimpath \
  -tags "with_wireguard,with_utls,with_clash_api,with_awg,with_gvisor,with_quic" \
  -ldflags "-s -w -checklinkname=0" \
  -o "$WORK/libbox.aar" \
  github.com/sagernet/sing-box/experimental/libbox

mkdir -p "$(dirname "$OUT")"
cp "$WORK/libbox.aar" "$OUT"
echo "[ok] libbox.aar built: $OUT"
