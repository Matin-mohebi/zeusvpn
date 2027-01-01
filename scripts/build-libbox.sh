#!/usr/bin/env bash
# Build libbox.aar (sing-box core for Android) from pinned upstream source.
#
# The AAR is NOT committed to this repository; CI builds it (with caching)
# and local builds run this script once. Output: app/libs/libbox.aar
#
# Prerequisites:
#   - Go 1.23+            (https://go.dev/dl/)
#   - JDK 17              (JAVA_HOME set, `java --version` shows openjdk 17)
#   - Android SDK         (ANDROID_HOME set, licenses accepted)
#   - Android NDK 28.0.13004108 (installed automatically via sdkmanager
#     when available; this is the version sing-box's build expects)
#   - git, network access (clones sing-box, downloads Go modules)
set -euo pipefail
export GOTOOLCHAIN="${GOTOOLCHAIN:-auto}"
echo "go: $(go version 2>/dev/null || echo missing) | java: $(java -version 2>&1 | head -1) | ANDROID_HOME=${ANDROID_HOME:-unset}"

SING_BOX_VERSION="v1.12.12"          # keep in sync with desktop/scripts/fetch-core.js
GOMOBILE_VERSION="v0.1.8"            # pinned by sing-box Makefile `lib_install`
NDK_VERSION="28.0.13004108"          # pinned by sing-box build_shared

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CACHE_DIR="${ZEUS_LIBBOX_CACHE:-$ROOT/.cache}"
SRC_DIR="$CACHE_DIR/sing-box-$SING_BOX_VERSION"
OUT="$ROOT/app/libs/libbox.aar"

fail() { echo "error: $*" >&2; exit 1; }

command -v go  >/dev/null || fail "Go not found (need 1.23+)"
command -v git >/dev/null || fail "git not found"
command -v java >/dev/null || [ -n "${JAVA_HOME:-}" ] || fail "JDK 17 not found (set JAVA_HOME)"
[ -n "${ANDROID_HOME:-}" ] || fail "ANDROID_HOME is not set (Android SDK required)"
[ -d "$ANDROID_HOME" ] || fail "ANDROID_HOME=$ANDROID_HOME does not exist"

# sing-box's build_shared.FindSDK() looks for the accepted-license marker.
if [ ! -f "$ANDROID_HOME/licenses/android-sdk-license" ]; then
  echo "Android SDK licenses not accepted yet; trying sdkmanager --licenses ..."
  SDKMANAGER="$(command -v sdkmanager || true)"
  [ -z "$SDKMANAGER" ] && [ -x "$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" ] \
    && SDKMANAGER="$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager"
  if [ -n "$SDKMANAGER" ]; then
    yes | "$SDKMANAGER" --licenses >/dev/null 2>&1 || true
  fi
fi

# Install the pinned NDK if missing (sing-box warns/fails with other NDKs).
if [ ! -f "$ANDROID_HOME/ndk/$NDK_VERSION/source.properties" ]; then
  SDKMANAGER="$(command -v sdkmanager || true)"
  [ -z "$SDKMANAGER" ] && [ -x "$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" ] \
    && SDKMANAGER="$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager"
  if [ -n "$SDKMANAGER" ]; then
    echo "Installing Android NDK $NDK_VERSION ..."
    yes | "$SDKMANAGER" --sdk_root="$ANDROID_HOME" "ndk;$NDK_VERSION" "platforms;android-34" "build-tools;34.0.0" || \
      echo "warning: sdkmanager NDK install failed; will fall back to a preinstalled NDK if present"
  fi
fi
if [ -d "$ANDROID_HOME/ndk/$NDK_VERSION" ]; then
  export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/$NDK_VERSION"
else
  # Fall back to the newest preinstalled NDK (e.g. GitHub-hosted runners
  # ship one); sing-box builds fine with other r2x NDKs.
  FALLBACK_NDK="$(ls -d "$ANDROID_HOME"/ndk/* 2>/dev/null | sort -V | tail -1 || true)"
  [ -n "$FALLBACK_NDK" ] || fail "NDK $NDK_VERSION not found under $ANDROID_HOME/ndk and no preinstalled NDK to fall back to"
  echo "warning: using preinstalled NDK at $FALLBACK_NDK instead of pinned $NDK_VERSION"
  export ANDROID_NDK_HOME="$FALLBACK_NDK"
fi
export NDK="$ANDROID_NDK_HOME"
echo "ANDROID_NDK_HOME=$ANDROID_NDK_HOME"

# gomobile + gobind (sagernet fork, pinned) must be in GOPATH/bin.
GOPATH_BIN="$(go env GOPATH)/bin"
export PATH="$GOPATH_BIN:$PATH"
if [ ! -x "$GOPATH_BIN/gomobile" ] || [ ! -x "$GOPATH_BIN/gobind" ]; then
  echo "Installing gomobile/gobind $GOMOBILE_VERSION ..."
  go install -v "github.com/sagernet/gomobile/cmd/gomobile@$GOMOBILE_VERSION"
  go install -v "github.com/sagernet/gomobile/cmd/gobind@$GOMOBILE_VERSION"
fi

# Fetch pinned sing-box source (shallow, tag only).
if [ ! -d "$SRC_DIR/.git" ]; then
  echo "Cloning sing-box $SING_BOX_VERSION ..."
  mkdir -p "$CACHE_DIR"
  git clone --depth 1 --branch "$SING_BOX_VERSION" \
    https://github.com/SagerNet/sing-box.git "$SRC_DIR"
fi

echo "Building libbox.aar (sing-box $SING_BOX_VERSION, all Android ABIs) ..."
cd "$SRC_DIR"
rm -f libbox.aar
# Upstream build: gomobile bind -target android -androidapi 21
#   -javapkg=io.nekohasekai -libname=box ./experimental/libbox
go run ./cmd/internal/build_libbox -target android

[ -f "$SRC_DIR/libbox.aar" ] || fail "build finished but libbox.aar was not produced"
mkdir -p "$ROOT/app/libs"
cp "$SRC_DIR/libbox.aar" "$OUT"
echo "Done: $OUT ($(du -h "$OUT" | cut -f1))"
