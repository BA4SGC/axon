#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SDK_DIR="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
NDK_DIR="${ANDROID_NDK_HOME:-}"

if [ -z "$NDK_DIR" ] && [ -d "$SDK_DIR/ndk" ]; then
  NDK_DIR="$(find "$SDK_DIR/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
fi

if [ -z "$NDK_DIR" ] || [ ! -d "$NDK_DIR" ]; then
  echo "ERROR: Android NDK not found. Set ANDROID_NDK_HOME or install NDK under $SDK_DIR/ndk." >&2
  exit 1
fi

HOST_TAG="$(ls "$NDK_DIR/toolchains/llvm/prebuilt" | head -n 1)"
TOOLCHAIN_BIN="$NDK_DIR/toolchains/llvm/prebuilt/$HOST_TAG/bin"
API_LEVEL="${AXON_ANDROID_API:-26}"
PROFILE="${AXON_BUILD_PROFILE:-release}"
OUT_DIR="${AXON_OUT_DIR:-$ROOT_DIR/dist/android-termux-arm64}"

export CC_aarch64_linux_android="$TOOLCHAIN_BIN/aarch64-linux-android${API_LEVEL}-clang"
export CXX_aarch64_linux_android="$TOOLCHAIN_BIN/aarch64-linux-android${API_LEVEL}-clang++"
export AR_aarch64_linux_android="$TOOLCHAIN_BIN/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
export ANDROID_NDK_HOME="$NDK_DIR"
export ANDROID_NDK_ROOT="$NDK_DIR"
export PATH="$TOOLCHAIN_BIN:$PATH"

cd "$ROOT_DIR"
if [ "$PROFILE" = "release" ]; then
  cargo build --release --target aarch64-linux-android -p axon-cli --bin axon
  BIN_SRC="$ROOT_DIR/target/aarch64-linux-android/release/axon"
else
  cargo build --target aarch64-linux-android -p axon-cli --bin axon
  BIN_SRC="$ROOT_DIR/target/aarch64-linux-android/debug/axon"
fi

mkdir -p "$OUT_DIR"
cp "$BIN_SRC" "$OUT_DIR/axon"
chmod 0755 "$OUT_DIR/axon"
echo "Built Termux/Android aarch64 binary: $OUT_DIR/axon"
ls -lh "$OUT_DIR/axon"
