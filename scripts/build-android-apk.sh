#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
ANDROID_APP_DIR="$ROOT_DIR/apps/android"
SDK_DIR="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
NDK_DIR="${ANDROID_NDK_HOME:-}"

if [ -z "$NDK_DIR" ] && [ -d "$SDK_DIR/ndk" ]; then
  NDK_DIR="$(find "$SDK_DIR/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
fi

if [ -z "$NDK_DIR" ] || [ ! -d "$NDK_DIR" ]; then
  echo "ERROR: Android NDK not found. Set ANDROID_NDK_HOME or install NDK under $SDK_DIR/ndk." >&2
  exit 1
fi

export ANDROID_HOME="$SDK_DIR"
export ANDROID_SDK_ROOT="$SDK_DIR"
export ANDROID_NDK_HOME="$NDK_DIR"
export ANDROID_NDK_ROOT="$NDK_DIR"

GRADLE_BIN="${GRADLE_BIN:-}"
if [ -z "$GRADLE_BIN" ]; then
  if [ -x "$HOME/Android/tools/gradle-8.11.1/bin/gradle" ]; then
    GRADLE_BIN="$HOME/Android/tools/gradle-8.11.1/bin/gradle"
  elif command -v gradle >/dev/null 2>&1; then
    GRADLE_BIN="$(command -v gradle)"
  else
    echo "ERROR: gradle binary not found. Set GRADLE_BIN or install Gradle 8.11.1." >&2
    exit 1
  fi
fi

JNI_LIBS_DIR="$ANDROID_APP_DIR/app/src/main/jniLibs"
API_LEVEL="${AXON_ANDROID_API:-26}"
BUILD_PROFILE="${AXON_BUILD_PROFILE:-release}"
ABIS="${AXON_ANDROID_ABIS:-arm64-v8a}"

mkdir -p "$JNI_LIBS_DIR"
cd "$ROOT_DIR"

NDK_ARGS=(-o "$JNI_LIBS_DIR" -P "$API_LEVEL")
for abi in $ABIS; do
  NDK_ARGS+=(-t "$abi")
done

if [ "$BUILD_PROFILE" = "release" ]; then
  cargo ndk "${NDK_ARGS[@]}" build --release -p axon-android-jni
else
  cargo ndk "${NDK_ARGS[@]}" build -p axon-android-jni
fi

find "$JNI_LIBS_DIR" -name 'libaxon.so' -delete

printf 'sdk.dir=%s\n' "$SDK_DIR" > "$ANDROID_APP_DIR/local.properties"

cd "$ANDROID_APP_DIR"
"$GRADLE_BIN" testDebugUnitTest assembleDebug

APK_PATH="$ANDROID_APP_DIR/app/build/outputs/apk/debug/app-debug.apk"
echo "Built Android APK: $APK_PATH"
ls -lh "$APK_PATH"
