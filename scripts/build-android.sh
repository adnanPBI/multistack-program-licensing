#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
: "${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME to your installed NDK}"
root="$PWD"
for pair in 'arm64-v8a:aarch64-linux-android' 'armeabi-v7a:armv7-linux-androideabi' 'x86_64:x86_64-linux-android'; do
  abi="${pair%%:*}"; target="${pair#*:}"
  rustup target add "$target"
  cargo ndk -t "$abi" -p 23 -o "$root/dist/android/jniLibs" build --locked --release -p licensekit-ffi
  cmake -S bindings/kotlin -B "dist/android/build-$abi" \
    -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake" \
    -DANDROID_ABI="$abi" -DANDROID_PLATFORM=android-23 \
    -DLICENSEKIT_NATIVE_LIBRARY="$root/dist/android/jniLibs/$abi/liblicensekit.so" \
    -DCMAKE_BUILD_TYPE=Release
  cmake --build "dist/android/build-$abi" --config Release
  cp "dist/android/build-$abi/liblicensekit_jni.so" "dist/android/jniLibs/$abi/"
done
