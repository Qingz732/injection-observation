#!/bin/sh
# 交叉编译三个工具到 AArch64 Android
#
# 需要 NDK（r25+ 均可）。设置 ANDROID_NDK 指向 NDK 根目录：
#   export ANDROID_NDK=$HOME/Android/Sdk/ndk/26.1.10909125
#
# 产物：build/trampoline_scan  build/mempat  build/clsprobe

set -e

: "${ANDROID_NDK:?请先设置 ANDROID_NDK}"

HOST_TAG=linux-x86_64
case "$(uname -s)" in
    Darwin) HOST_TAG=darwin-x86_64 ;;
    MINGW*|MSYS*|CYGWIN*) HOST_TAG=windows-x86_64 ;;
esac

CC="$ANDROID_NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin/clang"
API=29
TARGET=aarch64-linux-android$API

OUT=build
mkdir -p "$OUT"

for t in trampoline_scan mempat clsprobe; do
    echo "==> $t"
    "$CC" --target="$TARGET" -O2 -Wall -Wextra -o "$OUT/$t" "tools/$t.c"
done

echo
echo "完成。推送到设备："
echo "  adb push $OUT/trampoline_scan /data/local/tmp/"
echo "  adb shell chmod 755 /data/local/tmp/trampoline_scan"
echo
echo "用法见各文件头部注释，或 docs/ 下对应章节。"
