#!/usr/bin/env bash
# Build & sign Nekobox-WhyNet Android APK (arm64-v8a + optional x86_64) using Go + NDK + Android SDK Build-Tools.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CORE_DIR="$ROOT_DIR/core"
ANDROID_DIR="$ROOT_DIR/android"
DIST_DIR="$ROOT_DIR/dist"
BUILD_DIR="$ROOT_DIR/build/apk"

SDK_ROOT="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}"
BUILD_TOOLS="${SDK_ROOT}/build-tools/35.0.0"
PLATFORM_JAR="${SDK_ROOT}/platforms/android-35/android.jar"
NDK_DIR="${ANDROID_NDK_HOME:-$(ls -d "${SDK_ROOT}"/ndk/* 2>/dev/null | sort -V | tail -n1)}"
NDK_BIN="${NDK_DIR}/toolchains/llvm/prebuilt/darwin-x86_64/bin"
[[ ! -d "$NDK_BIN" ]] && NDK_BIN="${NDK_DIR}/toolchains/llvm/prebuilt/darwin-arm64/bin"
[[ ! -d "$NDK_BIN" ]] && NDK_BIN="${NDK_DIR}/toolchains/llvm/prebuilt/linux-x86_64/bin"

VERSION="${VERSION:-1.7.0}"
ABIS="${ABIS:-arm64-v8a}" # Set ABIS="arm64-v8a x86_64" for universal arm64 + emulator APK

for req in "$BUILD_TOOLS/aapt2" "$BUILD_TOOLS/d8" "$BUILD_TOOLS/zipalign" "$BUILD_TOOLS/apksigner" "$PLATFORM_JAR"; do
  [[ -e "$req" ]] || { echo "[ERROR] Missing Android SDK component: $req" >&2; exit 1; }
done
[[ -d "$NDK_BIN" ]] || { echo "[ERROR] Missing Android NDK clang toolchain under $NDK_DIR" >&2; exit 1; }

rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"/{gen,classes,dex,res_compiled,apk_stage/assets,apk_stage/lib} "$DIST_DIR"

echo "=== 1. Building native libnekobox_core.so (WhyNet + sing-box + Xray + Mihomo) ==="
cd "$CORE_DIR"
SING_VER="$(go list -m -f '{{.Version}}' github.com/sagernet/sing-box)"
MIHOMO_VER="$(go list -m -f '{{.Version}}' github.com/metacubex/mihomo)"
TAGS="with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api,with_v2ray_api"
LDFLAGS="-s -w -checklinkname=0 -X nekobox-mac/internal/engine.AppVersion=${VERSION}-android-whynet -X github.com/sagernet/sing-box/constant.Version=${SING_VER} -X github.com/metacubex/mihomo/constant.Version=${MIHOMO_VER}"

for abi in $ABIS; do
  mkdir -p "$BUILD_DIR/apk_stage/lib/$abi"
  case "$abi" in
    arm64-v8a)
      CC_BIN="$NDK_BIN/aarch64-linux-android24-clang"
      GOARCH_VAL="arm64"
      ;;
    x86_64)
      CC_BIN="$NDK_BIN/x86_64-linux-android24-clang"
      GOARCH_VAL="amd64"
      ;;
    armeabi-v7a)
      CC_BIN="$NDK_BIN/armv7a-linux-androideabi24-clang"
      GOARCH_VAL="arm"
      ;;
    *)
      echo "[ERROR] Unsupported ABI: $abi" >&2
      exit 1
      ;;
  esac
  echo "  -> Compiling GOOS=android GOARCH=$GOARCH_VAL ($abi) via $(basename "$CC_BIN") ..."
  CGO_ENABLED=1 GOOS=android GOARCH="$GOARCH_VAL" CC="$CC_BIN" \
    go build -trimpath -tags "$TAGS" -ldflags "$LDFLAGS" \
    -o "$BUILD_DIR/apk_stage/lib/$abi/libnekobox_core.so" ./cmd/nekobox-core
  ls -lh "$BUILD_DIR/apk_stage/lib/$abi/libnekobox_core.so"
done

echo "=== 2. Preparing Android resources & launcher icon ==="
mkdir -p "$ANDROID_DIR/res/mipmap-xxxhdpi"
cp -f "$ROOT_DIR/assets/icon.png" "$ANDROID_DIR/res/mipmap-xxxhdpi/ic_launcher.png"
[[ -f "$ROOT_DIR/assets/yacd.zip" ]] && cp -f "$ROOT_DIR/assets/yacd.zip" "$BUILD_DIR/apk_stage/assets/yacd.zip"

"$BUILD_TOOLS/aapt2" compile --dir "$ANDROID_DIR/res" -o "$BUILD_DIR/res_compiled/resources.zip"
"$BUILD_TOOLS/aapt2" link \
  -I "$PLATFORM_JAR" \
  --manifest "$ANDROID_DIR/AndroidManifest.xml" \
  --java "$BUILD_DIR/gen" \
  -A "$BUILD_DIR/apk_stage/assets" \
  -o "$BUILD_DIR/base.apk" \
  "$BUILD_DIR/res_compiled/resources.zip"

echo "=== 3. Compiling Java sources & converting to DEX (d8) ==="
JAVA_FILES=()
while IFS= read -r f; do
  JAVA_FILES+=("$f")
done < <(find "$ANDROID_DIR/src" "$BUILD_DIR/gen" -name '*.java')

javac --release 11 -classpath "$PLATFORM_JAR" -d "$BUILD_DIR/classes" "${JAVA_FILES[@]}"
"$BUILD_TOOLS/d8" --min-api 24 --lib "$PLATFORM_JAR" --output "$BUILD_DIR/dex" $(find "$BUILD_DIR/classes" -name '*.class')

echo "=== 4. Assembling, aligning & signing APK ==="
cp "$BUILD_DIR/base.apk" "$BUILD_DIR/unaligned.apk"
cp "$BUILD_DIR/dex/classes.dex" "$BUILD_DIR/apk_stage/classes.dex"
(
  cd "$BUILD_DIR/apk_stage"
  zip -q -u "$BUILD_DIR/unaligned.apk" classes.dex
  # Compress lib/ since extractNativeLibs="true" extracts .so at install time (~60% smaller APK)
  zip -q -r -u "$BUILD_DIR/unaligned.apk" lib
)

KEYSTORE="$ROOT_DIR/build/nekobox-whynet-release.jks"
if [[ ! -f "$KEYSTORE" ]]; then
  keytool -genkeypair -v -keystore "$KEYSTORE" \
    -alias nekobox-whynet \
    -keyalg RSA -keysize 2048 -validity 10000 \
    -storepass whynet666 -keypass whynet666 \
    -dname "CN=Nekobox WhyNet, OU=whypuss, O=why666, L=Internet, C=US" >/dev/null 2>&1
fi

OUT_APK="$DIST_DIR/Nekobox-WhyNet-Android-v${VERSION}.apk"
rm -f "$OUT_APK" "$OUT_APK.idsig"
"$BUILD_TOOLS/zipalign" -f -p 4 "$BUILD_DIR/unaligned.apk" "$BUILD_DIR/aligned.apk"
"$BUILD_TOOLS/apksigner" sign \
  --ks "$KEYSTORE" \
  --ks-key-alias nekobox-whynet \
  --ks-pass pass:whynet666 \
  --key-pass pass:whynet666 \
  --out "$OUT_APK" \
  "$BUILD_DIR/aligned.apk"

echo "=== 5. Verifying signed APK ==="
"$BUILD_TOOLS/apksigner" verify --verbose "$OUT_APK"
"$BUILD_TOOLS/aapt2" dump badging "$OUT_APK" | head -n 12
ls -lh "$OUT_APK"
echo ""
echo "[SUCCESS] APK ready: $OUT_APK"
