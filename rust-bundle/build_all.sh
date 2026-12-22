#!/bin/bash
# build_all.sh — 构建 rust-bundle（默认 rustls+H1 / 可选 impersonate BoringSSL+H2）
#
# 用法：
#   ./build_all.sh                 # 默认变体（不链接 BoringSSL/H2）
#   ./build_all.sh -i              # impersonate 变体（BoringSSL + HTTP/2）
#   ./build_all.sh -i -y           # 自动构建 iOS + Android
#   ./build_all.sh -i -c           # 先 cargo clean 再全量构建
#
# 说明：
#   - 不加 -c 时**不清理** target；Cargo 会按 feature 自动重编译，切换变体无需 clean。
#   - Android 的 impersonate 变体额外带 `btls/prefix-symbols`（避免与其他 BoringSSL
#     符号冲突）；Apple 平台**绝不能**带该 feature（btls-sys 在 Apple 上会链接失败）。
#   - 这里只构建产物；在包根目录使用 `yarn copy-clib-{mac,android,ios}` 同步至对应平台目录。

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

usage() {
  cat <<'EOF'
用法: ./build_all.sh [-i] [-c] [-y] [-h]

  -i, --impersonate  构建 impersonate 变体（BoringSSL + HTTP/2）
  -c, --clean        先执行 cargo clean（默认不清理）
  -y                 自动确认 iOS / Android 构建
  -h, --help         显示本帮助
EOF
}

IMPERSONATE=false
CLEAN=false
AUTO_CONFIRM=false

# 允许长选项（getopts 只认短选项）
ARGS=()
for arg in "$@"; do
  case "$arg" in
    --impersonate) ARGS+=(-i) ;;
    --clean)       ARGS+=(-c) ;;
    --help)        ARGS+=(-h) ;;
    *)             ARGS+=("$arg") ;;
  esac
done
set -- "${ARGS[@]}"

while getopts "yich" opt; do
  case $opt in
    y)
      AUTO_CONFIRM=true
      echo "🤖 Auto-confirm enabled (-y)"
      ;;
    i)
      IMPERSONATE=true
      ;;
    c)
      CLEAN=true
      ;;
    h)
      usage
      exit 0
      ;;
    \?)
      echo "Invalid option: -$OPTARG" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if $IMPERSONATE; then
  VARIANT="impersonate (BoringSSL + HTTP/2)"
  FEATURE_ARGS=(--features impersonate)
  ANDROID_FEATURE_ARGS=(--features "impersonate,btls/prefix-symbols")
else
  VARIANT="default (rustls + HTTP/1.1)"
  FEATURE_ARGS=()
  ANDROID_FEATURE_ARGS=()
fi

echo "🚀 Building RustCNet..."
echo "   变体: $VARIANT"
echo "   清理: $($CLEAN && echo yes || echo no)"

if $CLEAN; then
  echo "🧹 Cleaning previous builds..."
  cargo clean
fi

echo "🔧 Building host library and generating headers..."
cargo build --release "${FEATURE_ARGS[@]}"
echo "✅ Host library built: target/release/librust_c_net.a"
echo "✅ Headers generated: include/NetBindings.hpp"

# ---------------------------------------------------------------------------
# iOS
# ---------------------------------------------------------------------------
if [ "$AUTO_CONFIRM" = true ]; then
    REPLY="y"
else
    read -p "Do you want to build iOS libraries? (y/n): " -n 1 -r
    echo
fi
if [[ $REPLY =~ ^[Yy]$ ]]; then
    echo "📱 Building iOS libraries ($VARIANT)..."
    # BoringSSL/ring 的目标文件要求较新的 iOS 部署目标；默认 13.0，
    # 与 Framework 的 MinimumOSVersion 保持一致（否则会缺 ___chkstk_darwin）。
    export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-15.1}"
    export CMAKE_TOOLCHAIN_FILE_aarch64_apple_ios_macabi="$SCRIPT_DIR/.cargo/toolchain-arm64-macabi.cmake"
    export CMAKE_TOOLCHAIN_FILE_x86_64_apple_ios_macabi="$SCRIPT_DIR/.cargo/toolchain-x86_64-macabi.cmake"
    mkdir -p target/xcframework

    IOS_TARGETS=("x86_64-apple-ios" "aarch64-apple-ios-sim" "aarch64-apple-ios" "x86_64-apple-ios-macabi" "aarch64-apple-ios-macabi")

    for target in "${IOS_TARGETS[@]}"; do
        echo "  Building for $target..."
        # Apple 上不得带 btls/prefix-symbols（M0a 实测会 undefined symbol）
        cargo build --target "$target" --release "${FEATURE_ARGS[@]}"
    done

    echo "  Creating universal simulator dynamic library..."
    mkdir -p target/universal/ios-sim
    xcrun lipo -create \
        target/x86_64-apple-ios/release/librust_c_net.dylib \
        target/aarch64-apple-ios-sim/release/librust_c_net.dylib \
        -output target/universal/ios-sim/librust_c_net.dylib

    echo "  Preparing device dynamic library..."
    mkdir -p target/universal/ios-device
    cp target/aarch64-apple-ios/release/librust_c_net.dylib \
       target/universal/ios-device/librust_c_net.dylib

    echo "  Creating Mac Catalyst dynamic library..."
    mkdir -p target/universal/ios-macabi
    xcrun lipo -create \
        target/x86_64-apple-ios-macabi/release/librust_c_net.dylib \
        target/aarch64-apple-ios-macabi/release/librust_c_net.dylib \
        -output target/universal/ios-macabi/librust_c_net.dylib

    echo "  Setting install names..."
    install_name_tool -id @rpath/RustCNet.framework/RustCNet \
        target/universal/ios-sim/librust_c_net.dylib
    install_name_tool -id @rpath/RustCNet.framework/RustCNet \
        target/universal/ios-device/librust_c_net.dylib
    install_name_tool -id @rpath/RustCNet.framework/Versions/A/RustCNet \
        target/universal/ios-macabi/librust_c_net.dylib

    echo "  Creating Framework structure..."
    FRAMEWORK_SIM="target/universal/ios-sim/RustCNet.framework"
    FRAMEWORK_DEVICE="target/universal/ios-device/RustCNet.framework"
    FRAMEWORK_MACABI="target/universal/ios-macabi/RustCNet.framework"

    rm -rf "$FRAMEWORK_SIM" "$FRAMEWORK_DEVICE" "$FRAMEWORK_MACABI"

    mkdir -p "$FRAMEWORK_SIM/Headers"
    cp target/universal/ios-sim/librust_c_net.dylib "$FRAMEWORK_SIM/RustCNet"

    mkdir -p "$FRAMEWORK_DEVICE/Headers"
    cp target/universal/ios-device/librust_c_net.dylib "$FRAMEWORK_DEVICE/RustCNet"

    mkdir -p "$FRAMEWORK_MACABI/Versions/A/Headers"
    mkdir -p "$FRAMEWORK_MACABI/Versions/A/Resources"
    cp target/universal/ios-macabi/librust_c_net.dylib "$FRAMEWORK_MACABI/Versions/A/RustCNet"
    pushd "$FRAMEWORK_MACABI/Versions" > /dev/null
    ln -s "A" "Current"
    popd > /dev/null
    pushd "$FRAMEWORK_MACABI" > /dev/null
    ln -s "Versions/Current/Headers" "Headers"
    ln -s "Versions/Current/Resources" "Resources"
    ln -s "Versions/Current/RustCNet" "RustCNet"
    popd > /dev/null

    cat > "$FRAMEWORK_SIM/Info.plist" << 'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>RustCNet</string>
    <key>CFBundleIdentifier</key>
    <string>com.iwater.RustCNet</string>
    <key>CFBundleName</key>
    <string>RustCNet</string>
    <key>CFBundlePackageType</key>
    <string>FMWK</string>
    <key>CFBundleVersion</key>
    <string>1.0</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>MinimumOSVersion</key>
    <string>13.0</string>
</dict>
</plist>
PLIST
    cp "$FRAMEWORK_SIM/Info.plist" "$FRAMEWORK_DEVICE/Info.plist"
    cp "$FRAMEWORK_SIM/Info.plist" "$FRAMEWORK_MACABI/Versions/A/Resources/Info.plist"

    echo "  Creating XCFramework..."
    rm -rf target/xcframework/RustCNet.xcframework

    xcodebuild -create-xcframework \
        -framework "$FRAMEWORK_SIM" \
        -framework "$FRAMEWORK_DEVICE" \
        -framework "$FRAMEWORK_MACABI" \
        -output target/xcframework/RustCNet.xcframework

    echo "✅ iOS XCFramework: target/xcframework/RustCNet.xcframework"
fi

# ---------------------------------------------------------------------------
# Android
# ---------------------------------------------------------------------------
if [ "$AUTO_CONFIRM" = true ]; then
    REPLY="y"
else
    read -p "Do you want to build Android libraries? (y/n): " -n 1 -r
    echo
fi
if [[ $REPLY =~ ^[Yy]$ ]]; then
    echo "🤖 Building Android libraries ($VARIANT)..."

    if ! command -v cargo-ndk >/dev/null 2>&1; then
        echo "❌ cargo-ndk 未安装：cargo install cargo-ndk" >&2
        exit 1
    fi

    if [ -z "${ANDROID_NDK_HOME:-}" ]; then
        ANDROID_NDK_HOME="$HOME/Library/Android/sdk/ndk/27.1.12297006"
        if [ ! -d "$ANDROID_NDK_HOME" ]; then
            echo "⚠️ Android NDK check failed, assuming standard paths or caller env"
        fi
    fi
    # 必须 export：子进程（cargo ndk）才能读到
    export ANDROID_NDK_HOME

    ANDROID_TARGETS=(
        "aarch64-linux-android"
        "armv7-linux-androideabi"
        "i686-linux-android"
        "x86_64-linux-android"
    )

    for target in "${ANDROID_TARGETS[@]}"; do
        echo "  Building for $target..."
        RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384" \
            cargo ndk --target "$target" --platform 21 build --release \
            "${ANDROID_FEATURE_ARGS[@]}"
    done

    echo "✅ Android libraries: target/<abi>/release/librust_c_net.so"
fi

echo "🧪 Running Rust tests..."
cargo test "${FEATURE_ARGS[@]}" -- --test-threads=1 --nocapture

echo ""
echo "🎉 Build completed: $VARIANT"
