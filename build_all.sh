#!/bin/bash
# build_all.sh

set -e

echo "🚀 Building React Native Rust Net Client..."

AUTO_CONFIRM=false
while getopts "y" opt; do
  case $opt in
    y)
      AUTO_CONFIRM=true
      echo "🤖 Auto-confirm enabled (-y)"
      ;;
    \?)
      echo "Invalid option: -$OPTARG" >&2
      exit 1
      ;;
  esac
done

echo "🧹 Cleaning previous builds..."
cargo clean

echo "🔧 Building Rust library and generating headers..."
cargo build --release

if [ $? -ne 0 ]; then
    echo "❌ Failed to build Rust library or generate headers"
    exit 1
fi

echo "✅ Rust library and headers (include/NetBindings.hpp) built successfully"

# iOS Build
if [ "$AUTO_CONFIRM" = true ]; then
    REPLY="y"
else
    read -p "Do you want to build iOS libraries? (y/n): " -n 1 -r
    echo
fi
if [[ $REPLY =~ ^[Yy]$ ]]; then
    echo "📱 Building iOS libraries..."
    mkdir -p target/xcframework
    
    IOS_TARGETS=("x86_64-apple-ios" "aarch64-apple-ios-sim" "aarch64-apple-ios")
    
    for target in "${IOS_TARGETS[@]}"; do
        echo "  Building for $target..."
        cargo build --target "$target" --release
        
        if [ $? -ne 0 ]; then
            echo "❌ Failed to build for $target"
            exit 1
        fi
    done
    
    # ===== 动态库构建 (Dynamic Framework) =====
    
    # 创建模拟器通用动态库
    echo "  Creating universal simulator dynamic library..."
    mkdir -p target/universal/ios-sim
    xcrun lipo -create \
        target/x86_64-apple-ios/release/librust_c_net.dylib \
        target/aarch64-apple-ios-sim/release/librust_c_net.dylib \
        -output target/universal/ios-sim/librust_c_net.dylib
    
    # 创建设备动态库目录
    echo "  Preparing device dynamic library..."
    mkdir -p target/universal/ios-device
    cp target/aarch64-apple-ios/release/librust_c_net.dylib \
       target/universal/ios-device/librust_c_net.dylib
       
    # 设置正确的 install_name
    echo "  Setting install names..."
    install_name_tool -id @rpath/RustCNet.framework/RustCNet \
        target/universal/ios-sim/librust_c_net.dylib
    install_name_tool -id @rpath/RustCNet.framework/RustCNet \
        target/universal/ios-device/librust_c_net.dylib
        
    # 创建 Framework 结构
    echo "  Creating Framework structure..."
    FRAMEWORK_SIM="target/universal/ios-sim/RustCNet.framework"
    FRAMEWORK_DEVICE="target/universal/ios-device/RustCNet.framework"
    
    # 清理旧的 Framework
    rm -rf "$FRAMEWORK_SIM" "$FRAMEWORK_DEVICE"
    
    # 创建模拟器 Framework
    mkdir -p "$FRAMEWORK_SIM/Headers"
    cp target/universal/ios-sim/librust_c_net.dylib "$FRAMEWORK_SIM/RustCNet"
    # cp include/*.h "$FRAMEWORK_SIM/Headers/" # Headers might be generated or manual
    
    # 创建设备 Framework
    mkdir -p "$FRAMEWORK_DEVICE/Headers"
    cp target/universal/ios-device/librust_c_net.dylib "$FRAMEWORK_DEVICE/RustCNet"
    # cp include/*.h "$FRAMEWORK_DEVICE/Headers/"
    
    # 创建 Info.plist for Frameworks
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
    
    # 生成 XCFramework
    echo "  Creating XCFramework..."
    rm -rf target/xcframework/RustCNet.xcframework
    
    xcodebuild -create-xcframework \
        -framework "$FRAMEWORK_SIM" \
        -framework "$FRAMEWORK_DEVICE" \
        -output target/xcframework/RustCNet.xcframework
    
    if [ $? -eq 0 ]; then
        echo "✅ iOS XCFramework built successfully!"
    else
        echo "❌ Failed to create XCFramework"
        exit 1
    fi
fi

# Android Build
if [ "$AUTO_CONFIRM" = true ]; then
    REPLY="y"
else
    read -p "Do you want to build Android libraries? (y/n): " -n 1 -r
    echo
fi
if [[ $REPLY =~ ^[Yy]$ ]]; then
    echo "🤖 Building Android libraries..."
    
    if [ -z "$ANDROID_NDK_HOME" ]; then
        ANDROID_NDK_HOME="$HOME/Library/Android/sdk/ndk/27.1.12297006"
        if [ ! -d "$ANDROID_NDK_HOME" ]; then
            # Try to guess or warn
            echo "⚠️ Android NDK check failed, assuming standard paths or caller env"
        fi
    fi
    
    ANDROID_TARGETS=(
        "aarch64-linux-android"
        "armv7-linux-androideabi" 
        "i686-linux-android"
        "x86_64-linux-android"
    )
    
    for target in "${ANDROID_TARGETS[@]}"; do
        echo "  Building for $target..."
        RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384" cargo ndk --target "$target" --platform 21 build --release
        
        if [ $? -ne 0 ]; then
            echo "❌ Failed to build for $target"
            exit 1
        fi
    done
    
    echo "✅ Android libraries built successfully!"
fi

echo ""
echo "🎉 Build completed for RustCNet!"
