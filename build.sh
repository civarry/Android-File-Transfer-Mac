#!/bin/bash
set -e

EXEC_NAME="Swoop"
APP_DISPLAY_NAME="Swoop"
BUILD_DIR=".build"
RELEASE_DIR="$BUILD_DIR/release"
APP_BUNDLE="$RELEASE_DIR/$APP_DISPLAY_NAME.app"
LEGACY_APP_BUNDLE="$RELEASE_DIR/Android File Transfer.app"
LEGACY_EXEC_BUNDLE="$RELEASE_DIR/AndroidFileManager.app"
CONTENTS_DIR="$APP_BUNDLE/Contents"
MACOS_DIR="$CONTENTS_DIR/MacOS"
RESOURCES_DIR="$CONTENTS_DIR/Resources"
DMG_PATH="$RELEASE_DIR/Swoop.dmg"
DMG_STAGING="$BUILD_DIR/dmg-staging"

PLATFORM_TOOLS_URL="https://dl.google.com/android/repository/platform-tools-latest-darwin.zip"
SRC_RESOURCES_DIR="Sources/Swoop/Resources"
SWIFT_BUNDLE="$RELEASE_DIR/${EXEC_NAME}_${EXEC_NAME}.bundle"

echo "Starting build for $APP_DISPLAY_NAME..."

mkdir -p "$SRC_RESOURCES_DIR"

if [ ! -f "$SRC_RESOURCES_DIR/adb" ]; then
    echo "Downloading ADB for macOS..."
    curl -L -o platform-tools.zip "$PLATFORM_TOOLS_URL"
    echo "Extracting ADB..."
    unzip -j platform-tools.zip platform-tools/adb -d "$SRC_RESOURCES_DIR"
    rm platform-tools.zip
    chmod +x "$SRC_RESOURCES_DIR/adb"
    echo "ADB downloaded and bundled."
else
    echo "ADB already present in $SRC_RESOURCES_DIR. Skipping download."
fi

echo "Building Swift package (release)..."
swift build -c release

echo "Generating AppIcon.icns..."
swift scripts/generate_icon.swift "$BUILD_DIR/AppIcon.icns"

echo "Creating .app bundle structure..."
rm -rf "$APP_BUNDLE" "$LEGACY_APP_BUNDLE" "$LEGACY_EXEC_BUNDLE" "$RELEASE_DIR/Android-File-Transfer.dmg"
mkdir -p "$MACOS_DIR"
mkdir -p "$RESOURCES_DIR"

echo "Copying executable, AppIcon, and bundled ADB..."
cp "$RELEASE_DIR/$EXEC_NAME" "$MACOS_DIR/"
cp "$SRC_RESOURCES_DIR/adb" "$RESOURCES_DIR/adb"
chmod +x "$RESOURCES_DIR/adb"
cp "$BUILD_DIR/AppIcon.icns" "$RESOURCES_DIR/AppIcon.icns"

if [ -d "$SWIFT_BUNDLE" ]; then
    cp -R "$SWIFT_BUNDLE" "$RESOURCES_DIR/"
fi

echo "Generating Info.plist..."
cat > "$CONTENTS_DIR/Info.plist" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>$EXEC_NAME</string>
    <key>CFBundleIdentifier</key>
    <string>com.cjcarito.$EXEC_NAME</string>
    <key>CFBundleName</key>
    <string>$APP_DISPLAY_NAME</string>
    <key>CFBundleDisplayName</key>
    <string>$APP_DISPLAY_NAME</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>2.1</string>
    <key>CFBundleVersion</key>
    <string>3</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSLocalNetworkUsageDescription</key>
    <string>Swoop uses your local Wi-Fi network to pair with your Android phone wirelessly and transfer files without a USB cable.</string>
    <key>NSBonjourServices</key>
    <array>
        <string>_adb-tls-pairing._tcp</string>
        <string>_adb-tls-connect._tcp</string>
    </array>
</dict>
</plist>
EOF

echo "Ad-hoc signing .app bundle for macOS Firewall & Local Network persistence..."
codesign --force --deep --sign - "$APP_BUNDLE" >/dev/null 2>&1 || true

echo "Creating macOS installer DMG..."
rm -rf "$DMG_STAGING" "$DMG_PATH"
mkdir -p "$DMG_STAGING"
cp -R "$APP_BUNDLE" "$DMG_STAGING/"
ln -s /Applications "$DMG_STAGING/Applications"
hdiutil create \
    -volname "$APP_DISPLAY_NAME" \
    -srcfolder "$DMG_STAGING" \
    -ov \
    -format UDZO \
    "$DMG_PATH" >/dev/null
rm -rf "$DMG_STAGING"

echo "Build complete:"
echo "  App bundle: $APP_BUNDLE"
echo "  Installer:  $DMG_PATH"
echo "Launch with: open \"$APP_BUNDLE\""
