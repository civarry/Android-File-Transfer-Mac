# Android File Transfer for Mac

A native macOS app for moving photos, videos, documents, and folders between your Android phone and your Mac over USB or Wi-Fi (with QR code pairing).

No cloud uploads, no Python setup, no Homebrew ADB install, and no developer jargon. ADB is bundled directly inside the app.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/camera-grid-dark.png">
  <img src="docs/screenshots/camera-grid-light.png" alt="Android File Transfer for Mac showing Camera and Photos grid view" width="100%">
</picture>

## What Changed in v2 (For Existing Users)

This project was originally a Python/PyQt6 script (`android_file_manager_pyqt6.py`) that required installing Homebrew, `android-platform-tools`, and Python dependencies in Terminal.

v2 replaces that script with a **native macOS SwiftUI app** that bundles Google's official `adb` binary inside the `.app`:

- **No Terminal or Homebrew needed**: Download the `.dmg`, drag to Applications, and plug in your phone.
- **Friendly phone folders**: Opens directly to Camera & Photos instead of raw Android root paths or Unix permissions.
- **Real photo thumbnails and in-app preview**: Browse photos in a Grid or List, press Spacebar to preview photos, videos, audio, and PDFs, and save straight to your Mac.
- **Safety prompts**: Every delete, folder erase, phone file overwrite, and APK install asks for confirmation first.

Looking for the older Python/PyQt6 version? It is preserved in git history under the `v1-pyqt6` tag:

```bash
git checkout v1-pyqt6
```

## Install on Mac (Recommended)

1. Download **Android-File-Transfer.dmg** from the [Releases page](https://github.com/civarry/Android-File-Transfer-Mac/releases/latest).
2. Open the `.dmg` and drag **Android File Transfer.app** into your **Applications** folder.
3. Open **Android File Transfer** and plug in your Android phone with a USB data cable.

### First Launch on macOS

Because this free open-source app is not Apple-notarized yet, macOS may show a security prompt the first time you open it:

1. Open **Applications**, **right-click** (or Control-click) **Android File Transfer**, and choose **Open**.
2. If macOS still blocks it (on macOS Sequoia), open **System Settings > Privacy & Security**, scroll down, and click **Open Anyway**.

<details>
<summary>Optional Terminal fallback (if macOS reports the downloaded app is damaged)</summary>

```bash
xattr -cr "/Applications/Android File Transfer.app"
```

</details>

## One-Time Android Phone Setup

Android requires turning on USB Debugging once so your Mac can browse your phone over USB:

1. Open **Settings** on your phone and tap **About Phone**.
2. Tap **Build Number** 7 times until your phone says Developer Options is turned on.
3. Open **Settings > System > Developer Options** and turn on **USB Debugging**.
4. Plug your phone into your Mac with a data-capable USB cable, unlock your phone, and tap **Allow** on the prompt (check "Always allow from this computer" so you only tap it once).

The app walks you through this automatically if your phone is unplugged or waiting for permission:

<img src="docs/screenshots/connect-helper-light.png" alt="Guided connection helper prompting the user to tap Allow on their Android phone" width="760">

## No USB Cable? Connect Wirelessly with a QR Code

Open the app without plugging in a cable (or click **Wi-Fi QR & Drop** in the sidebar anytime) and choose between two built-in wireless modes:

- **Camera QR (Zero Phone Setup, Default Wireless Mode)**: Point your phone's normal Camera or QR scanner at the QR code to open a private transfer page on your home Wi-Fi. Defaults to **One Phone** mode (locks the session to the first phone that scans) with a one-click **Group** toggle when sharing to multiple phones at once, hides the one-time token from the browser address bar using an `HttpOnly` session cookie, auto-expires after inactivity (5 minutes waiting, 10 minutes idle), and includes an **End Session** button to revoke access immediately. Nothing leaves your local Wi-Fi network.
- **Wireless ADB (Full App Wirelessly, Android 11+)**: Open **Settings > Developer Options > Wireless Debugging > Pair device with QR code** on your phone (do not use the normal Camera app for this QR) and scan the code shown on your Mac. The app discovers your phone over local Wi-Fi, pairs automatically, and gives you the full folder browser, photo thumbnails, preview, and auto-reconnect on future visits (plus a 6-digit pairing code option).

<img src="docs/screenshots/wifi-qr-dark.png" alt="Wireless QR pairing screen for connecting Android over Wi-Fi without a USB cable" width="760">

## Features

- **Real Photo Thumbnails + Grid and List Views**: `Camera & Photos` and `Pictures & Screenshots` open in a visual Grid view with fast USB thumbnails. `Downloads`, `Documents`, `Videos & Movies`, `Music & Audio`, and `All Phone Storage` open in a clean List view, and you can switch views anytime.
- **Instant In-App Preview**: Click **Preview**, double-click a file, or press **Spacebar** to view full-resolution photos (with zoom), videos, audio, PDFs, and documents without leaving the app. Step through files with Left and Right arrow keys, open in Preview or QuickTime, or click **Save to Mac**.
- **One-Click Save & Multi-Select**: Click **Save to Mac** on any file to save straight into `~/Downloads` (automatically numbering duplicates so nothing on your Mac is overwritten), or select multiple items using checkboxes, **Cmd+A**, or **Select All** in the bottom bar and save to Downloads or any chosen folder with a **Show in Finder** button.
- **Send to Phone & Drag-and-Drop**: Drag files or folders from Finder anywhere into the window, or click **Send to Phone**. If a file with the same name already exists in that phone folder, you can choose **Keep Both** or **Replace on Phone**.
- **Delete Confirmations & Storage Guardrails**: Deleting files or folders always asks for confirmation (with stronger warnings on main Android folders like `DCIM` or `Download` and a hard block against deleting storage roots).
- **Apps & APK Tools**: Tucked cleanly in the sidebar footer for power users who want to search user-installed apps, install an `.apk` from their Mac (with confirmation), or export an installed app's APK (including split APKs).
- **Light and Dark Mode**: Follows your macOS appearance automatically.

<img src="docs/screenshots/preview-modal-dark.png" alt="In-app full photo preview modal with zoom and Save to Mac button" width="760">

## Keyboard Shortcuts

- `Spacebar`: Preview the selected file (press `Spacebar` or `Escape` to close)
- `Left` / `Right Arrow`: Step through files inside Preview
- `Cmd+A`: Select all items in the current folder
- `Cmd+Shift+D` or `Escape`: Clear selection
- `Cmd+U`: Send files or folders to your phone
- `Cmd+Shift+N`: Create a new folder
- `Cmd+R`: Refresh the current folder
- `Cmd+Shift+.`: Show or hide hidden files (dotfiles)
- `Cmd+Shift+G`: Go to a custom Android storage path
- `Cmd+Shift+W`: Connect over Wi-Fi (QR)
- `Cmd+Shift+K`: Open Quick Wi-Fi Drop (Camera QR)
- `Cmd+Shift+A`: Open Apps & APK Tools

## Build from Source

Requires macOS 13.0+ and Xcode Command Line Tools (`xcode-select --install`).

```bash
git clone https://github.com/civarry/Android-File-Transfer-Mac.git
cd Android-File-Transfer-Mac
./build.sh
```

`./build.sh` downloads Google's official macOS `adb` binary (if not already present), compiles the SwiftUI app in release mode, generates `AppIcon.icns`, and creates:

- `.build/release/Android File Transfer.app` (self-contained Mac app with `adb` bundled inside)
- `.build/release/Android-File-Transfer.dmg` (drag-to-Applications installer)

Launch directly with:

```bash
open ".build/release/Android File Transfer.app"
```

## Troubleshooting

- **Phone plugged in, but not showing up**: Make sure USB Debugging is turned on in Developer Options and try a different USB cable (some charging cables do not carry data). Unlock your phone screen and tap **Allow** if prompted.
- **Mac says the app cannot be verified**: Right-click `Android File Transfer.app` in Applications and click **Open**, or allow it in **System Settings > Privacy & Security**.
- **Want to browse system or hidden folders**: Press `Cmd+Shift+.` to show dotfiles, or `Cmd+Shift+G` to jump to any Android path.

## Project Structure

```text
Android-File-Transfer-Mac/
├── Package.swift
├── build.sh
├── README.md
├── docs/screenshots/
├── scripts/
│   └── generate_icon.swift
└── Sources/AndroidFileManager/
    ├── App.swift
    ├── Core/
    │   ├── ADBManager.swift
    │   ├── DeviceModels.swift
    │   ├── LocalDropServer.swift
    │   ├── QRCodeGenerator.swift
    │   ├── ThumbnailLoader.swift
    │   └── WirelessPairingManager.swift
    ├── UI/
    │   ├── AppManagerView.swift
    │   ├── ConnectionHelperView.swift
    │   ├── FileBrowserView.swift
    │   ├── FilePreviewModal.swift
    │   ├── MainView.swift
    │   ├── SidebarView.swift
    │   └── ThemeTokens.swift
    └── Resources/
        └── adb              # Auto-downloaded by build.sh (gitignored)
```

## License

MIT License.
