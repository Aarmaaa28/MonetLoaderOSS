# DialogGuard (`libdialogguard.so`)

DialogGuard is a standalone Android AML mod that protects SA-MP dialogs and monitors URLs used by MonetLoader scripts. It supports `armeabi-v7a` and `arm64-v8a`.

## Features

- Protects server input dialogs from untrusted Lua calls, with configurable dialog modes and block/redact actions.
- Detects any `http://` or `https://` URL found in a script or in an inspected network request. Detection is generic; there are no provider-specific URL rules.
- By default, queues automatic unloading for a detected script. The companion unloads only an exact matching, currently loaded script under MonetLoader's scripts directory; it never unloads itself or a different script. Automatic unloading can be turned off in `/dgd` settings.
- Optionally blocks outbound requests whose HTTP/HTTPS destination URL is detected.
- Scans Lua scripts at startup and reports findings without moving or deleting script files.
- Provides `/dgd`, a MonetLoader mimgui settings window for protection, automatic unload, URL blocking, and dialog handling.
- Does not decode or deobfuscate scripts.

## Install

1. Install `libdialogguard.so` as an AML mod for the device ABI.
2. Copy `monetloader/DialogGuard.lua` from the combined `dialogguard-all` artifact into the top-level MonetLoader scripts directory. MonetLoader must have `mimgui` installed.
3. Start the game and use `/dgd` in SA-MP to open settings.

The Lua companion is included in the CI artifact because MonetLoader loads scripts only from its scripts directory. The native mod provides the settings bridge and queues unload requests; the companion uses MonetLoader's script manager to unload the matching script.

## Files and settings

- Configuration: `<storage>/<loader>/security/DialogGuard.json` (or `<aml_config>/DialogGuard.json`). An existing lowercase `dialog_guard.json` is migrated on startup.
- Log: `<storage>/<loader>/logs/DialogGuard.logs` (or `<aml_config>/DialogGuard.logs`). Logs and chat alerts include the full detected URL, including path and query. Treat them as sensitive if URLs contain credentials or tokens. Alerts include the script basename when the runtime provides it; native request-layer detections may not identify a script.
- `automatically_unload_detected_scripts` defaults to `true`.
- `block_detected_urls` defaults to `true`.

A URL in a script may be legitimate, but this configuration treats every HTTP or HTTPS URL as a detection, as requested. Review the script or turn off automatic unload in `/dgd` if that behavior is too broad.

## Build

Build target `dialogguard` with Android NDK r26d or newer, `ANDROID_PLATFORM=android-21`, and `ANDROID_STL=c++_static`. The GitHub Actions artifact includes the native libraries, `DialogGuard.lua`, and the optional C ABI header at `include/dialog_guard_api.h` (API version 3).
