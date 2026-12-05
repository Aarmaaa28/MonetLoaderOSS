# DialogGuard 1.0.0 (`libDialogGuard.so`)

DialogGuard is a standalone Android AML mod that protects SA-MP dialogs and monitors URLs used by MonetLoader scripts. It supports `armeabi-v7a` and `arm64-v8a`.

## Features

- Protects server input dialogs from untrusted Lua calls, with configurable dialog modes and block/redact actions.
- Detects `http://` and `https://` URLs found in scripts or inspected network requests, except URLs on `wearedevs.net` and `luaobfuscator.com` (including their subdomains). Detection is otherwise generic; there are no provider-specific URL rules.
- By default, queues automatic unloading for a detected script. For Lua detections, DialogGuard uses MonetLoader's `script.this.path` to identify the owner, resolves the exact live entry through `script.list()`, then calls `loaded:unload()` (queued by script ID). It never unloads itself or a different script. Automatic unloading can be turned off in `/dgd` settings.
- Optionally blocks outbound requests whose HTTP/HTTPS destination URL is detected.
- Scans Lua scripts at startup and reports findings without moving or deleting script files.
- Provides `/dgd`, a MonetLoader mimgui settings window for protection, automatic unload, URL blocking, and dialog handling.
- Does not decode or deobfuscate scripts.

## Install

1. Install `libDialogGuard.so` as an AML mod for the device ABI.
2. Copy `monetloader/DialogGuard.lua` from the combined `DialogGuard-all` artifact into the top-level MonetLoader scripts directory. MonetLoader must have `mimgui` installed.
3. Start the game and use `/dgd` in SA-MP to open settings.

The Lua companion is included in the CI artifact because MonetLoader loads scripts only from its scripts directory. Native code queues detections, and the companion submits MonetLoader's ID-based unload request; the script manager processes it after the Lua context returns.

## Files and settings

- Configuration: `<storage>/<loader>/security/DialogGuard.json` (or `<aml_config>/DialogGuard.json`). An existing lowercase `dialog_guard.json` is migrated on startup.
- Log: `<storage>/<loader>/logs/DialogGuard.log` (or `<aml_config>/DialogGuard.log`). An existing `DialogGuard.logs` is renamed on startup if the new file does not exist. Logs and chat alerts include the full detected URL, including path and query. Treat them as sensitive if URLs contain credentials or tokens. Alerts include the script basename when the runtime provides it; native request-layer detections may not identify a script.
- `automatically_unload_detected_scripts` defaults to `true`.
- `block_detected_urls` defaults to `true`.

A URL in a script may be legitimate. Except for the two domains listed above, every HTTP or HTTPS URL is treated as a detection. Review the script or turn off automatic unload in `/dgd` if that behavior is too broad.

## Build

Build target `DialogGuard` with Android NDK r26d or newer, `ANDROID_PLATFORM=android-21`, and `ANDROID_STL=c++_static`. The `DialogGuard-all` CI artifact includes the native libraries, `DialogGuard.lua`, and the optional C ABI header at `include/DialogGuardAPI.h` (API version 3; independent of the product version). The previous `dialog_guard_api.h` include name remains available as a compatibility wrapper.
