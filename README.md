# DialogGuard 1.0.0 (`libDialogGuard.so`)

DialogGuard is an Android AML mod for SA-MP. It protects server dialogs from untrusted MonetLoader Lua calls and checks HTTP and HTTPS URLs found in scripts or inspected network traffic. Builds are available for `armeabi-v7a` and `arm64-v8a`.

## Features

- Choose which server dialogs to protect: password dialogs, sensitive input dialogs, or all server dialogs. Protected responses can be blocked or redacted.
- Detect HTTP and HTTPS URLs in scripts and inspected network traffic. URLs on `wearedevs.net` and `luaobfuscator.com`, including their subdomains, are ignored.
- Optionally block requests to detected URLs.
- Automatically unload flagged scripts when enabled. The MonetLoader companion matches each normalized path to a loaded script, skips itself, and calls `unload()` on the match.
- Scan Lua scripts at startup without moving or deleting files.
- Open the settings window with `/dgd` when MonetLoader's optional `mimgui` package is installed. Without it, monitoring and automatic unload handling continue, but the settings UI is unavailable.
- Inspect script text as-is; DialogGuard does not decode or deobfuscate it.

## Install

1. Install `libDialogGuard.so` as an AML mod for your device's ABI.
2. Copy `monetloader/DialogGuard.lua` from the `DialogGuard-all` artifact into MonetLoader's top-level scripts directory.
3. Start the game. When `mimgui` is installed, enter `/dgd` in SA-MP to open the settings window.

## Files and settings

- Configuration is saved as `DialogGuard.json`, and logs are written to `DialogGuard.log`. DialogGuard uses MonetLoader or MoonLoader's `security` and `logs` folders when available, with AML configuration or app-storage fallbacks. Existing `dialog_guard.json` and `DialogGuard.logs` files are migrated when the new files are absent.
- Logs and chat alerts can include URL paths and query parameters; long log entries may be truncated. Treat them as sensitive if URLs could contain credentials or tokens. Some network-layer alerts may not identify a script.
- `automatically_unload_detected_scripts` and `block_detected_urls` both default to `true`.

A URL can be legitimate. Aside from the two excluded domains above, HTTP and HTTPS URLs can trigger an alert. Review the script or turn off automatic unloading in `/dgd` if that behavior is too broad.

## Build

Build the `DialogGuard` target with CMake 3.21 or newer and Android NDK r26d. The CI build targets `android-21` and uses the static C++ runtime. The `DialogGuard-all` artifact contains the native libraries for both ABIs, `DialogGuard.lua`, and the optional C ABI header `include/DialogGuardAPI.h` (API version 3). The lowercase `dialog_guard_api.h` name remains available as a compatibility wrapper.
