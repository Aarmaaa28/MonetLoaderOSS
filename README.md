# DialogGuard 1.0.0 (`libDialogGuard.so`)

DialogGuard is an Android AML mod for SA-MP. It protects server-dialog responses and checks Lua script source for suspicious dialog APIs and web addresses. It scans script text only; it does not inspect or block live network requests or TLS traffic.

## Features

- Protect password dialogs, sensitive input dialogs, or all server dialogs. **Block** stops a response from being sent; **Redact** sends it with the input text replaced by `[REDACTED]`.
- Scan Lua scripts as they load and, optionally, scan script folders at startup. A URL found in a script is only a text match; it does not show that a request was made. `wearedevs.net` and `luaobfuscator.com`, including their subdomains, are ignored.
- Flag scripts containing HTTP or HTTPS URLs, or scripts that use both dialog-related and common web-request APIs. Checks use the source as written; DialogGuard does not decode or deobfuscate scripts.
- Optionally unload flagged scripts. The Lua companion matches normalized paths to loaded MonetLoader scripts, skips itself, and calls `unload()` on the matching script.
- Choose whether protection pauses after the startup scan or continues monitoring scripts loaded later. Automatic unloading can be turned off so you can review flagged scripts first.
- Configure dialog protection, scanning, alerts, logs, and trusted scripts with `/dgd` when MonetLoader's optional `mimgui` package is installed. Settings are also saved to `DialogGuard.json`.

## Install

1. Install `libDialogGuard.so` as an AML mod for your device's ABI.
2. Copy `monetloader/DialogGuard.lua` from the `DialogGuard-all` artifact into MonetLoader's top-level scripts directory, replacing any older copy. The script uses Lua API version 6 from the matching `.so`.
3. Start the game. With `mimgui` installed, enter `/dgd` in SA-MP to open the settings window.

## UI integration

The `/dgd` window is implemented in Lua and uses MonetLoader's chat-command registry and `mimgui` renderer. MonetLoader does not expose its private ImGui context or command registry to AML plugins through the public API. Script unloading also relies on MonetLoader's Lua script objects.

A native-only UI would need its own renderer and touch-input handling, as well as native command registration and a safe way to unload Lua scripts. Those integrations are not implemented or device-tested, so the release includes both `libDialogGuard.so` and `monetloader/DialogGuard.lua`.

## Files and settings

- Configuration is saved to `DialogGuard.json`, and logs are written to `DialogGuard.log`. DialogGuard uses MonetLoader or MoonLoader's `security` and `logs` folders when available, with AML configuration or app-storage fallbacks. Existing `dialog_guard.json` and `DialogGuard.logs` files are migrated if the new files are not present.
- SA-MP chat messages and logs can include full script URLs, including paths and query parameters. Treat them as sensitive if a script contains credentials or tokens. DialogGuard does not capture URLs from live traffic.
- By default, startup scanning and automatic unloading are enabled, while continued monitoring is off. With startup scanning enabled, protection pauses after the scan unless `continue_monitoring` is turned on. Queued unload requests are still allowed to finish.
- Active-dialog matching uses AMLSAMP's decoded RPC listener. If that listener is unavailable, installed response hooks treat outgoing dialog responses as protected. The native `RakClientInterface::RPC` hook also requires `cnetgame_ctor_pattern` and `rakclientinterface_netgame_offset` in MonetLoader's `monetloader/compat/profile.json`.
- `/dgd` groups dialog protection, script monitoring, alerts, and custom lists into tabs. Settings save as you change them; save each custom list after editing it.
- Older option names are migrated to the current settings. The obsolete `block_detected_urls` option is discarded because DialogGuard no longer hooks or blocks network requests.

A URL found in a script is not proof that the script is malicious or contacted the site. Review flagged scripts; if the scan is too broad, turn off automatic unloading in `/dgd`.

## Build

Build the `DialogGuard` target with CMake 3.21 or newer and Android NDK r26d. CI targets `android-21` and uses the static C++ runtime. The `DialogGuard-all` artifact contains native libraries for both ABIs, `DialogGuard.lua`, and the optional C ABI header `include/DialogGuardAPI.h` (API version 3). The lowercase `dialog_guard_api.h` name remains available as a compatibility wrapper.
