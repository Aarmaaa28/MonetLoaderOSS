# DialogGuard 1.0.0 (`libDialogGuard.so`)

DialogGuard is an Android AML mod for SA-MP. It protects sensitive server-dialog responses and scans Lua script source for suspicious dialog APIs and web addresses. It does **not** inspect or block live network requests or TLS traffic.

## Features

- Protect password, sensitive-input, or all server dialogs. Block cancels a response; Redact replaces its text before sending it.
- Watch Lua scripts as they load and scan script folders at startup. URL checks read script text only; they do not mean a request was made. URLs on `wearedevs.net` and `luaobfuscator.com`, including subdomains, are ignored.
- Flag scripts containing HTTP or HTTPS URLs, or scripts that combine dialog-related APIs with common web-request APIs. Source checks do not decode or deobfuscate scripts.
- Optionally unload flagged scripts. The MonetLoader companion matches each normalized path to a loaded script, skips itself, and calls `unload()` on the match.
- Choose whether protection pauses after the startup scan or keeps monitoring new scripts. Automatic unloading can be turned off for scripts you trust.
- Configure dialog protection, scanning, alerts, logs, and trusted scripts from `/dgd` with MonetLoader's optional `mimgui` package. Settings are also saved in `DialogGuard.json`.

## Install

1. Install `libDialogGuard.so` as an AML mod for your device's ABI.
2. Copy `monetloader/DialogGuard.lua` from the `DialogGuard-all` artifact into MonetLoader's top-level scripts directory, replacing any older copy. It uses Lua API version 6 from the matching `.so`.
3. Start the game. With `mimgui` installed, enter `/dgd` in SA-MP to open the settings window.

## UI integration

`/dgd` is a MonetLoader Lua companion that uses the loader's chat-command registry and `mimgui` renderer. MonetLoader's `mimgui` is a Lua binding to a renderer/context managed inside MonetLoader; it is not a documented C++ ImGui API for AML plugins. A fully native menu is technically possible with a separate Dear ImGui context plus a GTA RenderWare renderer and touch-input routing (demonstrated by [GTAImGuiTemplate](https://github.com/TecoReacviteGaming/GTAImGuiTemplate) and [gtasa-android-plugins-base](https://github.com/funtastic14/gtasa-android-plugins-base)), but it cannot simply link against MonetLoader's private mimgui context. The native plugin also needs a supported way to register `/dgd`; the standard command registry is Lua-owned. The companion forwards queued unload requests to MonetLoader's script objects, whose lifecycle the `.so` cannot safely control through the current public API. These integrations are not implemented or device-validated, so the release artifact still ships both `libDialogGuard.so` and `monetloader/DialogGuard.lua`. Keep the Lua companion until native render, command, and unload routes are implemented and tested.

## Files and settings

- Configuration is saved as `DialogGuard.json`; logs are written to `DialogGuard.log`. DialogGuard uses MonetLoader or MoonLoader's `security` and `logs` folders when available, with AML configuration or app-storage fallbacks. Existing `dialog_guard.json` and `DialogGuard.logs` files are migrated when the new files are absent.
- Script URLs in alerts and logs can include paths and query parameters. Treat those files as sensitive if a script contains credentials or tokens. DialogGuard does not capture URLs from live traffic.
- `scan_scripts_at_startup` and `auto_unload_flagged_scripts` default to `true`; `continue_monitoring` defaults to `false`. If startup scanning is on and continued monitoring is off, protection pauses after the scan while queued unloads are handled.
- Active-dialog matching uses AMLSAMP's decoded RPC listener. If it is unavailable, installed response hooks fail closed and treat outgoing dialog responses as protected. The native `RakClientInterface::RPC` hook also requires `cnetgame_ctor_pattern` and `rakclientinterface_netgame_offset` in MonetLoader's `monetloader/compat/profile.json`.
- `/dgd` groups dialog protection, script monitoring, alerts, and custom lists into tabs. Changes save as you make them; custom lists use their Save buttons.
- Older option names are migrated to the current settings. The old `block_detected_urls` option is discarded because DialogGuard no longer hooks or blocks network requests.

A web address in a script is not proof that the script is malicious or that it contacted that address. Review flagged scripts and turn off automatic unloading if the scan is too broad. DialogGuard does not block requests.

## Build

Build the `DialogGuard` target with CMake 3.21 or newer and Android NDK r26d. CI targets `android-21` and uses the static C++ runtime. `DialogGuard-all` contains native libraries for both ABIs, `DialogGuard.lua`, and the optional C ABI header `include/DialogGuardAPI.h` (API version 3). The lowercase `dialog_guard_api.h` name remains a compatibility wrapper.
