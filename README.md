# DialogGuard

Author: **Aarmaaa28**  
Target: `libdialogguard.so` (`armeabi-v7a` / `arm64-v8a`, 16 KB page-aligned on arm64)

DialogGuard is an Android SA-MP anti-stealer mod for MonetLoader and MoonLoader-style environments. It protects server login/password dialogs from untrusted Lua scripts, scans scripts and LuaJIT bytecode for hidden webhooks, and catches exfiltration attempts at the Lua and native network layers.

## What it does

- **Loads anywhere**: Exports AML hooks (`__GetModInfo`, `OnModPreLoad`, `OnModLoad`, `OnAllModsLoaded`, `OnModUnload`), `JNI_OnLoad`, a constructor fallback, and `DialogGuard_GetAPI` (`cpp/security/standalone/dialog_guard_api.h`). Only links against `liblog`, `libdl`, `libc`, and `libm` (LibreSSL crypto is linked statically for SHA-256).
- **Server dialog protection**: Tracks `RPC 61` (`ShowDialog`) and `RPC 62` (`DialogResponse`) via `AMLSAMP` or `ReceiveIgnoreRPC` / `RakClientInterface::RPC`. When a password or sensitive dialog is active, untrusted scripts are blocked or redacted when calling `onSendRpc`, `sampHasDialogRespond`, `sampSetDialogClientside`, or `sampGetCurrentDialogEditboxText`.
- **Static & bytecode inspection**: Scans `.lua` and `.luac` files (excluding `/lib/` library folders) on disk and during `lua_loadx` / `lua_load` / `luaL_loadbuffer*` / `luaL_loadfilex`. Parses LuaJIT `\x1bLJ` `kgc`/`ktab` constant tables, folds Lua string escapes and concatenations, evaluates byte arrays, decodes Base64/hex/reversed strings and single-byte XOR blobs, and flags obfuscators (MoonSec, Luraph, IronBrew, Hercules, Prometheus/WeAreDevs).
- **Auto-unload & SA-MP chat alerts**: When `unload_suspicious_scripts` is enabled (default), flagged scripts are unloaded via `thisScript():unload()` (including parent scripts when an `effil` worker thread triggers a detection). Detections, blocked dialog reads, blocked webhooks, and script unloads automatically send alerts to SA-MP chat (`notify_in_chat`) via `sendSampMessage` (`sampAddChatMessage` / `RPC_ScrClientMessage`), as well as Android toasts (`notify_toast`).
- **Network & webhook interception**: Wraps Lua HTTP/socket clients (`requests`, `socket.http`, `ssl.https`, `copas`, `asyncHttpRequest`, `downloadUrlToFile`, plus `socket.tcp`/`ssl.wrap` registry metatables) and hooks `SSL_write` / `SSL_ctrl` / `SSL_set_tlsext_host_name`, `send` / `sendto`, and `libcurl` (`curl_easy_setopt` / `curl_easy_perform`) to log and optionally block Discord, Telegram, Slack, Teams, or relay webhooks.

## Files on device

- Config: `<storage>/<loader>/security/dialog_guard.json` (or `<aml_config>/dialog_guard.json`)
- General log: `dialog_guard.log`
- Webhook log: `dialog_guard_webhooks.log`

## Building

Configure with Android NDK (`r26d+`):

```bash
cmake -S . -B build -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI=arm64-v8a \
  -DANDROID_PLATFORM=android-21 \
  -DANDROID_STL=c++_static \
  -DCMAKE_BUILD_TYPE=Release
cmake --build build --target dialogguard --parallel
```
