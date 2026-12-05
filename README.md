# DialogGuard (`libdialogguard.so`)

Standalone universal Android SA-MP / Lua anti-stealer & webhook interceptor library (`armeabi-v7a` and `arm64-v8a`, 16 KB page-size aligned).

## Features
- **Universal Loading**: Works as an AML mod (`__GetModInfo` / `OnModLoad`), JNI library (`JNI_OnLoad`), `dlopen()` / `LD_PRELOAD` / `DT_NEEDED` plugin with zero hard runtime dependencies (`liblog.so`, `libdl.so`, `libc.so`, `libm.so` only).
- **Dialog Anti-Stealer**: Protects SA-MP server password/sensitive dialogs (`RPC 61` / `RPC 62`) from untrusted Lua scripts (`onSendRpc`, `sampHasDialogRespond`, `sampSetDialogClientside`), with fail-closed fallback and `block` / `redact` modes.
- **Deep Static + Bytecode + Deobfuscation Scanner**:
  - Parses LuaJIT bytecode (`\x1bLJ`) `kgc` / `ktab` constant tables and PUC Lua bytecode strings.
  - Multi-pass deobfuscator folding Lua string escapes (`\xHH`, `\DDD`), `..` string concatenation, `string.char(...)`, byte arrays (`table.concat`), `string.reverse(...)`, hex strings, Base64 payloads, and single-byte XOR payloads.
  - Extracts Discord webhooks (`discord.com/api/webhooks/...`, `discordapp.com`, `ptb`/`canary`), Telegram Bot API URLs (`api.telegram.org/bot.../sendMessage`), and raw pastebin/exfiltration endpoints.
- **Runtime Dynamic Stage & Network Interception**:
  - Hooks LuaJIT `lua_loadx` / `lua_load` (plus `luaL_loadbufferx` / `luaL_loadfilex`) to inspect dynamically decrypted `loadstring()` stages and `effil` worker states.
  - Wraps Lua `require()` HTTP clients (`requests`, `socket.http`, `ssl.https`, `http.request`).
  - Hooks native TLS (`SSL_write`, `SSL_ctrl`, `SSL_set_tlsext_host_name`), `send`/`sendto`, and `getaddrinfo` to capture and optionally block webhook exfiltration even from heavily obfuscated scripts (Luraph, MoonSec, IronBrew, custom XOR/AES).
- **Logs & Config**:
  - Config: `<storage>/<loader>/security/dialog_guard.json` (or `<aml_config>/dialog_guard.json`)
  - Security log: `dialog_guard.log`
  - Extracted/blocked webhooks log: `captured_webhooks.log`

## Build
1. Configure with Android NDK (`r26d+`, `ANDROID_ABI=armeabi-v7a` or `arm64-v8a`, `ANDROID_PLATFORM=android-21`, `ANDROID_STL=c++_static`).
2. Build target `dialogguard` (`libdialogguard.so`).
3. Optional C ABI header for launchers: `cpp/security/standalone/dialog_guard_api.h`.
