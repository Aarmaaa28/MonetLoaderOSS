#include "dialog_guard_hooks.h"
#include "dialog_guard_core.h"

#include "hook/monethook.h"
#include "lua.h"
#include "raknet/BitStream.h"
#include "raknet/RakClientInterface.h"
#include "raknet/RakNetTypes.h"
#include "raknet/StringCompressor.h"
#include "rapidjson/document.h"
#include "rapidjson/istreamwrapper.h"

#include <atomic>
#include <chrono>
#include <cstring>
#include <dlfcn.h>
#include <fstream>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

bool hook_ok(monethook::detail::hook_result r)
{
  return r == monethook::detail::hook_result::success || r == monethook::detail::hook_result::already_hooked;
}

std::atomic<bool> g_stop_requested { false };
std::atomic<bool> g_luajit_hooked { false };
std::atomic<bool> g_samp_hooked { false };
std::atomic<bool> g_deferred_builtin { false };
std::thread g_watcher_thread;
std::mutex g_watcher_mutex;

// ------ Dynamic LuaJIT C API table (zero DT_NEEDED dependency) ------
struct lua_api_table {
  int (*loadbufferx)(lua_State* L, const char* buff, size_t sz, const char* name, const char* mode) = nullptr;
  int (*loadbuffer)(lua_State* L, const char* buff, size_t sz, const char* name) = nullptr;
  int (*loadfilex)(lua_State* L, const char* filename, const char* mode) = nullptr;
  void (*close)(lua_State* L) = nullptr;

  int (*gettop)(lua_State* L) = nullptr;
  void (*settop)(lua_State* L, int idx) = nullptr;
  int (*type)(lua_State* L, int idx) = nullptr;
  const char* (*tolstring)(lua_State* L, int idx, size_t* len) = nullptr;
  lua_Integer (*tointeger)(lua_State* L, int idx) = nullptr;
  int (*toboolean)(lua_State* L, int idx) = nullptr;

  void (*pushnil)(lua_State* L) = nullptr;
  void (*pushboolean)(lua_State* L, int b) = nullptr;
  void (*pushinteger)(lua_State* L, lua_Integer n) = nullptr;
  void (*pushlstring)(lua_State* L, const char* s, size_t l) = nullptr;
  void (*pushstring)(lua_State* L, const char* s) = nullptr;
  void (*pushvalue)(lua_State* L, int idx) = nullptr;
  void (*pushcclosure)(lua_State* L, lua_CFunction fn, int n) = nullptr;

  void (*getfield)(lua_State* L, int idx, const char* k) = nullptr;
  void (*setfield)(lua_State* L, int idx, const char* k) = nullptr;
  void (*rawset)(lua_State* L, int idx) = nullptr;
  void (*createtable)(lua_State* L, int narr, int nrec) = nullptr;
  int (*getmetatable)(lua_State* L, int objindex) = nullptr;
  int (*setmetatable)(lua_State* L, int objindex) = nullptr;
  int (*pcall)(lua_State* L, int nargs, int nresults, int errfunc) = nullptr;
};

lua_api_table g_lua {};
std::mutex g_states_mutex;
std::unordered_map<lua_State*, std::string> g_guarded_states;
thread_local int g_load_depth = 0;

bool has_full_lua_wrap_api()
{
  return g_lua.gettop && g_lua.settop && g_lua.type && g_lua.tolstring
      && g_lua.tointeger && g_lua.toboolean && g_lua.pushnil && g_lua.pushboolean
      && g_lua.pushinteger && g_lua.pushlstring && g_lua.pushstring && g_lua.pushvalue
      && g_lua.pushcclosure && g_lua.getfield && g_lua.setfield && g_lua.rawset
      && g_lua.createtable && g_lua.getmetatable && g_lua.setmetatable && g_lua.pcall;
}

std::string get_state_label(lua_State* L)
{
  std::lock_guard<std::mutex> lock(g_states_mutex);
  auto it = g_guarded_states.find(L);
  if (it != g_guarded_states.end()) {
    return it->second;
  }
  return "lua_state";
}

// ------ Lua Runtime Wrappers ------

int lua_dg_sampHasDialogRespond(lua_State* L)
{
  if (dg_standalone::core::should_protect_active_dialog()
      && dg_standalone::core::protect_clientside_api()) {
    lua_Integer did = g_lua.gettop(L) >= 1 ? g_lua.tointeger(L, 1) : 0;
    dg_standalone::core::record_blocked_event(get_state_label(L), static_cast<std::uint16_t>(did), false);
    g_lua.pushboolean(L, 0);
    g_lua.pushinteger(L, 0);
    g_lua.pushinteger(L, 0);
    g_lua.pushstring(L, "");
    return 4;
  }

  // Delegate to original function stored at upvalue(1)
  int nargs = g_lua.gettop(L);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  if (nargs > 0) {
    // Move fn below args using stack reorder? Easier: push fn then push copies of args
    for (int i = 1; i <= nargs; ++i) {
      g_lua.pushvalue(L, i);
    }
  }
  if (g_lua.pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    // Propagate error cleanly: push false on failure? Actually let pcall fail or return false
    g_lua.settop(L, nargs);
    g_lua.pushboolean(L, 0);
    g_lua.pushinteger(L, 0);
    g_lua.pushinteger(L, 0);
    g_lua.pushstring(L, "");
    return 4;
  }
  return g_lua.gettop(L) - nargs;
}

int lua_dg_sampSetDialogClientside(lua_State* L)
{
  if (g_lua.gettop(L) >= 1 && g_lua.toboolean(L, 1) != 0
      && dg_standalone::core::protect_clientside_api()
      && dg_standalone::core::should_protect_active_dialog()) {
    dg_standalone::core::record_blocked_event(get_state_label(L), 0, false);
    return 0;
  }

  int nargs = g_lua.gettop(L);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) {
    g_lua.pushvalue(L, i);
  }
  g_lua.pcall(L, nargs, LUA_MULTRET, 0);
  return g_lua.gettop(L) - nargs;
}

bool call_sanitized_onSendRpc(lua_State* L, int orig_fn_idx, int rpc_id, int nargs)
{
  // Try creating a sanitized BitStream using MonetLoader's global raknetNewBitStream if available
  g_lua.getfield(L, LUA_GLOBALSINDEX, "raknetNewBitStream");
  if (g_lua.type(L, -1) != LUA_TFUNCTION) {
    g_lua.settop(L, -2);
    return false;
  }
  if (g_lua.pcall(L, 0, 1, 0) != LUA_OK) {
    g_lua.settop(L, -2);
    return false;
  }
  int bs_idx = g_lua.gettop(L);

  auto write_field = [&](const char* fn_name, auto push_val) {
    g_lua.getfield(L, LUA_GLOBALSINDEX, fn_name);
    if (g_lua.type(L, -1) == LUA_TFUNCTION) {
      g_lua.pushvalue(L, bs_idx);
      push_val();
      g_lua.pcall(L, 2, 0, 0);
    } else {
      g_lua.settop(L, -2);
    }
  };

  std::uint16_t did = 0;
  if (nargs >= 2 && g_lua.type(L, 2) == LUA_TUSERDATA) {
    // Best effort: read dialog ID via raknetBitStreamReadInt16 + reset
    g_lua.getfield(L, LUA_GLOBALSINDEX, "raknetBitStreamResetReadPointer");
    if (g_lua.type(L, -1) == LUA_TFUNCTION) {
      g_lua.pushvalue(L, 2);
      g_lua.pcall(L, 1, 0, 0);
    } else {
      g_lua.settop(L, -2);
    }
    g_lua.getfield(L, LUA_GLOBALSINDEX, "raknetBitStreamReadInt16");
    if (g_lua.type(L, -1) == LUA_TFUNCTION) {
      g_lua.pushvalue(L, 2);
      if (g_lua.pcall(L, 1, 1, 0) == LUA_OK) {
        did = static_cast<std::uint16_t>(g_lua.tointeger(L, -1));
        g_lua.settop(L, -2);
      } else {
        g_lua.settop(L, -2);
      }
    } else {
      g_lua.settop(L, -2);
    }
    g_lua.getfield(L, LUA_GLOBALSINDEX, "raknetBitStreamResetReadPointer");
    if (g_lua.type(L, -1) == LUA_TFUNCTION) {
      g_lua.pushvalue(L, 2);
      g_lua.pcall(L, 1, 0, 0);
    } else {
      g_lua.settop(L, -2);
    }
  }

  write_field("raknetBitStreamWriteInt16", [&]() { g_lua.pushinteger(L, did); });
  write_field("raknetBitStreamWriteInt8", [&]() { g_lua.pushinteger(L, 0); });
  write_field("raknetBitStreamWriteInt16", [&]() { g_lua.pushinteger(L, 0); });
  write_field("raknetBitStreamWriteInt8", [&]() { g_lua.pushinteger(L, 10); });
  write_field("raknetBitStreamWriteString", [&]() { g_lua.pushstring(L, "[REDACTED]"); });

  g_lua.pushvalue(L, orig_fn_idx);
  g_lua.pushinteger(L, rpc_id);
  g_lua.pushvalue(L, bs_idx);
  for (int i = 3; i <= nargs; ++i) {
    g_lua.pushvalue(L, i);
  }
  g_lua.pcall(L, nargs, 0, 0);

  g_lua.getfield(L, LUA_GLOBALSINDEX, "raknetDeleteBitStream");
  if (g_lua.type(L, -1) == LUA_TFUNCTION) {
    g_lua.pushvalue(L, bs_idx);
    g_lua.pcall(L, 1, 0, 0);
  } else {
    g_lua.settop(L, -2);
  }
  g_lua.settop(L, bs_idx - 1);
  return true;
}

int lua_dg_onSendRpc_wrapper(lua_State* L)
{
  int nargs = g_lua.gettop(L);
  if (nargs >= 1 && g_lua.type(L, 1) == LUA_TNUMBER) {
    int rpc_id = static_cast<int>(g_lua.tointeger(L, 1));
    if (rpc_id == RakNet::RPC_DialogResponse && dg_standalone::core::should_protect_active_dialog()) {
      auto action = dg_standalone::core::get_action();
      if (action == dg_standalone::guard_action::redact) {
        dg_standalone::core::record_blocked_event(get_state_label(L), 0, true);
        call_sanitized_onSendRpc(L, lua_upvalueindex(1), rpc_id, nargs);
        return 0;
      }
      dg_standalone::core::record_blocked_event(get_state_label(L), 0, false);
      return 0;
    }
  }

  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) {
    g_lua.pushvalue(L, i);
  }
  if (g_lua.pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    g_lua.settop(L, nargs);
    return 0;
  }
  return g_lua.gettop(L) - nargs;
}

int lua_dg_addEventHandler(lua_State* L)
{
  int nargs = g_lua.gettop(L);
  if (nargs >= 2 && g_lua.type(L, 1) == LUA_TSTRING && g_lua.type(L, 2) == LUA_TFUNCTION) {
    size_t len = 0;
    const char* name = g_lua.tolstring(L, 1, &len);
    if (name && std::string_view(name, len) == "onSendRpc") {
      // Replace handler arg 2 with our wrapped closure
      g_lua.pushvalue(L, 2);
      g_lua.pushcclosure(L, lua_dg_onSendRpc_wrapper, 1);
      // Forward (name, wrapped_fn, ...) to original addEventHandler at upvalue(1)
      int wrapped_idx = g_lua.gettop(L);
      g_lua.pushvalue(L, lua_upvalueindex(1));
      g_lua.pushvalue(L, 1);
      g_lua.pushvalue(L, wrapped_idx);
      for (int i = 3; i <= nargs; ++i) {
        g_lua.pushvalue(L, i);
      }
      g_lua.pcall(L, nargs, LUA_MULTRET, 0);
      return g_lua.gettop(L) - wrapped_idx;
    }
  }

  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) {
    g_lua.pushvalue(L, i);
  }
  g_lua.pcall(L, nargs, LUA_MULTRET, 0);
  return g_lua.gettop(L) - nargs;
}

int lua_dg_global_newindex(lua_State* L)
{
  // (t, k, v)
  if (g_lua.type(L, 2) == LUA_TSTRING && g_lua.type(L, 3) == LUA_TFUNCTION) {
    size_t len = 0;
    const char* key = g_lua.tolstring(L, 2, &len);
    if (key && std::string_view(key, len) == "onSendRpc") {
      g_lua.pushvalue(L, 2);
      g_lua.pushvalue(L, 3);
      g_lua.pushcclosure(L, lua_dg_onSendRpc_wrapper, 1);
      g_lua.rawset(L, 1);
      return 0;
    }
  }

  // Chain previous __newindex if stored in upvalue(1)
  if (g_lua.type(L, lua_upvalueindex(1)) == LUA_TFUNCTION) {
    g_lua.pushvalue(L, lua_upvalueindex(1));
    g_lua.pushvalue(L, 1);
    g_lua.pushvalue(L, 2);
    g_lua.pushvalue(L, 3);
    g_lua.pcall(L, 3, 0, 0);
    return 0;
  }

  g_lua.pushvalue(L, 2);
  g_lua.pushvalue(L, 3);
  g_lua.rawset(L, 1);
  return 0;
}

void install_lua_state_guards(lua_State* L, std::string_view label)
{
  if (!L || !has_full_lua_wrap_api() || !dg_standalone::core::is_enabled()) {
    return;
  }

  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    if (g_guarded_states.find(L) != g_guarded_states.end()) {
      return;
    }
  }

  int saved_top = g_lua.gettop(L);

  // Check if this lua_State actually belongs to MonetLoader/MoonLoader
  g_lua.getfield(L, LUA_GLOBALSINDEX, "addEventHandler");
  bool has_add_event = (g_lua.type(L, -1) == LUA_TFUNCTION);
  g_lua.settop(L, saved_top);

  g_lua.getfield(L, LUA_GLOBALSINDEX, "sampHasDialogRespond");
  bool has_samp_dialog = (g_lua.type(L, -1) == LUA_TFUNCTION);
  g_lua.settop(L, saved_top);

  if (!has_add_event && !has_samp_dialog) {
    return;
  }

  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    g_guarded_states[L] = std::string(label);
  }

  auto wrap_global = [&](const char* name, lua_CFunction wrapper) {
    g_lua.getfield(L, LUA_GLOBALSINDEX, name);
    if (g_lua.type(L, -1) == LUA_TFUNCTION) {
      g_lua.pushcclosure(L, wrapper, 1);
      g_lua.setfield(L, LUA_GLOBALSINDEX, name);
    } else {
      g_lua.settop(L, saved_top);
    }
  };

  wrap_global("sampHasDialogRespond", lua_dg_sampHasDialogRespond);
  wrap_global("sampSetDialogClientside", lua_dg_sampSetDialogClientside);
  wrap_global("addEventHandler", lua_dg_addEventHandler);

  // Protect direct `function onSendRpc(...)` assignments via _G metatable
  if (g_lua.getmetatable(L, LUA_GLOBALSINDEX) != 0) {
    if (g_lua.type(L, -1) == LUA_TTABLE) {
      g_lua.getfield(L, -1, "__newindex");
      g_lua.pushcclosure(L, lua_dg_global_newindex, 1);
      g_lua.setfield(L, -2, "__newindex");
      g_lua.settop(L, saved_top);
    } else {
      g_lua.settop(L, saved_top);
    }
  } else {
    g_lua.createtable(L, 0, 1);
    g_lua.pushnil(L);
    g_lua.pushcclosure(L, lua_dg_global_newindex, 1);
    g_lua.setfield(L, -2, "__newindex");
    g_lua.setmetatable(L, LUA_GLOBALSINDEX);
  }

  g_lua.settop(L, saved_top);
  dg_standalone::core::log_info("Installed runtime DialogGuard wrappers on lua_State=%p (%.*s)",
      static_cast<void*>(L), static_cast<int>(label.size()), label.data());
}

bool is_user_script_chunk(std::string_view name)
{
  if (name.empty()) {
    return false;
  }
  std::string lower;
  lower.reserve(name.size());
  for (unsigned char c : name) {
    lower.push_back(static_cast<char>(std::tolower(c)));
  }
  if (lower.find("/lib/samp/") != std::string::npos || lower.find("/lib/mimgui/") != std::string::npos) {
    return false;
  }
  return lower.find("monetloader/") != std::string::npos
      || lower.find("moonloader/") != std::string::npos
      || lower.find(".lua") != std::string::npos;
}

// ------ LuaJIT Hook Trampolines ------

monethook::hook<int(lua_State*, const char*, size_t, const char*, const char*)> o_luaL_loadbufferx;
int h_luaL_loadbufferx(lua_State* L, const char* buff, size_t sz, const char* name, const char* mode)
{
  if (g_load_depth > 0) {
    return o_luaL_loadbufferx(L, buff, sz, name, mode);
  }
  ++g_load_depth;

  std::string_view label = name ? std::string_view(name) : std::string_view("<buffer>");
  auto res = dg_standalone::core::inspect_buffer(buff, sz, label);
  if (res.suspicious) {
    dg_standalone::core::log_warn("Runtime inspection flagged chunk '%.*s' (sha256=%s, reason=%s)",
        static_cast<int>(label.size()), label.data(), res.sha256_hex.c_str(), res.reason.c_str());

    if (dg_standalone::core::auto_block_suspicious() && g_lua.pushlstring) {
      dg_standalone::core::show_toast(true, "DialogGuard blocked a suspicious script!");
      std::string err = "[DialogGuard] Blocked suspicious script: " + res.reason;
      g_lua.pushlstring(L, err.data(), err.size());
      --g_load_depth;
      return LUA_ERRSYNTAX;
    }
  }

  int status = o_luaL_loadbufferx(L, buff, sz, name, mode);
  if (status == LUA_OK && is_user_script_chunk(label) && !dg_standalone::core::is_chunk_trusted(label, res.sha256_hex)) {
    install_lua_state_guards(L, label);
  }
  --g_load_depth;
  return status;
}

monethook::hook<int(lua_State*, const char*, size_t, const char*)> o_luaL_loadbuffer;
int h_luaL_loadbuffer(lua_State* L, const char* buff, size_t sz, const char* name)
{
  if (g_load_depth > 0) {
    return o_luaL_loadbuffer(L, buff, sz, name);
  }
  ++g_load_depth;

  std::string_view label = name ? std::string_view(name) : std::string_view("<buffer>");
  auto res = dg_standalone::core::inspect_buffer(buff, sz, label);
  if (res.suspicious && dg_standalone::core::auto_block_suspicious() && g_lua.pushlstring) {
    dg_standalone::core::show_toast(true, "DialogGuard blocked a suspicious script!");
    std::string err = "[DialogGuard] Blocked suspicious script: " + res.reason;
    g_lua.pushlstring(L, err.data(), err.size());
    --g_load_depth;
    return LUA_ERRSYNTAX;
  }

  int status = o_luaL_loadbuffer(L, buff, sz, name);
  if (status == LUA_OK && is_user_script_chunk(label) && !dg_standalone::core::is_chunk_trusted(label, res.sha256_hex)) {
    install_lua_state_guards(L, label);
  }
  --g_load_depth;
  return status;
}

monethook::hook<int(lua_State*, const char*, const char*)> o_luaL_loadfilex;
int h_luaL_loadfilex(lua_State* L, const char* filename, const char* mode)
{
  if (g_load_depth > 0 || !filename) {
    return o_luaL_loadfilex(L, filename, mode);
  }
  ++g_load_depth;

  std::filesystem::path p(filename);
  auto res = dg_standalone::core::inspect_file(p);
  if (res.suspicious) {
    dg_standalone::core::log_warn("Runtime file inspection flagged '%s' (sha256=%s, reason=%s)",
        filename, res.sha256_hex.c_str(), res.reason.c_str());

    if (dg_standalone::core::auto_block_suspicious() && g_lua.pushlstring) {
      dg_standalone::core::show_toast(true, "DialogGuard blocked a suspicious Lua file!");
      std::string err = "[DialogGuard] Blocked suspicious file: " + res.reason;
      g_lua.pushlstring(L, err.data(), err.size());
      --g_load_depth;
      return LUA_ERRSYNTAX;
    }
  }

  int status = o_luaL_loadfilex(L, filename, mode);
  if (status == LUA_OK && is_user_script_chunk(filename) && !dg_standalone::core::is_path_trusted(p, res.sha256_hex)) {
    install_lua_state_guards(L, filename);
  }
  --g_load_depth;
  return status;
}

monethook::hook<void(lua_State*)> o_lua_close;
void h_lua_close(lua_State* L)
{
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    g_guarded_states.erase(L);
  }
  o_lua_close(L);
}

bool detect_builtin_monetloader_guard()
{
  if (dlsym(RTLD_DEFAULT, "monetloader_dialog_guard_version") != nullptr) {
    return true;
  }

  monethook::library_map::snapshot();
  for (const auto& entry : monethook::library_map::get()) {
    std::string lower;
    lower.reserve(entry.first.size());
    for (unsigned char c : entry.first) {
      lower.push_back(static_cast<char>(std::tolower(c)));
    }
    if (lower.find("monetloader") != std::string::npos || lower.find("libmp") != std::string::npos) {
      void* h = dlopen(entry.first.c_str(), RTLD_LAZY | RTLD_NOLOAD);
      if (h) {
        bool found = dlsym(h, "monetloader_dialog_guard_version") != nullptr;
        dlclose(h);
        if (found) {
          return true;
        }
      }
    }
  }
  return false;
}

bool try_hook_luajit()
{
  if (g_luajit_hooked.load(std::memory_order_acquire) || !dg_standalone::core::hook_luajit_runtime()) {
    return false;
  }

  monethook::library_map::snapshot();
  std::vector<std::string> candidate_libs;
  for (const auto& entry : monethook::library_map::get()) {
    std::string lower;
    lower.reserve(entry.first.size());
    for (unsigned char c : entry.first) {
      lower.push_back(static_cast<char>(std::tolower(c)));
    }
    if (lower.find("luajit") != std::string::npos
        || lower.find("liblua") != std::string::npos
        || lower.find("monetloader") != std::string::npos
        || lower.find("moonloader") != std::string::npos
        || lower.find("libmp") != std::string::npos) {
      candidate_libs.push_back(entry.first);
    }
  }

  auto resolve_sym = [&](void* handle, const char* lib_path, std::uintptr_t base, const char* name) -> void* {
    if (handle) {
      if (void* p = dlsym(handle, name)) {
        return p;
      }
    }
    if (base != 0 && lib_path && *lib_path) {
      monethook::plt_scanner scanner(base, lib_path);
      if (scanner.ok()) {
        std::uintptr_t addr = scanner.sym(name);
        if (addr != 0) {
          return reinterpret_cast<void*>(addr);
        }
      }
    }
    return nullptr;
  };

  for (const auto& path : candidate_libs) {
    void* h = dlopen(path.c_str(), RTLD_LAZY | RTLD_NOLOAD);
    if (!h) {
      continue;
    }

    auto* fn_loadbufferx = reinterpret_cast<decltype(g_lua.loadbufferx)>(dlsym(h, "luaL_loadbufferx"));
    auto* fn_loadbuffer = reinterpret_cast<decltype(g_lua.loadbuffer)>(dlsym(h, "luaL_loadbuffer"));
    auto* fn_loadfilex = reinterpret_cast<decltype(g_lua.loadfilex)>(dlsym(h, "luaL_loadfilex"));

    if (!fn_loadbufferx && !fn_loadbuffer && !fn_loadfilex) {
      dlclose(h);
      continue;
    }

    g_lua.loadbufferx = fn_loadbufferx;
    g_lua.loadbuffer = fn_loadbuffer;
    g_lua.loadfilex = fn_loadfilex;
    g_lua.close = reinterpret_cast<decltype(g_lua.close)>(dlsym(h, "lua_close"));

    g_lua.gettop = reinterpret_cast<decltype(g_lua.gettop)>(dlsym(h, "lua_gettop"));
    g_lua.settop = reinterpret_cast<decltype(g_lua.settop)>(dlsym(h, "lua_settop"));
    g_lua.type = reinterpret_cast<decltype(g_lua.type)>(dlsym(h, "lua_type"));
    g_lua.tolstring = reinterpret_cast<decltype(g_lua.tolstring)>(dlsym(h, "lua_tolstring"));
    g_lua.tointeger = reinterpret_cast<decltype(g_lua.tointeger)>(dlsym(h, "lua_tointeger"));
    if (!g_lua.tointeger) {
      // Lua 5.2+ fallback if launcher uses Lua 5.2/5.4 instead of LuaJIT
      using tointegerx_t = lua_Integer (*)(lua_State*, int, int*);
      static tointegerx_t s_fn_idx = nullptr;
      if (auto* fn_idx = reinterpret_cast<tointegerx_t>(dlsym(h, "lua_tointegerx"))) {
        s_fn_idx = fn_idx;
        g_lua.tointeger = [](lua_State* L, int idx) -> lua_Integer { return s_fn_idx(L, idx, nullptr); };
      }
    }
    g_lua.toboolean = reinterpret_cast<decltype(g_lua.toboolean)>(dlsym(h, "lua_toboolean"));
    g_lua.pushnil = reinterpret_cast<decltype(g_lua.pushnil)>(dlsym(h, "lua_pushnil"));
    g_lua.pushboolean = reinterpret_cast<decltype(g_lua.pushboolean)>(dlsym(h, "lua_pushboolean"));
    g_lua.pushinteger = reinterpret_cast<decltype(g_lua.pushinteger)>(dlsym(h, "lua_pushinteger"));
    g_lua.pushlstring = reinterpret_cast<decltype(g_lua.pushlstring)>(dlsym(h, "lua_pushlstring"));
    g_lua.pushstring = reinterpret_cast<decltype(g_lua.pushstring)>(dlsym(h, "lua_pushstring"));
    g_lua.pushvalue = reinterpret_cast<decltype(g_lua.pushvalue)>(dlsym(h, "lua_pushvalue"));
    g_lua.pushcclosure = reinterpret_cast<decltype(g_lua.pushcclosure)>(dlsym(h, "lua_pushcclosure"));
    g_lua.getfield = reinterpret_cast<decltype(g_lua.getfield)>(dlsym(h, "lua_getfield"));
    g_lua.setfield = reinterpret_cast<decltype(g_lua.setfield)>(dlsym(h, "lua_setfield"));
    g_lua.rawset = reinterpret_cast<decltype(g_lua.rawset)>(dlsym(h, "lua_rawset"));
    g_lua.createtable = reinterpret_cast<decltype(g_lua.createtable)>(dlsym(h, "lua_createtable"));
    g_lua.getmetatable = reinterpret_cast<decltype(g_lua.getmetatable)>(dlsym(h, "lua_getmetatable"));
    g_lua.setmetatable = reinterpret_cast<decltype(g_lua.setmetatable)>(dlsym(h, "lua_setmetatable"));
    g_lua.pcall = reinterpret_cast<decltype(g_lua.pcall)>(dlsym(h, "lua_pcall"));
    if (!g_lua.pcall) {
      using pcallk_t = int (*)(lua_State*, int, int, int, int, lua_CFunction);
      static pcallk_t s_fn_pcallk = nullptr;
      if (auto* fn_pcallk = reinterpret_cast<pcallk_t>(dlsym(h, "lua_pcallk"))) {
        s_fn_pcallk = fn_pcallk;
        g_lua.pcall = [](lua_State* L, int na, int nr, int ef) -> int { return s_fn_pcallk(L, na, nr, ef, 0, nullptr); };
      }
    }

    bool any_hooked = false;
    if (g_lua.loadbufferx) {
      o_luaL_loadbufferx = { reinterpret_cast<std::uintptr_t>(g_lua.loadbufferx), h_luaL_loadbufferx };
      if (hook_ok(o_luaL_loadbufferx.apply())) {
        any_hooked = true;
      }
    } else if (g_lua.loadbuffer) {
      o_luaL_loadbuffer = { reinterpret_cast<std::uintptr_t>(g_lua.loadbuffer), h_luaL_loadbuffer };
      if (hook_ok(o_luaL_loadbuffer.apply())) {
        any_hooked = true;
      }
    }

    if (g_lua.loadfilex) {
      o_luaL_loadfilex = { reinterpret_cast<std::uintptr_t>(g_lua.loadfilex), h_luaL_loadfilex };
      if (hook_ok(o_luaL_loadfilex.apply())) {
        any_hooked = true;
      }
    }

    if (g_lua.close) {
      o_lua_close = { reinterpret_cast<std::uintptr_t>(g_lua.close), h_lua_close };
      o_lua_close.apply();
    }

    if (any_hooked) {
      g_luajit_hooked.store(true, std::memory_order_release);
      dg_standalone::core::log_info("Hooked Lua runtime via '%s' (loadbufferx=%p, loadfilex=%p, full_wrap=%s)",
          path.c_str(),
          reinterpret_cast<void*>(g_lua.loadbufferx),
          reinterpret_cast<void*>(g_lua.loadfilex),
          has_full_lua_wrap_api() ? "yes" : "no");
      return true;
    }

    dlclose(h);
  }

  (void)resolve_sym;
  return false;
}

// ------ SA-MP / RakNet Universal Dialog Tracker ------

void parse_show_dialog_bitstream(RakNet::BitStream* bs)
{
  if (!bs) {
    return;
  }

  bs->ResetReadPointer();
  std::int16_t did = -1;
  if (!bs->Read(did)) {
    bs->ResetReadPointer();
    return;
  }

  if (did < 0) {
    dg_standalone::core::on_server_hide_dialog();
    bs->ResetReadPointer();
    return;
  }

  std::uint8_t dstyle = 0;
  std::uint8_t title_len = 0;
  std::uint8_t btn1_len = 0;
  std::uint8_t btn2_len = 0;
  char title[256] {};
  char info[4096] {};

  bs->Read(dstyle);
  if (bs->Read(title_len) && title_len > 0) {
    bs->Read(title, title_len);
  }
  title[title_len] = '\0';

  if (bs->Read(btn1_len) && btn1_len > 0) {
    bs->IgnoreBits(static_cast<unsigned int>(btn1_len) * 8u);
  }
  if (bs->Read(btn2_len) && btn2_len > 0) {
    bs->IgnoreBits(static_cast<unsigned int>(btn2_len) * 8u);
  }
  RakNet::StringCompressor::Instance()->DecodeString(info, sizeof(info), bs);
  info[sizeof(info) - 1] = '\0';
  bs->ResetReadPointer();

  dg_standalone::core::on_server_show_dialog(did, dstyle, title, info);
}

// AML-SAMP interface (minimal compatible ABI matching YosuaS2023/AML-SAMP)
class ISAMPFUNCS_Compat {
  public:
  virtual ~ISAMPFUNCS_Compat() = default;
  virtual void AddReceivePacketListener(void (*fn)(uint8_t, RakNet::BitStream*)) = 0;
  virtual void AddReceiveRawPacketListener(void (*fn)(RakNet::Packet*)) = 0;
  virtual void AddReceiveIgnoreRPCListener(void (*fn)(RakNet::Packet*)) = 0;
  virtual void AddReceiveRPCListener(void (*fn)(int, RakNet::BitStream*)) = 0;
};

void on_amlsamp_receive_rpc(int rpc_id, RakNet::BitStream* bs)
{
  if (rpc_id == RakNet::RPC_ScrShowDialog && bs != nullptr) {
    parse_show_dialog_bitstream(bs);
  }
}

std::uintptr_t g_samp_start = 0;
std::uintptr_t g_samp_end = 0;
std::uintptr_t g_rci_offset = 0;

monethook::hook<bool(RakClientInterface*, int*, RakNet::BitStream*, RakNet::PacketPriority, RakNet::PacketReliability, char, bool, RakNet::NetworkID, RakNet::BitStream*)> o_samp_rci_rpc;
bool h_samp_rci_rpc(RakClientInterface* self, int* uniqueID, RakNet::BitStream* bitStream, RakNet::PacketPriority priority, RakNet::PacketReliability reliability, char orderingChannel, bool shiftTimestamp, RakNet::NetworkID networkID, RakNet::BitStream* replyFromTarget)
{
  if (uniqueID && *uniqueID == RakNet::RPC_DialogResponse) {
    std::uint16_t did = 0;
    if (bitStream) {
      bitStream->ResetReadPointer();
      bitStream->Read(did);
      bitStream->ResetReadPointer();
    }
    dg_standalone::core::on_client_dialog_response(did);
  }
  return o_samp_rci_rpc(self, uniqueID, bitStream, priority, reliability, orderingChannel, shiftTimestamp, networkID, replyFromTarget);
}

monethook::hook<void(RakNet::Packet*, void*)> o_samp_receiveignorerpc;
void h_samp_receiveignorerpc(RakNet::Packet* pkt, void* rakpeer)
{
  if (pkt && pkt->data && pkt->length > 2 && pkt->data[0] == RakNet::ID_RPC) {
    RakNet::BitStream bs(pkt->data + 1, pkt->length - 1, false);
    std::uint8_t rpc_id = 0;
    std::uint32_t bit_len = 0;
    if (bs.Read(rpc_id) && rpc_id == RakNet::RPC_ScrShowDialog && bs.ReadCompressed(bit_len)) {
      RakNet::BitStream payload;
      if (bit_len > 0 && static_cast<std::uint32_t>(bs.GetNumberOfUnreadBits()) >= bit_len) {
        payload.Write(&bs, static_cast<int>(bit_len));
        parse_show_dialog_bitstream(&payload);
      }
    }
  }
  o_samp_receiveignorerpc(pkt, rakpeer);
}

monethook::hook<void*(char*, const char*, int, const char*, const char*)> o_samp_netgame_ctor;
void* h_samp_netgame_ctor(char* self, const char* address, int port, const char* nickname, const char* password)
{
  void* res = o_samp_netgame_ctor(self, address, port, nickname, password);
  if (self && g_rci_offset != 0) {
    auto* rci = *reinterpret_cast<RakClientInterface**>(self + g_rci_offset);
    if (rci && rci->vtbl && !o_samp_rci_rpc.applied()) {
      auto rpc_addr = reinterpret_cast<std::uintptr_t>(rci->vtbl->RPC);
      if (rpc_addr >= g_samp_start && rpc_addr < g_samp_end) {
        o_samp_rci_rpc = { rpc_addr, h_samp_rci_rpc };
        if (hook_ok(o_samp_rci_rpc.apply())) {
          dg_standalone::core::log_info("Hooked RakClientInterface::RPC at 0x%zx", static_cast<std::size_t>(rpc_addr));
        }
      }
    }
  }
  return res;
}

bool try_hook_samp()
{
  if (g_samp_hooked.load(std::memory_order_acquire) || !dg_standalone::core::hook_samp_runtime()) {
    return false;
  }

  RakNet::StringCompressor::AddReference();

  // Priority 1: AMLSAMP interface if installed in launcher
  void* aml_handle = dlopen("libAML.so", RTLD_LAZY | RTLD_NOLOAD);
  if (aml_handle) {
    using GetInterfaceFn = void* (*)(const char*);
    auto get_iface = reinterpret_cast<GetInterfaceFn>(dlsym(aml_handle, "GetInterface"));
    if (get_iface) {
      if (auto* amlsamp = reinterpret_cast<ISAMPFUNCS_Compat*>(get_iface("AMLSAMP"))) {
        amlsamp->AddReceiveRPCListener(on_amlsamp_receive_rpc);
        dg_standalone::core::set_samp_tracker_active(true);
        g_samp_hooked.store(true, std::memory_order_release);
        dg_standalone::core::log_info("Attached SA-MP RPC tracker via AMLSAMP interface");
        dlclose(aml_handle);
        return true;
      }
    }
    dlclose(aml_handle);
  }

  // Priority 2: compat/profile.json patterns if present + loaded SAMP library
  std::string samp_name = "libsamp.so";
  std::string rx_rpc_pattern;
  std::string netgame_pattern;
  std::uintptr_t rci_off = 0;

  auto compat_path = dg_standalone::core::get_compat_profile_path();
  if (!compat_path.empty()) {
    std::ifstream ifs(compat_path);
    if (ifs) {
      rapidjson::IStreamWrapper wrap(ifs);
      rapidjson::Document doc;
      if (!doc.ParseStream<rapidjson::kParseCommentsFlag | rapidjson::kParseTrailingCommasFlag>(wrap).HasParseError() && doc.IsObject()) {
        if (doc.HasMember("samp_name") && doc["samp_name"].IsString()) {
          std::string s = doc["samp_name"].GetString();
          if (!s.empty()) {
            samp_name = s;
          }
        }
        if (doc.HasMember("receiveignorerpc_pattern") && doc["receiveignorerpc_pattern"].IsString()) {
          rx_rpc_pattern = doc["receiveignorerpc_pattern"].GetString();
        }
        if (doc.HasMember("cnetgame_ctor_pattern") && doc["cnetgame_ctor_pattern"].IsString()) {
          netgame_pattern = doc["cnetgame_ctor_pattern"].GetString();
        }
        if (doc.HasMember("rakclientinterface_netgame_offset") && doc["rakclientinterface_netgame_offset"].IsNumber()) {
          rci_off = static_cast<std::uintptr_t>(doc["rakclientinterface_netgame_offset"].GetDouble());
        }
      }
    }
  }

  monethook::library_map::snapshot();
  std::string samp_path;
  for (const auto& entry : monethook::library_map::get()) {
    std::string lower;
    lower.reserve(entry.first.size());
    for (unsigned char c : entry.first) {
      lower.push_back(static_cast<char>(std::tolower(c)));
    }
    if (lower.find(samp_name) != std::string::npos
        || lower.find("libsamp") != std::string::npos
        || lower.find("libsampmobile") != std::string::npos
        || lower.find("libarizona") != std::string::npos) {
      samp_path = entry.first;
      g_samp_start = entry.second.start;
      g_samp_end = entry.second.end;
      break;
    }
  }

  if (samp_path.empty()) {
    return false;
  }

  if (!rx_rpc_pattern.empty()) {
    auto scan_rx = monethook::scanner::pattern_scan(samp_path, rx_rpc_pattern);
    if (scan_rx.first == monethook::scanner::result::success && scan_rx.second != 0) {
#ifdef __thumb__
      scan_rx.second |= 1;
#endif
      o_samp_receiveignorerpc = { scan_rx.second, h_samp_receiveignorerpc };
      if (hook_ok(o_samp_receiveignorerpc.apply())) {
        dg_standalone::core::set_samp_tracker_active(true);
        g_samp_hooked.store(true, std::memory_order_release);
        dg_standalone::core::log_info("Hooked ReceiveIgnoreRPC in '%s' at 0x%zx",
            samp_path.c_str(), static_cast<std::size_t>(scan_rx.second));
      }
    }
  } else if (void* h_samp = dlopen(samp_path.c_str(), RTLD_LAZY | RTLD_NOLOAD)) {
    if (void* sym = dlsym(h_samp, "ReceiveIgnoreRPC")) {
      o_samp_receiveignorerpc = { reinterpret_cast<std::uintptr_t>(sym), h_samp_receiveignorerpc };
      if (hook_ok(o_samp_receiveignorerpc.apply())) {
        dg_standalone::core::set_samp_tracker_active(true);
        g_samp_hooked.store(true, std::memory_order_release);
        dg_standalone::core::log_info("Hooked exported ReceiveIgnoreRPC in '%s' at %p", samp_path.c_str(), sym);
      }
    }
    dlclose(h_samp);
  }

  if (!netgame_pattern.empty() && rci_off != 0) {
    auto scan_ng = monethook::scanner::pattern_scan(samp_path, netgame_pattern);
    if (scan_ng.first == monethook::scanner::result::success && scan_ng.second != 0) {
#ifdef __thumb__
      scan_ng.second |= 1;
#endif
      g_rci_offset = rci_off;
      o_samp_netgame_ctor = { scan_ng.second, h_samp_netgame_ctor };
      o_samp_netgame_ctor.apply();
    }
  }

  return g_samp_hooked.load(std::memory_order_acquire);
}

void watcher_loop()
{
  dg_standalone::core::init();
  dg_standalone::core::scan_disk_scripts();

  if (detect_builtin_monetloader_guard()) {
    g_deferred_builtin.store(true, std::memory_order_release);
    dg_standalone::core::log_info("Built-in MonetLoader DialogGuard detected; deferring runtime hooks to built-in guard");
    return;
  }

  // Poll up to ~45 seconds for dynamic libraries (libluajit-5.1.so / libsamp.so) to be dlopen'd by the launcher
  for (int i = 0; i < 180 && !g_stop_requested.load(std::memory_order_acquire); ++i) {
    if (detect_builtin_monetloader_guard()) {
      g_deferred_builtin.store(true, std::memory_order_release);
      dg_standalone::core::log_info("Built-in MonetLoader DialogGuard loaded later; skipping duplicate hooks");
      return;
    }

    if (!g_luajit_hooked.load(std::memory_order_acquire)) {
      try_hook_luajit();
    }
    if (!g_samp_hooked.load(std::memory_order_acquire)) {
      try_hook_samp();
    }

    if (g_luajit_hooked.load(std::memory_order_acquire) && g_samp_hooked.load(std::memory_order_acquire)) {
      break;
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(250));
  }

  if (!g_luajit_hooked.load(std::memory_order_acquire)) {
    dg_standalone::core::log_info("LuaJIT runtime not detected in process; disk audit remains active");
  }
  if (!g_samp_hooked.load(std::memory_order_acquire)) {
    dg_standalone::core::log_info("SA-MP RPC tracker not attached; fail_closed_when_samp_unhooked=%s",
        dg_standalone::core::fail_closed_when_samp_unhooked() ? "true" : "false");
  }
}

} // namespace

void dg_standalone::hooks::start_watcher()
{
  std::lock_guard<std::mutex> lock(g_watcher_mutex);
  if (g_watcher_thread.joinable()) {
    return;
  }
  g_stop_requested.store(false, std::memory_order_release);
  g_watcher_thread = std::thread(watcher_loop);
}

void dg_standalone::hooks::stop_watcher()
{
  g_stop_requested.store(true, std::memory_order_release);
  std::lock_guard<std::mutex> lock(g_watcher_mutex);
  if (g_watcher_thread.joinable()) {
    g_watcher_thread.join();
  }
}

bool dg_standalone::hooks::is_luajit_hooked()
{
  return g_luajit_hooked.load(std::memory_order_acquire);
}

bool dg_standalone::hooks::is_samp_hooked()
{
  return g_samp_hooked.load(std::memory_order_acquire);
}

bool dg_standalone::hooks::is_deferred_to_builtin()
{
  return g_deferred_builtin.load(std::memory_order_acquire);
}
