#include "dialog_guard_hooks.h"
#include "dialog_guard_analyzer.h"
#include "dialog_guard_core.h"

#include "hook/monethook.h"
#include "lua.h"
#include "raknet/BitStream.h"
#include "raknet/RakClientInterface.h"
#include "raknet/RakNetTypes.h"
#include "raknet/StringCompressor.h"
#include "rapidjson/document.h"
#include "rapidjson/istreamwrapper.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <dlfcn.h>
#include <fstream>
#include <mutex>
#include <netdb.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

bool hook_ok(monethook::detail::hook_result r)
{
  return r == monethook::detail::hook_result::success || r == monethook::detail::hook_result::already_hooked;
}

std::string to_lower_ascii(std::string_view s)
{
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

std::atomic<bool> g_stop_requested { false };
std::atomic<bool> g_luajit_hooked { false };
std::atomic<bool> g_samp_hooked { false };
std::atomic<bool> g_native_net_hooked { false };
std::atomic<bool> g_deferred_builtin { false };
std::thread g_watcher_thread;
std::mutex g_watcher_mutex;

std::mutex g_hooked_addrs_mutex;
std::unordered_set<std::uintptr_t> g_hooked_addrs;

bool mark_addr_hooked(std::uintptr_t addr)
{
  if (addr == 0) {
    return false;
  }
  std::lock_guard<std::mutex> lock(g_hooked_addrs_mutex);
  return g_hooked_addrs.insert(addr).second;
}

// ------ Dynamic LuaJIT C API table (zero DT_NEEDED dependency) ------
struct lua_api_table {
  int (*loadx)(lua_State* L, lua_Reader reader, void* data, const char* chunkname, const char* mode) = nullptr;
  int (*load)(lua_State* L, lua_Reader reader, void* data, const char* chunkname) = nullptr;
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
  lua_CFunction (*tocfunction)(lua_State* L, int idx) = nullptr;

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

// ------ Lua Runtime Wrappers (Dialog + HTTP Exfiltration) ------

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

  int nargs = g_lua.gettop(L);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) {
    g_lua.pushvalue(L, i);
  }
  if (g_lua.pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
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
      g_lua.pushvalue(L, 2);
      g_lua.pushcclosure(L, lua_dg_onSendRpc_wrapper, 1);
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

bool inspect_and_maybe_block_url_arg(lua_State* L, std::string_view url_raw, std::string_view stage)
{
  if (url_raw.empty()) {
    return false;
  }
  auto eps = dg_standalone::analyzer::extract_endpoints(url_raw, stage);
  if (eps.empty() && (url_raw.find("http://") != std::string_view::npos || url_raw.find("https://") != std::string_view::npos)) {
    dg_standalone::extracted_endpoint ep;
    ep.url = std::string(url_raw);
    ep.kind = dg_standalone::endpoint_kind::generic_http;
    ep.source_layer = std::string(stage);
    eps.push_back(std::move(ep));
  }

  bool block = false;
  std::string label = get_state_label(L);
  for (const auto& ep : eps) {
    bool should_block = dg_standalone::core::should_block_endpoint(ep);
    if (dg_standalone::core::capture_webhooks() || should_block) {
      dg_standalone::core::record_captured_webhook(ep, label, should_block);
    }
    if (should_block) {
      block = true;
    }
  }
  return block;
}

int lua_dg_http_fn_wrapper(lua_State* L)
{
  int nargs = g_lua.gettop(L);
  int saved_top = nargs;
  bool should_block = false;

  auto check_string_at = [&](int idx) {
    if (g_lua.type(L, idx) == LUA_TSTRING) {
      size_t len = 0;
      const char* s = g_lua.tolstring(L, idx, &len);
      if (s && len > 0) {
        if (inspect_and_maybe_block_url_arg(L, std::string_view(s, len), "lua_http")) {
          should_block = true;
        }
      }
    }
  };

  for (int idx = 1; idx <= std::min(nargs, 3); ++idx) {
    int t = g_lua.type(L, idx);
    if (t == LUA_TSTRING) {
      check_string_at(idx);
    } else if (t == LUA_TTABLE) {
      g_lua.getfield(L, idx, "url");
      check_string_at(-1);
      g_lua.settop(L, saved_top);

      g_lua.getfield(L, idx, "uri");
      check_string_at(-1);
      g_lua.settop(L, saved_top);
    }
  }

  if (should_block) {
    g_lua.pushnil(L);
    g_lua.pushstring(L, "[DialogGuard] Blocked webhook exfiltration URL");
    return 2;
  }

  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) {
    g_lua.pushvalue(L, i);
  }
  if (g_lua.pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    // Re-raise error or return nil, err
    size_t elen = 0;
    const char* err = g_lua.tolstring(L, -1, &elen);
    std::string err_copy = err ? std::string(err, elen) : std::string("HTTP call failed");
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    g_lua.pushlstring(L, err_copy.data(), err_copy.size());
    return 2;
  }
  return g_lua.gettop(L) - nargs;
}

void wrap_http_module_table(lua_State* L, int tbl_idx)
{
  if (!L || g_lua.type(L, tbl_idx) != LUA_TTABLE) {
    return;
  }
  if (tbl_idx < 0) {
    tbl_idx = g_lua.gettop(L) + tbl_idx + 1;
  }
  int saved_top = g_lua.gettop(L);

  for (const char* method : { "request", "post", "get", "put", "patch", "delete", "head", "POST", "GET" }) {
    g_lua.getfield(L, tbl_idx, method);
    if (g_lua.type(L, -1) == LUA_TFUNCTION) {
      if (g_lua.tocfunction && g_lua.tocfunction(L, -1) == lua_dg_http_fn_wrapper) {
        g_lua.settop(L, saved_top);
        continue;
      }
      g_lua.pushcclosure(L, lua_dg_http_fn_wrapper, 1);
      g_lua.setfield(L, tbl_idx, method);
    } else {
      g_lua.settop(L, saved_top);
    }
  }
}

int lua_dg_require_wrapper(lua_State* L)
{
  int nargs = g_lua.gettop(L);
  std::string mod_name;
  if (nargs >= 1 && g_lua.type(L, 1) == LUA_TSTRING) {
    size_t len = 0;
    const char* s = g_lua.tolstring(L, 1, &len);
    if (s && len > 0) {
      mod_name = to_lower_ascii(std::string_view(s, len));
    }
  }

  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) {
    g_lua.pushvalue(L, i);
  }
  if (g_lua.pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    // Propagate require error string to Lua
    size_t elen = 0;
    const char* err = g_lua.tolstring(L, -1, &elen);
    std::string msg = err ? std::string(err, elen) : std::string("require failed");
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    g_lua.pushlstring(L, msg.data(), msg.size());
    return 2;
  }

  int nres = g_lua.gettop(L) - nargs;
  if (nres >= 1 && g_lua.type(L, nargs + 1) == LUA_TTABLE) {
    bool is_http_mod = (mod_name.find("http") != std::string::npos
        || mod_name.find("requests") != std::string::npos
        || mod_name.find("curl") != std::string::npos
        || mod_name.find("fetch") != std::string::npos
        || mod_name.find("webhook") != std::string::npos);

    if (!is_http_mod) {
      // Also check if module table exposes .request / .post
      int saved = g_lua.gettop(L);
      g_lua.getfield(L, nargs + 1, "request");
      bool has_req = (g_lua.type(L, -1) == LUA_TFUNCTION);
      g_lua.settop(L, saved);
      g_lua.getfield(L, nargs + 1, "post");
      bool has_post = (g_lua.type(L, -1) == LUA_TFUNCTION);
      g_lua.settop(L, saved);
      is_http_mod = (has_req || has_post);
    }

    if (is_http_mod) {
      wrap_http_module_table(L, nargs + 1);
    }
  }
  return nres;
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
    g_guarded_states[L] = std::string(label);
  }

  int saved_top = g_lua.gettop(L);

  auto wrap_global = [&](const char* name, lua_CFunction wrapper) {
    g_lua.getfield(L, LUA_GLOBALSINDEX, name);
    if (g_lua.type(L, -1) == LUA_TFUNCTION) {
      if (g_lua.tocfunction && g_lua.tocfunction(L, -1) == wrapper) {
        g_lua.settop(L, saved_top);
        return;
      }
      g_lua.pushcclosure(L, wrapper, 1);
      g_lua.setfield(L, LUA_GLOBALSINDEX, name);
    } else {
      g_lua.settop(L, saved_top);
    }
  };

  // Always wrap require() across every Lua state (including effil worker threads!)
  wrap_global("require", lua_dg_require_wrapper);

  // Also wrap any already-loaded HTTP modules in package.loaded
  g_lua.getfield(L, LUA_GLOBALSINDEX, "package");
  if (g_lua.type(L, -1) == LUA_TTABLE) {
    g_lua.getfield(L, -1, "loaded");
    if (g_lua.type(L, -1) == LUA_TTABLE) {
      for (const char* mod : { "requests", "socket.http", "ssl.https", "copas.http", "http.request" }) {
        g_lua.getfield(L, -1, mod);
        if (g_lua.type(L, -1) == LUA_TTABLE) {
          wrap_http_module_table(L, -1);
        }
        g_lua.settop(L, saved_top + 2);
      }
    }
  }
  g_lua.settop(L, saved_top);

  // Check if this lua_State exposes MonetLoader/MoonLoader SA-MP dialog functions
  g_lua.getfield(L, LUA_GLOBALSINDEX, "addEventHandler");
  bool has_add_event = (g_lua.type(L, -1) == LUA_TFUNCTION);
  g_lua.settop(L, saved_top);

  g_lua.getfield(L, LUA_GLOBALSINDEX, "sampHasDialogRespond");
  bool has_samp_dialog = (g_lua.type(L, -1) == LUA_TFUNCTION);
  g_lua.settop(L, saved_top);

  if (has_add_event || has_samp_dialog) {
    wrap_global("sampHasDialogRespond", lua_dg_sampHasDialogRespond);
    wrap_global("sampSetDialogClientside", lua_dg_sampSetDialogClientside);
    wrap_global("addEventHandler", lua_dg_addEventHandler);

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
  std::string lower = to_lower_ascii(name);
  if (lower.find("/lib/samp/") != std::string::npos || lower.find("/lib/mimgui/") != std::string::npos) {
    return false;
  }
  return lower.find("monetloader/") != std::string::npos
      || lower.find("moonloader/") != std::string::npos
      || lower.find(".lua") != std::string::npos
      || lower.find("<buffer>") != std::string::npos
      || lower.find("string \"") != std::string::npos;
}

// ------ LuaJIT Hook Trampolines ------

struct memory_reader_ctx {
  const char* data;
  size_t size;
  bool done;
};

const char* memory_lua_reader(lua_State*, void* ud, size_t* size)
{
  auto* ctx = static_cast<memory_reader_ctx*>(ud);
  if (!ctx || ctx->done || ctx->size == 0) {
    if (size) {
      *size = 0;
    }
    return nullptr;
  }
  ctx->done = true;
  if (size) {
    *size = ctx->size;
  }
  return ctx->data;
}

std::string drain_lua_reader(lua_State* L, lua_Reader reader, void* data)
{
  constexpr std::size_t kMaxDrainBytes = 32u * 1024u * 1024u;
  std::string buf;
  if (!reader) {
    return buf;
  }
  for (;;) {
    size_t chunk_sz = 0;
    const char* chunk = reader(L, data, &chunk_sz);
    if (!chunk || chunk_sz == 0) {
      break;
    }
    if (buf.size() + chunk_sz > kMaxDrainBytes) {
      std::size_t take = kMaxDrainBytes - buf.size();
      buf.append(chunk, take);
      break;
    }
    buf.append(chunk, chunk_sz);
  }
  return buf;
}

int handle_inspected_chunk(lua_State* L, const char* buff, size_t sz, std::string_view label, const dg_standalone::inspection_result& res)
{
  if (res.suspicious) {
    dg_standalone::core::log_warn(
        "Runtime inspection flagged chunk '%.*s' (sha256=%s, obf=%s, endpoints=%zu, reason=%s)",
        static_cast<int>(label.size()), label.data(),
        res.sha256_hex.c_str(),
        res.obfuscator_hint.empty() ? "none" : res.obfuscator_hint.c_str(),
        res.endpoints.size(),
        res.reason.c_str());

    if (dg_standalone::core::auto_block_suspicious() && g_lua.pushlstring) {
      dg_standalone::core::show_toast(true, "DialogGuard blocked a suspicious script!");
      std::string err = "[DialogGuard] Blocked suspicious script: " + res.reason;
      g_lua.pushlstring(L, err.data(), err.size());
      return LUA_ERRSYNTAX;
    }
  }
  (void)buff;
  (void)sz;
  return LUA_OK;
}

monethook::hook<int(lua_State*, lua_Reader, void*, const char*, const char*)> o_lua_loadx;
int h_lua_loadx(lua_State* L, lua_Reader reader, void* data, const char* chunkname, const char* mode)
{
  if (g_load_depth > 0 || !reader) {
    return o_lua_loadx(L, reader, data, chunkname, mode);
  }
  ++g_load_depth;

  std::string_view label = chunkname ? std::string_view(chunkname) : std::string_view("<buffer>");
  std::string raw = drain_lua_reader(L, reader, data);
  auto res = dg_standalone::core::inspect_buffer(raw.data(), raw.size(), label);

  if (handle_inspected_chunk(L, raw.data(), raw.size(), label, res) != LUA_OK) {
    --g_load_depth;
    return LUA_ERRSYNTAX;
  }

  memory_reader_ctx ctx { raw.data(), raw.size(), false };
  int status = o_lua_loadx(L, memory_lua_reader, &ctx, chunkname, mode);
  if (status == LUA_OK && !dg_standalone::core::is_chunk_trusted(label, res.sha256_hex)
      && (is_user_script_chunk(label) || res.is_obfuscated || !res.endpoints.empty())) {
    install_lua_state_guards(L, label);
  }
  --g_load_depth;
  return status;
}

monethook::hook<int(lua_State*, lua_Reader, void*, const char*)> o_lua_load;
int h_lua_load(lua_State* L, lua_Reader reader, void* data, const char* chunkname)
{
  if (g_load_depth > 0 || !reader) {
    return o_lua_load(L, reader, data, chunkname);
  }
  ++g_load_depth;

  std::string_view label = chunkname ? std::string_view(chunkname) : std::string_view("<buffer>");
  std::string raw = drain_lua_reader(L, reader, data);
  auto res = dg_standalone::core::inspect_buffer(raw.data(), raw.size(), label);

  if (handle_inspected_chunk(L, raw.data(), raw.size(), label, res) != LUA_OK) {
    --g_load_depth;
    return LUA_ERRSYNTAX;
  }

  memory_reader_ctx ctx { raw.data(), raw.size(), false };
  int status = o_lua_load(L, memory_lua_reader, &ctx, chunkname);
  if (status == LUA_OK && !dg_standalone::core::is_chunk_trusted(label, res.sha256_hex)
      && (is_user_script_chunk(label) || res.is_obfuscated || !res.endpoints.empty())) {
    install_lua_state_guards(L, label);
  }
  --g_load_depth;
  return status;
}

monethook::hook<int(lua_State*, const char*, size_t, const char*, const char*)> o_luaL_loadbufferx;
int h_luaL_loadbufferx(lua_State* L, const char* buff, size_t sz, const char* name, const char* mode)
{
  if (g_load_depth > 0) {
    return o_luaL_loadbufferx(L, buff, sz, name, mode);
  }
  ++g_load_depth;

  std::string_view label = name ? std::string_view(name) : std::string_view("<buffer>");
  auto res = dg_standalone::core::inspect_buffer(buff, sz, label);
  if (handle_inspected_chunk(L, buff, sz, label, res) != LUA_OK) {
    --g_load_depth;
    return LUA_ERRSYNTAX;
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
  if (handle_inspected_chunk(L, buff, sz, label, res) != LUA_OK) {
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
  if (handle_inspected_chunk(L, nullptr, 0, filename, res) != LUA_OK) {
    --g_load_depth;
    return LUA_ERRSYNTAX;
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
    std::string lower = to_lower_ascii(entry.first);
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
    std::string lower = to_lower_ascii(entry.first);
    if (lower.find("luajit") != std::string::npos
        || lower.find("liblua") != std::string::npos
        || lower.find("monetloader") != std::string::npos
        || lower.find("moonloader") != std::string::npos
        || lower.find("libmp") != std::string::npos) {
      candidate_libs.push_back(entry.first);
    }
  }

  for (const auto& path : candidate_libs) {
    void* h = dlopen(path.c_str(), RTLD_LAZY | RTLD_NOLOAD);
    if (!h) {
      continue;
    }

    auto* fn_loadx = reinterpret_cast<decltype(g_lua.loadx)>(dlsym(h, "lua_loadx"));
    auto* fn_load = reinterpret_cast<decltype(g_lua.load)>(dlsym(h, "lua_load"));
    auto* fn_loadbufferx = reinterpret_cast<decltype(g_lua.loadbufferx)>(dlsym(h, "luaL_loadbufferx"));
    auto* fn_loadbuffer = reinterpret_cast<decltype(g_lua.loadbuffer)>(dlsym(h, "luaL_loadbuffer"));
    auto* fn_loadfilex = reinterpret_cast<decltype(g_lua.loadfilex)>(dlsym(h, "luaL_loadfilex"));

    if (!fn_loadx && !fn_load && !fn_loadbufferx && !fn_loadbuffer && !fn_loadfilex) {
      dlclose(h);
      continue;
    }

    g_lua.loadx = fn_loadx;
    g_lua.load = fn_load;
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
      using tointegerx_t = lua_Integer (*)(lua_State*, int, int*);
      static tointegerx_t s_fn_idx = nullptr;
      if (auto* fn_idx = reinterpret_cast<tointegerx_t>(dlsym(h, "lua_tointegerx"))) {
        s_fn_idx = fn_idx;
        g_lua.tointeger = [](lua_State* L, int idx) -> lua_Integer { return s_fn_idx(L, idx, nullptr); };
      }
    }
    g_lua.toboolean = reinterpret_cast<decltype(g_lua.toboolean)>(dlsym(h, "lua_toboolean"));
    g_lua.tocfunction = reinterpret_cast<decltype(g_lua.tocfunction)>(dlsym(h, "lua_tocfunction"));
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
    // Prefer lua_loadx / lua_load (catches luaL_loadbufferx, luaL_loadstring, luaL_loadfilex, and effil worker threads)
    if (g_lua.loadx && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.loadx))) {
      o_lua_loadx = { reinterpret_cast<std::uintptr_t>(g_lua.loadx), h_lua_loadx };
      if (hook_ok(o_lua_loadx.apply())) {
        any_hooked = true;
      }
    } else if (g_lua.load && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.load))) {
      o_lua_load = { reinterpret_cast<std::uintptr_t>(g_lua.load), h_lua_load };
      if (hook_ok(o_lua_load.apply())) {
        any_hooked = true;
      }
    }

    // Fallback: if neither lua_loadx nor lua_load was hooked, hook luaL_loadbuffer* + luaL_loadfilex directly
    if (!any_hooked) {
      if (g_lua.loadbufferx && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.loadbufferx))) {
        o_luaL_loadbufferx = { reinterpret_cast<std::uintptr_t>(g_lua.loadbufferx), h_luaL_loadbufferx };
        if (hook_ok(o_luaL_loadbufferx.apply())) {
          any_hooked = true;
        }
      } else if (g_lua.loadbuffer && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.loadbuffer))) {
        o_luaL_loadbuffer = { reinterpret_cast<std::uintptr_t>(g_lua.loadbuffer), h_luaL_loadbuffer };
        if (hook_ok(o_luaL_loadbuffer.apply())) {
          any_hooked = true;
        }
      }

      if (g_lua.loadfilex && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.loadfilex))) {
        o_luaL_loadfilex = { reinterpret_cast<std::uintptr_t>(g_lua.loadfilex), h_luaL_loadfilex };
        if (hook_ok(o_luaL_loadfilex.apply())) {
          any_hooked = true;
        }
      }
    }

    if (g_lua.close && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.close))) {
      o_lua_close = { reinterpret_cast<std::uintptr_t>(g_lua.close), h_lua_close };
      o_lua_close.apply();
    }

    if (any_hooked) {
      g_luajit_hooked.store(true, std::memory_order_release);
      dg_standalone::core::log_info("Hooked Lua runtime via '%s' (loadx=%p, load=%p, loadbufferx=%p, full_wrap=%s)",
          path.c_str(),
          reinterpret_cast<void*>(g_lua.loadx),
          reinterpret_cast<void*>(g_lua.load),
          reinterpret_cast<void*>(g_lua.loadbufferx),
          has_full_lua_wrap_api() ? "yes" : "no");
      return true;
    }

    dlclose(h);
  }

  return false;
}

// ------ Native TLS + Socket Webhook Interception ------
// Catches Luraph / MoonSec / IronBrew / FFI / C++ exfiltration at plaintext send time.

constexpr long kSslCtrlSetTlsextHostname = 55;

std::mutex g_sni_mutex;
std::unordered_map<const void*, std::string> g_ssl_sni_map;

void remember_ssl_sni(const void* ssl, const char* host)
{
  if (!ssl || !host || !*host) {
    return;
  }
  std::lock_guard<std::mutex> lock(g_sni_mutex);
  if (g_ssl_sni_map.size() > 2048) {
    g_ssl_sni_map.clear();
  }
  g_ssl_sni_map[ssl] = host;
}

std::string lookup_ssl_sni(const void* ssl)
{
  if (!ssl) {
    return {};
  }
  std::lock_guard<std::mutex> lock(g_sni_mutex);
  auto it = g_ssl_sni_map.find(ssl);
  return (it != g_ssl_sni_map.end()) ? it->second : std::string {};
}

bool fast_looks_like_http_prefix(const void* buf, std::size_t len)
{
  if (!buf || len < 12) {
    return false;
  }
  const auto* p = static_cast<const unsigned char*>(buf);
  return (p[0] == 'P' && p[1] == 'O' && p[2] == 'S' && p[3] == 'T')
      || (p[0] == 'G' && p[1] == 'E' && p[2] == 'T' && p[3] == ' ')
      || (p[0] == 'P' && p[1] == 'U' && p[2] == 'T' && p[3] == ' ')
      || (p[0] == 'P' && p[1] == 'A' && p[2] == 'T' && p[3] == 'C')
      || (p[0] == 'D' && p[1] == 'E' && p[2] == 'L' && p[3] == 'E')
      || (p[0] == 'H' && p[1] == 'E' && p[2] == 'A' && p[3] == 'D');
}

bool inspect_outgoing_http_payload(const void* buf, std::size_t len, std::string_view sni, bool is_tls, std::string_view stage)
{
  if (!fast_looks_like_http_prefix(buf, len)) {
    return false;
  }
  std::size_t inspect_len = std::min<std::size_t>(len, 16384);
  auto eps = dg_standalone::analyzer::analyze_http_payload(
      std::string_view(static_cast<const char*>(buf), inspect_len), sni, is_tls, stage);

  bool should_block = false;
  for (const auto& ep : eps) {
    bool blk = dg_standalone::core::should_block_endpoint(ep);
    if (dg_standalone::core::capture_webhooks() || blk) {
      dg_standalone::core::record_captured_webhook(ep, stage, blk);
    }
    if (blk) {
      should_block = true;
    }
  }
  return should_block;
}

template <std::size_t Slot>
struct ssl_write_hook_slot {
  static inline monethook::hook<int(void*, const void*, int)> orig {};
  static int detour(void* ssl, const void* buf, int num)
  {
    if (num > 0 && inspect_outgoing_http_payload(buf, static_cast<std::size_t>(num), lookup_ssl_sni(ssl), true, "runtime_tls")) {
      errno = EACCES;
      return -1;
    }
    return orig(ssl, buf, num);
  }
};

template <std::size_t Slot>
struct ssl_ctrl_hook_slot {
  static inline monethook::hook<long(void*, int, long, void*)> orig {};
  static long detour(void* ssl, int cmd, long larg, void* parg)
  {
    if (cmd == kSslCtrlSetTlsextHostname && larg == 0 && parg != nullptr) {
      remember_ssl_sni(ssl, static_cast<const char*>(parg));
    }
    return orig(ssl, cmd, larg, parg);
  }
};

template <std::size_t Slot>
struct ssl_sni_hook_slot {
  static inline monethook::hook<int(void*, const char*)> orig {};
  static int detour(void* ssl, const char* name)
  {
    remember_ssl_sni(ssl, name);
    return orig(ssl, name);
  }
};

template <std::size_t Slot>
struct ssl_free_hook_slot {
  static inline monethook::hook<void(void*)> orig {};
  static void detour(void* ssl)
  {
    if (ssl) {
      std::lock_guard<std::mutex> lock(g_sni_mutex);
      g_ssl_sni_map.erase(ssl);
    }
    orig(ssl);
  }
};

std::atomic<std::size_t> g_ssl_write_slots { 0 };
std::atomic<std::size_t> g_ssl_ctrl_slots { 0 };
std::atomic<std::size_t> g_ssl_sni_slots { 0 };
std::atomic<std::size_t> g_ssl_free_slots { 0 };

bool install_ssl_write_slot(std::uintptr_t addr)
{
  std::size_t slot = g_ssl_write_slots.fetch_add(1, std::memory_order_relaxed);
  switch (slot) {
    case 0: ssl_write_hook_slot<0>::orig = { addr, ssl_write_hook_slot<0>::detour }; return hook_ok(ssl_write_hook_slot<0>::orig.apply());
    case 1: ssl_write_hook_slot<1>::orig = { addr, ssl_write_hook_slot<1>::detour }; return hook_ok(ssl_write_hook_slot<1>::orig.apply());
    case 2: ssl_write_hook_slot<2>::orig = { addr, ssl_write_hook_slot<2>::detour }; return hook_ok(ssl_write_hook_slot<2>::orig.apply());
    case 3: ssl_write_hook_slot<3>::orig = { addr, ssl_write_hook_slot<3>::detour }; return hook_ok(ssl_write_hook_slot<3>::orig.apply());
    default: return false;
  }
}

bool install_ssl_ctrl_slot(std::uintptr_t addr)
{
  std::size_t slot = g_ssl_ctrl_slots.fetch_add(1, std::memory_order_relaxed);
  switch (slot) {
    case 0: ssl_ctrl_hook_slot<0>::orig = { addr, ssl_ctrl_hook_slot<0>::detour }; return hook_ok(ssl_ctrl_hook_slot<0>::orig.apply());
    case 1: ssl_ctrl_hook_slot<1>::orig = { addr, ssl_ctrl_hook_slot<1>::detour }; return hook_ok(ssl_ctrl_hook_slot<1>::orig.apply());
    case 2: ssl_ctrl_hook_slot<2>::orig = { addr, ssl_ctrl_hook_slot<2>::detour }; return hook_ok(ssl_ctrl_hook_slot<2>::orig.apply());
    case 3: ssl_ctrl_hook_slot<3>::orig = { addr, ssl_ctrl_hook_slot<3>::detour }; return hook_ok(ssl_ctrl_hook_slot<3>::orig.apply());
    default: return false;
  }
}

bool install_ssl_sni_slot(std::uintptr_t addr)
{
  std::size_t slot = g_ssl_sni_slots.fetch_add(1, std::memory_order_relaxed);
  switch (slot) {
    case 0: ssl_sni_hook_slot<0>::orig = { addr, ssl_sni_hook_slot<0>::detour }; return hook_ok(ssl_sni_hook_slot<0>::orig.apply());
    case 1: ssl_sni_hook_slot<1>::orig = { addr, ssl_sni_hook_slot<1>::detour }; return hook_ok(ssl_sni_hook_slot<1>::orig.apply());
    case 2: ssl_sni_hook_slot<2>::orig = { addr, ssl_sni_hook_slot<2>::detour }; return hook_ok(ssl_sni_hook_slot<2>::orig.apply());
    case 3: ssl_sni_hook_slot<3>::orig = { addr, ssl_sni_hook_slot<3>::detour }; return hook_ok(ssl_sni_hook_slot<3>::orig.apply());
    default: return false;
  }
}

bool install_ssl_free_slot(std::uintptr_t addr)
{
  std::size_t slot = g_ssl_free_slots.fetch_add(1, std::memory_order_relaxed);
  switch (slot) {
    case 0: ssl_free_hook_slot<0>::orig = { addr, ssl_free_hook_slot<0>::detour }; return hook_ok(ssl_free_hook_slot<0>::orig.apply());
    case 1: ssl_free_hook_slot<1>::orig = { addr, ssl_free_hook_slot<1>::detour }; return hook_ok(ssl_free_hook_slot<1>::orig.apply());
    case 2: ssl_free_hook_slot<2>::orig = { addr, ssl_free_hook_slot<2>::detour }; return hook_ok(ssl_free_hook_slot<2>::orig.apply());
    case 3: ssl_free_hook_slot<3>::orig = { addr, ssl_free_hook_slot<3>::detour }; return hook_ok(ssl_free_hook_slot<3>::orig.apply());
    default: return false;
  }
}

monethook::hook<ssize_t(int, const void*, size_t, int)> o_send;
ssize_t h_send(int sockfd, const void* buf, size_t len, int flags)
{
  if (inspect_outgoing_http_payload(buf, len, "", false, "runtime_http")) {
    errno = EACCES;
    return -1;
  }
  return o_send(sockfd, buf, len, flags);
}

monethook::hook<ssize_t(int, const void*, size_t, int, const struct sockaddr*, socklen_t)> o_sendto;
ssize_t h_sendto(int sockfd, const void* buf, size_t len, int flags, const struct sockaddr* dest_addr, socklen_t addrlen)
{
  if (inspect_outgoing_http_payload(buf, len, "", false, "runtime_http")) {
    errno = EACCES;
    return -1;
  }
  return o_sendto(sockfd, buf, len, flags, dest_addr, addrlen);
}

monethook::hook<int(const char*, const char*, const struct addrinfo*, struct addrinfo**)> o_getaddrinfo;
int h_getaddrinfo(const char* node, const char* service, const struct addrinfo* hints, struct addrinfo** res)
{
  if (node && *node && dg_standalone::core::capture_webhooks()
      && dg_standalone::analyzer::is_known_exfil_host(node)) {
    std::string host_lower = to_lower_ascii(node);
    dg_standalone::extracted_endpoint ep;
    ep.url = std::string("https://") + node;
    ep.kind = (host_lower.find("discord") != std::string::npos)
        ? dg_standalone::endpoint_kind::discord_webhook
        : (host_lower.find("telegram") != std::string::npos)
            ? dg_standalone::endpoint_kind::telegram_bot_api
            : dg_standalone::endpoint_kind::relay_or_tunnel;
    ep.source_layer = "dns_getaddrinfo";
    dg_standalone::core::record_captured_webhook(ep, "getaddrinfo", false);
  }
  return o_getaddrinfo(node, service, hints, res);
}

void try_hook_native_net()
{
  if (!dg_standalone::core::hook_native_net()) {
    return;
  }

  // Hook libc send / sendto / getaddrinfo once
  if (!g_native_net_hooked.load(std::memory_order_acquire)) {
    void* h_libc = dlopen("libc.so", RTLD_LAZY | RTLD_NOLOAD);
    if (h_libc) {
      if (void* p_send = dlsym(h_libc, "send")) {
        auto addr = reinterpret_cast<std::uintptr_t>(p_send);
        if (mark_addr_hooked(addr)) {
          o_send = { addr, h_send };
          o_send.apply();
        }
      }
      if (void* p_sendto = dlsym(h_libc, "sendto")) {
        auto addr = reinterpret_cast<std::uintptr_t>(p_sendto);
        if (mark_addr_hooked(addr)) {
          o_sendto = { addr, h_sendto };
          o_sendto.apply();
        }
      }
      if (void* p_gai = dlsym(h_libc, "getaddrinfo")) {
        auto addr = reinterpret_cast<std::uintptr_t>(p_gai);
        if (mark_addr_hooked(addr)) {
          o_getaddrinfo = { addr, h_getaddrinfo };
          o_getaddrinfo.apply();
        }
      }
      dlclose(h_libc);
      g_native_net_hooked.store(true, std::memory_order_release);
      dg_standalone::core::log_info("Installed native socket/DNS hooks (send/sendto/getaddrinfo)");
    }
  }

  // Scan loaded TLS / HTTP libraries (libssl, BoringSSL, luasec ssl.so, libcurl, monetloader)
  monethook::library_map::snapshot();
  for (const auto& entry : monethook::library_map::get()) {
    std::string lower = to_lower_ascii(entry.first);
    if (lower.find("ssl") == std::string::npos
        && lower.find("conscrypt") == std::string::npos
        && lower.find("curl") == std::string::npos
        && lower.find("monetloader") == std::string::npos
        && lower.find("moonloader") == std::string::npos
        && lower.find("libmp") == std::string::npos) {
      continue;
    }

    void* h = dlopen(entry.first.c_str(), RTLD_LAZY | RTLD_NOLOAD);
    if (!h) {
      continue;
    }

    bool any_ssl = false;
    if (void* p_write = dlsym(h, "SSL_write")) {
      auto addr = reinterpret_cast<std::uintptr_t>(p_write);
      if (mark_addr_hooked(addr) && install_ssl_write_slot(addr)) {
        any_ssl = true;
      }
    }
    if (void* p_ctrl = dlsym(h, "SSL_ctrl")) {
      auto addr = reinterpret_cast<std::uintptr_t>(p_ctrl);
      if (mark_addr_hooked(addr)) {
        install_ssl_ctrl_slot(addr);
      }
    }
    if (void* p_sni = dlsym(h, "SSL_set_tlsext_host_name")) {
      auto addr = reinterpret_cast<std::uintptr_t>(p_sni);
      if (mark_addr_hooked(addr)) {
        install_ssl_sni_slot(addr);
      }
    }
    if (void* p_free = dlsym(h, "SSL_free")) {
      auto addr = reinterpret_cast<std::uintptr_t>(p_free);
      if (mark_addr_hooked(addr)) {
        install_ssl_free_slot(addr);
      }
    }

    if (any_ssl) {
      dg_standalone::core::log_info("Hooked TLS SSL_write/SNI in '%s'", entry.first.c_str());
    }
    dlclose(h);
  }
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
      if (rpc_addr >= g_samp_start && rpc_addr < g_samp_end && mark_addr_hooked(rpc_addr)) {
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
    std::string lower = to_lower_ascii(entry.first);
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
      if (mark_addr_hooked(scan_rx.second)) {
        o_samp_receiveignorerpc = { scan_rx.second, h_samp_receiveignorerpc };
        if (hook_ok(o_samp_receiveignorerpc.apply())) {
          dg_standalone::core::set_samp_tracker_active(true);
          g_samp_hooked.store(true, std::memory_order_release);
          dg_standalone::core::log_info("Hooked ReceiveIgnoreRPC in '%s' at 0x%zx",
              samp_path.c_str(), static_cast<std::size_t>(scan_rx.second));
        }
      }
    }
  } else if (void* h_samp = dlopen(samp_path.c_str(), RTLD_LAZY | RTLD_NOLOAD)) {
    if (void* sym = dlsym(h_samp, "ReceiveIgnoreRPC")) {
      auto addr = reinterpret_cast<std::uintptr_t>(sym);
      if (mark_addr_hooked(addr)) {
        o_samp_receiveignorerpc = { addr, h_samp_receiveignorerpc };
        if (hook_ok(o_samp_receiveignorerpc.apply())) {
          dg_standalone::core::set_samp_tracker_active(true);
          g_samp_hooked.store(true, std::memory_order_release);
          dg_standalone::core::log_info("Hooked exported ReceiveIgnoreRPC in '%s' at %p", samp_path.c_str(), sym);
        }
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
      if (mark_addr_hooked(scan_ng.second)) {
        g_rci_offset = rci_off;
        o_samp_netgame_ctor = { scan_ng.second, h_samp_netgame_ctor };
        o_samp_netgame_ctor.apply();
      }
    }
  }

  return g_samp_hooked.load(std::memory_order_acquire);
}

void watcher_loop()
{
  dg_standalone::core::init();
  dg_standalone::core::scan_disk_scripts();

  try_hook_native_net();

  if (detect_builtin_monetloader_guard()) {
    g_deferred_builtin.store(true, std::memory_order_release);
    dg_standalone::core::log_info("Built-in MonetLoader DialogGuard detected; deferring Lua/SAMP hooks while keeping native net monitor active");
  }

  // Poll up to ~60 seconds for dynamic libraries (libluajit-5.1.so / libsamp.so / ssl.so)
  for (int i = 0; i < 240 && !g_stop_requested.load(std::memory_order_acquire); ++i) {
    if (!g_deferred_builtin.load(std::memory_order_acquire) && detect_builtin_monetloader_guard()) {
      g_deferred_builtin.store(true, std::memory_order_release);
      dg_standalone::core::log_info("Built-in MonetLoader DialogGuard loaded later; skipping duplicate Lua/SAMP hooks");
    }

    if (!g_deferred_builtin.load(std::memory_order_acquire)) {
      if (!g_luajit_hooked.load(std::memory_order_acquire)) {
        try_hook_luajit();
      }
      if (!g_samp_hooked.load(std::memory_order_acquire)) {
        try_hook_samp();
      }
    }

    // Periodically scan for newly dlopen'd SSL/TLS libraries (e.g. LuaSec ssl.so)
    if ((i % 6) == 0) {
      try_hook_native_net();
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(250));
  }

  if (!g_luajit_hooked.load(std::memory_order_acquire)) {
    dg_standalone::core::log_info("LuaJIT runtime not detected in process; disk audit + native net monitor remain active");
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
