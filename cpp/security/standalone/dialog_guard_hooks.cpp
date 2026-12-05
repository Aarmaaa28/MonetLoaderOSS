#include "dialog_guard.h"

#include "hook/monethook.h"
#include "lua.h"
#include "raknet/BitStream.h"
#include "raknet/RakClientInterface.h"
#include "raknet/RakNetTypes.h"
#include "raknet/StringCompressor.h"
#include "rapidjson/document.h"
#include "rapidjson/istreamwrapper.h"

#include <algorithm>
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

std::string to_lower(std::string_view s)
{
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) out.push_back(static_cast<char>(std::tolower(c)));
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
  if (addr == 0) return false;
  std::lock_guard<std::mutex> lock(g_hooked_addrs_mutex);
  return g_hooked_addrs.insert(addr).second;
}

// ------ Dynamic LuaJIT C API (zero DT_NEEDED) ------
struct {
  int (*loadx)(lua_State*, lua_Reader, void*, const char*, const char*) = nullptr;
  int (*load)(lua_State*, lua_Reader, void*, const char*) = nullptr;
  int (*loadbufferx)(lua_State*, const char*, size_t, const char*, const char*) = nullptr;
  int (*loadbuffer)(lua_State*, const char*, size_t, const char*) = nullptr;
  int (*loadfilex)(lua_State*, const char*, const char*) = nullptr;
  void (*close)(lua_State*) = nullptr;
  int (*gettop)(lua_State*) = nullptr;
  void (*settop)(lua_State*, int) = nullptr;
  int (*checkstack)(lua_State*, int) = nullptr;
  int (*type)(lua_State*, int) = nullptr;
  const char* (*tolstring)(lua_State*, int, size_t*) = nullptr;
  lua_Integer (*tointeger)(lua_State*, int) = nullptr;
  int (*toboolean)(lua_State*, int) = nullptr;
  lua_CFunction (*tocfunction)(lua_State*, int) = nullptr;
  const void* (*topointer)(lua_State*, int) = nullptr;
  void (*pushnil)(lua_State*) = nullptr;
  void (*pushboolean)(lua_State*, int) = nullptr;
  void (*pushinteger)(lua_State*, lua_Integer) = nullptr;
  void (*pushlstring)(lua_State*, const char*, size_t) = nullptr;
  void (*pushstring)(lua_State*, const char*) = nullptr;
  void (*pushvalue)(lua_State*, int) = nullptr;
  void (*pushcclosure)(lua_State*, lua_CFunction, int) = nullptr;
  void (*getfield)(lua_State*, int, const char*) = nullptr;
  void (*setfield)(lua_State*, int, const char*) = nullptr;
  void (*rawgeti)(lua_State*, int, int) = nullptr;
  void (*rawset)(lua_State*, int) = nullptr;
  void (*createtable)(lua_State*, int, int) = nullptr;
  int (*getmetatable)(lua_State*, int) = nullptr;
  int (*setmetatable)(lua_State*, int) = nullptr;
  int (*pcall)(lua_State*, int, int, int) = nullptr;
  void (*call)(lua_State*, int, int) = nullptr;
  int (*resume)(lua_State*, int) = nullptr;
  int (*error)(lua_State*) = nullptr;
  int (*getstack)(lua_State*, int, lua_Debug*) = nullptr;
  int (*getinfo)(lua_State*, const char*, lua_Debug*) = nullptr;
} g_lua;

struct guarded_state {
  std::string path {};
  std::uint8_t flags { 0 }; // 0x1 = HTTP/require wrapped, 0x2 = dialog/events wrapped
};

std::mutex g_states_mutex;
std::unordered_map<lua_State*, guarded_state> g_states;
std::atomic<lua_State*> g_fast_L { nullptr };
std::atomic<std::uint8_t> g_fast_flags { 0 };
thread_local int g_load_depth = 0;
thread_local bool g_in_lua_guard = false;
thread_local lua_State* t_active_L = nullptr;

struct active_lua_scope {
  lua_State* prev;
  explicit active_lua_scope(lua_State* L) : prev(t_active_L) { t_active_L = L; }
  ~active_lua_scope() { t_active_L = prev; }
};

bool has_lua_wrap_api()
{
  return g_lua.gettop && g_lua.settop && g_lua.type && g_lua.tolstring
      && g_lua.tointeger && g_lua.toboolean && g_lua.pushnil && g_lua.pushboolean
      && g_lua.pushinteger && g_lua.pushlstring && g_lua.pushstring && g_lua.pushvalue
      && g_lua.pushcclosure && g_lua.getfield && g_lua.setfield && g_lua.rawset
      && g_lua.createtable && g_lua.getmetatable && g_lua.setmetatable && g_lua.pcall;
}

std::string_view clean_script_path(std::string_view s)
{
  if (!s.empty() && s.front() == '@') s.remove_prefix(1);
  if (s.empty() || s.front() == '=' || s.front() == '<'
      || s == "lua_call" || s == "lua_pcall" || s == "lua_resume" || s == "lua_state"
      || s == "SSL_write" || s == "send" || s == "sendto"
      || dg_standalone::core::is_lib_path(s)) {
    return {};
  }
  return s;
}

std::string resolve_script_path(lua_State* L, std::string_view hint = {}, int call_nargs = -1)
{
  if (auto c = clean_script_path(hint); !c.empty()) return std::string(c);

  if (L && g_lua.getstack && g_lua.getinfo) {
    if (call_nargs >= 0 && g_lua.gettop && g_lua.type && g_lua.pushvalue
        && g_lua.gettop(L) >= call_nargs + 1
        && (!g_lua.checkstack || g_lua.checkstack(L, 2))
        && g_lua.type(L, -(call_nargs + 1)) == LUA_TFUNCTION) {
      g_lua.pushvalue(L, -(call_nargs + 1));
      lua_Debug ar {};
      if (g_lua.getinfo(L, ">S", &ar) && ar.source) {
        if (auto c = clean_script_path(ar.source); !c.empty()) return std::string(c);
      }
    }
    for (int lvl = 0; lvl < 8; ++lvl) {
      lua_Debug ar {};
      if (!g_lua.getstack(L, lvl, &ar)) break;
      if (g_lua.getinfo(L, "S", &ar) && ar.source) {
        if (auto c = clean_script_path(ar.source); !c.empty()) return std::string(c);
      }
    }
  }

  if (L) {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    if (auto it = g_states.find(L); it != g_states.end() && !clean_script_path(it->second.path).empty()) {
      return it->second.path;
    }
  }
  return hint.empty() ? std::string("lua_state") : std::string(hint);
}

int call_orig_pcall(lua_State* L, int nargs, int nresults, int errfunc);

// ------ Lua Runtime Wrappers (Dialog + HTTP + Socket) ------

int lua_dg_sampHasDialogRespond(lua_State* L)
{
  if (dg_standalone::core::should_protect_active_dialog() && dg_standalone::core::protect_clientside_api()) {
    lua_Integer did = g_lua.gettop(L) >= 1 ? g_lua.tointeger(L, 1) : 0;
    dg_standalone::core::record_blocked_event(resolve_script_path(L), static_cast<std::uint16_t>(did), false);
    g_lua.pushboolean(L, 0);
    g_lua.pushinteger(L, 0);
    g_lua.pushinteger(L, 0);
    g_lua.pushstring(L, "");
    return 4;
  }
  int nargs = g_lua.gettop(L);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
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
      && dg_standalone::core::protect_clientside_api() && dg_standalone::core::should_protect_active_dialog()) {
    dg_standalone::core::record_blocked_event(resolve_script_path(L), 0, false);
    return 0;
  }
  int nargs = g_lua.gettop(L);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  call_orig_pcall(L, nargs, LUA_MULTRET, 0);
  return g_lua.gettop(L) - nargs;
}

int lua_dg_sampGetDialogEditboxText(lua_State* L)
{
  if (dg_standalone::core::should_protect_active_dialog() && dg_standalone::core::protect_clientside_api()) {
    dg_standalone::core::record_blocked_event(resolve_script_path(L), 0, false);
    g_lua.pushstring(L, "");
    return 1;
  }
  int nargs = g_lua.gettop(L);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    g_lua.settop(L, nargs);
    g_lua.pushstring(L, "");
    return 1;
  }
  return g_lua.gettop(L) - nargs;
}

bool call_sanitized_onSendRpc(lua_State* L, int orig_fn_idx, int rpc_id, int nargs)
{
  g_lua.getfield(L, LUA_GLOBALSINDEX, "raknetNewBitStream");
  if (g_lua.type(L, -1) != LUA_TFUNCTION || call_orig_pcall(L, 0, 1, 0) != LUA_OK) {
    g_lua.settop(L, -2);
    return false;
  }
  int bs_idx = g_lua.gettop(L);

  auto write_field = [&](const char* fn, auto push_val) {
    g_lua.getfield(L, LUA_GLOBALSINDEX, fn);
    if (g_lua.type(L, -1) == LUA_TFUNCTION) {
      g_lua.pushvalue(L, bs_idx);
      push_val();
      call_orig_pcall(L, 2, 0, 0);
    } else {
      g_lua.settop(L, -2);
    }
  };

  std::uint16_t did = 0;
  if (nargs >= 2 && g_lua.type(L, 2) == LUA_TUSERDATA) {
    g_lua.getfield(L, LUA_GLOBALSINDEX, "raknetBitStreamResetReadPointer");
    if (g_lua.type(L, -1) == LUA_TFUNCTION) { g_lua.pushvalue(L, 2); call_orig_pcall(L, 1, 0, 0); }
    else g_lua.settop(L, -2);
    g_lua.getfield(L, LUA_GLOBALSINDEX, "raknetBitStreamReadInt16");
    if (g_lua.type(L, -1) == LUA_TFUNCTION) {
      g_lua.pushvalue(L, 2);
      if (call_orig_pcall(L, 1, 1, 0) == LUA_OK) did = static_cast<std::uint16_t>(g_lua.tointeger(L, -1));
      g_lua.settop(L, -2);
    } else g_lua.settop(L, -2);
    g_lua.getfield(L, LUA_GLOBALSINDEX, "raknetBitStreamResetReadPointer");
    if (g_lua.type(L, -1) == LUA_TFUNCTION) { g_lua.pushvalue(L, 2); call_orig_pcall(L, 1, 0, 0); }
    else g_lua.settop(L, -2);
  }

  write_field("raknetBitStreamWriteInt16", [&]() { g_lua.pushinteger(L, did); });
  write_field("raknetBitStreamWriteInt8", [&]() { g_lua.pushinteger(L, 0); });
  write_field("raknetBitStreamWriteInt16", [&]() { g_lua.pushinteger(L, 0); });
  write_field("raknetBitStreamWriteInt8", [&]() { g_lua.pushinteger(L, 10); });
  write_field("raknetBitStreamWriteString", [&]() { g_lua.pushstring(L, "[REDACTED]"); });

  g_lua.pushvalue(L, orig_fn_idx);
  g_lua.pushinteger(L, rpc_id);
  g_lua.pushvalue(L, bs_idx);
  for (int i = 3; i <= nargs; ++i) g_lua.pushvalue(L, i);
  call_orig_pcall(L, nargs, 0, 0);

  g_lua.getfield(L, LUA_GLOBALSINDEX, "raknetDeleteBitStream");
  if (g_lua.type(L, -1) == LUA_TFUNCTION) { g_lua.pushvalue(L, bs_idx); call_orig_pcall(L, 1, 0, 0); }
  else g_lua.settop(L, -2);
  g_lua.settop(L, bs_idx - 1);
  return true;
}

int lua_dg_onSendRpc_wrapper(lua_State* L)
{
  int nargs = g_lua.gettop(L);
  if (nargs >= 1 && g_lua.type(L, 1) == LUA_TNUMBER && static_cast<int>(g_lua.tointeger(L, 1)) == RakNet::RPC_DialogResponse
      && dg_standalone::core::should_protect_active_dialog()) {
    if (dg_standalone::core::get_action() == dg_standalone::guard_action::redact) {
      dg_standalone::core::record_blocked_event(resolve_script_path(L), 0, true);
      call_sanitized_onSendRpc(L, lua_upvalueindex(1), RakNet::RPC_DialogResponse, nargs);
      return 0;
    }
    dg_standalone::core::record_blocked_event(resolve_script_path(L), 0, false);
    return 0;
  }

  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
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
      for (int i = 3; i <= nargs; ++i) g_lua.pushvalue(L, i);
      call_orig_pcall(L, nargs, LUA_MULTRET, 0);
      return g_lua.gettop(L) - wrapped_idx;
    }
  }
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  call_orig_pcall(L, nargs, LUA_MULTRET, 0);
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
    call_orig_pcall(L, 3, 0, 0);
    return 0;
  }
  g_lua.pushvalue(L, 2);
  g_lua.pushvalue(L, 3);
  g_lua.rawset(L, 1);
  return 0;
}

bool check_and_record_url(lua_State* L, std::string_view raw, std::string_view layer)
{
  if (raw.empty()) return false;
  auto eps = dg_standalone::core::extract_endpoints(raw, layer);
  if (eps.empty() && (raw.find("http://") != std::string_view::npos || raw.find("https://") != std::string_view::npos)) {
    eps.push_back({ dg_standalone::endpoint_kind::generic_http, std::string(raw), {}, std::string(layer) });
  }
  bool block = false;
  std::string label = resolve_script_path(L);
  for (const auto& ep : eps) {
    bool blk = dg_standalone::core::should_block_endpoint(ep);
    if (dg_standalone::core::capture_webhooks() || blk) {
      dg_standalone::core::record_captured_webhook(ep, label, blk);
    }
    if (blk) block = true;
  }
  return block;
}

int lua_dg_http_fn_wrapper(lua_State* L)
{
  int nargs = g_lua.gettop(L);
  int saved_top = nargs;
  bool should_block = false;

  auto check_str = [&](int idx) {
    if (g_lua.type(L, idx) == LUA_TSTRING) {
      size_t len = 0;
      const char* s = g_lua.tolstring(L, idx, &len);
      if (s && len > 0 && check_and_record_url(L, std::string_view(s, len), "lua_http")) should_block = true;
    }
  };

  for (int idx = 1; idx <= std::min(nargs, 3); ++idx) {
    int t = g_lua.type(L, idx);
    if (t == LUA_TSTRING) {
      check_str(idx);
    } else if (t == LUA_TTABLE) {
      g_lua.getfield(L, idx, "url"); check_str(-1); g_lua.settop(L, saved_top);
      g_lua.getfield(L, idx, "uri"); check_str(-1); g_lua.settop(L, saved_top);
      if (g_lua.rawgeti) { g_lua.rawgeti(L, idx, 1); check_str(-1); g_lua.settop(L, saved_top); }
      g_lua.getfield(L, idx, "host");
      if (g_lua.type(L, -1) == LUA_TSTRING) {
        size_t hl = 0, pl = 0;
        const char* hs = g_lua.tolstring(L, -1, &hl);
        g_lua.getfield(L, idx, "path");
        const char* ps = (g_lua.type(L, -1) == LUA_TSTRING) ? g_lua.tolstring(L, -1, &pl) : nullptr;
        if (hs && hl > 0) {
          std::string u = std::string("https://") + std::string(hs, hl) + (ps && pl > 0 ? std::string(ps, pl) : std::string("/"));
          if (check_and_record_url(L, u, "lua_http")) should_block = true;
        }
      }
      g_lua.settop(L, saved_top);
    }
  }

  if (should_block) {
    g_lua.pushnil(L);
    g_lua.pushstring(L, "[DialogGuard] Blocked webhook exfiltration URL");
    return 2;
  }

  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    size_t elen = 0;
    const char* err = g_lua.tolstring(L, -1, &elen);
    std::string msg = err ? std::string(err, elen) : std::string("HTTP call failed");
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    g_lua.pushlstring(L, msg.data(), msg.size());
    return 2;
  }
  return g_lua.gettop(L) - nargs;
}

// Per-connection host & split-buffer HTTP header assembly (handles LuaSocket sendrequestline + sendheaders)
std::mutex g_conn_mutex;
std::unordered_map<std::uintptr_t, std::string> g_conn_host;
std::unordered_map<std::uintptr_t, std::string> g_pending_http;

void set_conn_host(std::uintptr_t key, std::string_view host)
{
  if (!key || host.empty()) return;
  std::lock_guard<std::mutex> lock(g_conn_mutex);
  if (g_conn_host.size() > 2048) g_conn_host.clear();
  g_conn_host[key] = std::string(host);
}

void clear_conn_state(std::uintptr_t key)
{
  if (!key) return;
  std::lock_guard<std::mutex> lock(g_conn_mutex);
  g_conn_host.erase(key);
  g_pending_http.erase(key);
}

bool fast_looks_like_http_reqline(const void* buf, std::size_t len)
{
  if (!buf || len < 10) return false;
  const auto* p = static_cast<const unsigned char*>(buf);
  return (p[0] == 'P' && p[1] == 'O' && p[2] == 'S' && p[3] == 'T' && p[4] == ' ')
      || (p[0] == 'G' && p[1] == 'E' && p[2] == 'T' && p[3] == ' ')
      || (p[0] == 'P' && p[1] == 'U' && p[2] == 'T' && p[3] == ' ')
      || (p[0] == 'P' && p[1] == 'A' && p[2] == 'T' && p[3] == 'C' && p[4] == 'H')
      || (p[0] == 'D' && p[1] == 'E' && p[2] == 'L' && p[3] == 'E' && p[4] == 'T')
      || (p[0] == 'H' && p[1] == 'E' && p[2] == 'A' && p[3] == 'D' && p[4] == ' ');
}

bool inspect_conn_http_buffer(std::uintptr_t conn_key, const void* buf, std::size_t len, bool is_tls, std::string_view layer, std::string_view ctx)
{
  if (!buf || len == 0) return false;
  std::string_view sv(static_cast<const char*>(buf), std::min<std::size_t>(len, 16384));

  std::string host;
  std::string combined;
  bool has_req = fast_looks_like_http_reqline(buf, len);
  {
    std::lock_guard<std::mutex> lock(g_conn_mutex);
    if (auto hit = g_conn_host.find(conn_key); hit != g_conn_host.end()) host = hit->second;
    if (has_req) {
      if (conn_key != 0 && sv.find("\r\n\r\n") == std::string_view::npos && sv.find("\n\n") == std::string_view::npos) {
        if (g_pending_http.size() > 1024) g_pending_http.clear();
        g_pending_http[conn_key] = std::string(sv.substr(0, std::min<std::size_t>(sv.size(), 2048)));
      } else if (conn_key != 0) {
        g_pending_http.erase(conn_key);
      }
      combined.assign(sv);
    } else if (conn_key != 0) {
      auto pit = g_pending_http.find(conn_key);
      if (pit == g_pending_http.end()) return false;
      pit->second.append(sv.data(), std::min<std::size_t>(sv.size(), 4096 - std::min<std::size_t>(pit->second.size(), 4096)));
      combined = pit->second;
      if (combined.find("\r\n\r\n") != std::string::npos || combined.find("\n\n") != std::string::npos || combined.size() >= 4096) {
        g_pending_http.erase(pit);
      }
    } else {
      return false;
    }
  }

  auto eps = dg_standalone::core::analyze_http_payload(combined, host, is_tls, layer);
  bool block = false;
  for (const auto& ep : eps) {
    bool blk = dg_standalone::core::should_block_endpoint(ep);
    if (dg_standalone::core::capture_webhooks() || blk) dg_standalone::core::record_captured_webhook(ep, ctx, blk);
    if (blk) block = true;
  }
  return block;
}

std::uintptr_t lua_obj_key(lua_State* L, int idx)
{
  return (g_lua.topointer && g_lua.gettop(L) >= idx) ? reinterpret_cast<std::uintptr_t>(g_lua.topointer(L, idx)) : 0;
}

int lua_dg_sock_connect_sni_wrapper(lua_State* L)
{
  int nargs = g_lua.gettop(L);
  if (nargs >= 2 && g_lua.type(L, 2) == LUA_TSTRING) {
    size_t len = 0;
    const char* host = g_lua.tolstring(L, 2, &len);
    if (host && len > 0) set_conn_host(lua_obj_key(L, 1), std::string_view(host, len));
  }
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    g_lua.pushstring(L, "connect/sni failed");
    return 2;
  }
  return g_lua.gettop(L) - nargs;
}

int lua_dg_sock_send_wrapper(lua_State* L)
{
  int nargs = g_lua.gettop(L);
  if (nargs >= 2 && g_lua.type(L, 2) == LUA_TSTRING) {
    size_t len = 0;
    const char* data = g_lua.tolstring(L, 2, &len);
    if (data && inspect_conn_http_buffer(lua_obj_key(L, 1), data, len, true, "lua_sock_send", resolve_script_path(L))) {
      g_lua.pushnil(L);
      g_lua.pushstring(L, "closed");
      return 2;
    }
  }
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    g_lua.pushstring(L, "send failed");
    return 2;
  }
  return g_lua.gettop(L) - nargs;
}

void wrap_socket_metatable(lua_State* L, int mt_idx)
{
  if (!L || g_lua.type(L, mt_idx) != LUA_TTABLE) return;
  if (mt_idx < 0) mt_idx = g_lua.gettop(L) + mt_idx + 1;
  int saved_top = g_lua.gettop(L);

  auto wrap_methods_tbl = [&](int tbl_idx) {
    int base = g_lua.gettop(L);
    auto patch = [&](const char* method, lua_CFunction fn) {
      g_lua.getfield(L, tbl_idx, method);
      if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != fn)) {
        g_lua.pushcclosure(L, fn, 1);
        g_lua.setfield(L, tbl_idx, method);
      }
      g_lua.settop(L, base);
    };
    patch("send", lua_dg_sock_send_wrapper);
    patch("connect", lua_dg_sock_connect_sni_wrapper);
    patch("sni", lua_dg_sock_connect_sni_wrapper);
  };

  g_lua.getfield(L, mt_idx, "__index");
  if (g_lua.type(L, -1) == LUA_TTABLE) wrap_methods_tbl(g_lua.gettop(L));
  g_lua.settop(L, saved_top);
  wrap_methods_tbl(mt_idx);
  g_lua.settop(L, saved_top);
}

void patch_socket_metatables(lua_State* L)
{
  if (!L) return;
  int saved_top = g_lua.gettop(L);
  for (const char* mt_name : { "SSL:Connection", "tcp{client}", "tcp{master}", "tcp{server}" }) {
    g_lua.getfield(L, LUA_REGISTRYINDEX, mt_name);
    if (g_lua.type(L, -1) == LUA_TTABLE) wrap_socket_metatable(L, -1);
    g_lua.settop(L, saved_top);
  }
}

int lua_dg_sock_factory_wrapper(lua_State* L)
{
  int nargs = g_lua.gettop(L);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    return 0;
  }
  int nres = g_lua.gettop(L) - nargs;
  if (nres >= 1 && g_lua.getmetatable(L, nargs + 1) != 0) {
    wrap_socket_metatable(L, -1);
    g_lua.settop(L, nargs + nres);
  }
  return nres;
}

void wrap_http_module_table(lua_State* L, int tbl_idx)
{
  if (!L || g_lua.type(L, tbl_idx) != LUA_TTABLE) return;
  if (tbl_idx < 0) tbl_idx = g_lua.gettop(L) + tbl_idx + 1;
  int saved_top = g_lua.gettop(L);

  for (const char* m : { "request", "post", "get", "put", "patch", "delete", "head", "POST", "GET" }) {
    g_lua.getfield(L, tbl_idx, m);
    if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_dg_http_fn_wrapper)) {
      g_lua.pushcclosure(L, lua_dg_http_fn_wrapper, 1);
      g_lua.setfield(L, tbl_idx, m);
    }
    g_lua.settop(L, saved_top);
  }
  for (const char* f : { "tcp", "tcp4", "tcp6", "wrap", "create" }) {
    g_lua.getfield(L, tbl_idx, f);
    if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_dg_sock_factory_wrapper)) {
      g_lua.pushcclosure(L, lua_dg_sock_factory_wrapper, 1);
      g_lua.setfield(L, tbl_idx, f);
    }
    g_lua.settop(L, saved_top);
  }
  for (const char* sub : { "https_socket", "http_socket", "http" }) {
    g_lua.getfield(L, tbl_idx, sub);
    if (g_lua.type(L, -1) == LUA_TTABLE) wrap_http_module_table(L, -1);
    g_lua.settop(L, saved_top);
  }
}

int lua_dg_require_wrapper(lua_State* L)
{
  int nargs = g_lua.gettop(L);
  std::string mod;
  if (nargs >= 1 && g_lua.type(L, 1) == LUA_TSTRING) {
    size_t len = 0;
    const char* s = g_lua.tolstring(L, 1, &len);
    if (s && len > 0) mod = to_lower(std::string_view(s, len));
  }

  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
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
    bool wrap = (mod.find("http") != std::string::npos || mod.find("requests") != std::string::npos
        || mod.find("ssl") != std::string::npos || mod.find("socket") != std::string::npos
        || mod.find("copas") != std::string::npos || mod.find("curl") != std::string::npos
        || mod.find("fetch") != std::string::npos);
    if (!wrap) {
      int saved = g_lua.gettop(L);
      g_lua.getfield(L, nargs + 1, "request");
      bool has_req = (g_lua.type(L, -1) == LUA_TFUNCTION);
      g_lua.settop(L, saved);
      g_lua.getfield(L, nargs + 1, "post");
      bool has_post = (g_lua.type(L, -1) == LUA_TFUNCTION);
      g_lua.settop(L, saved);
      wrap = has_req || has_post;
    }
    if (wrap) {
      wrap_http_module_table(L, nargs + 1);
      patch_socket_metatables(L);
    }
  }
  return nres;
}

void install_lua_state_guards(lua_State* L, std::string_view hint, int call_nargs = -1)
{
  if (!L || !has_lua_wrap_api() || !dg_standalone::core::is_enabled() || g_in_lua_guard) return;

  std::string resolved = resolve_script_path(L, hint, call_nargs);
  bool has_real_path = !clean_script_path(resolved).empty();
  std::uint8_t prev_flags = 0;
  std::string prev_path;
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    if (auto it = g_states.find(L); it != g_states.end()) {
      prev_flags = it->second.flags;
      prev_path = it->second.path;
      if ((prev_flags & 0x3u) == 0x3u && (!has_real_path || prev_path == resolved)) return;
    }
  }

  g_in_lua_guard = true;
  if (g_lua.checkstack) g_lua.checkstack(L, 8);
  int saved_top = g_lua.gettop(L);
  auto wrap_global = [&](const char* name, lua_CFunction fn) -> bool {
    g_lua.getfield(L, LUA_GLOBALSINDEX, name);
    if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != fn)) {
      g_lua.pushcclosure(L, fn, 1);
      g_lua.setfield(L, LUA_GLOBALSINDEX, name);
      return true;
    }
    g_lua.settop(L, saved_top);
    return false;
  };
  auto has_global_fn = [&](const char* name) -> bool {
    g_lua.getfield(L, LUA_GLOBALSINDEX, name);
    bool ok = (g_lua.type(L, -1) == LUA_TFUNCTION);
    g_lua.settop(L, saved_top);
    return ok;
  };

  std::uint8_t added_flags = 0;
  if ((prev_flags & 0x1u) == 0) {
    bool wrapped_http = wrap_global("require", lua_dg_require_wrapper);
    wrapped_http |= wrap_global("asyncHttpRequest", lua_dg_http_fn_wrapper);
    wrapped_http |= wrap_global("downloadUrlToFile", lua_dg_http_fn_wrapper);

    g_lua.getfield(L, LUA_GLOBALSINDEX, "package");
    if (g_lua.type(L, -1) == LUA_TTABLE) {
      g_lua.getfield(L, -1, "loaded");
      if (g_lua.type(L, -1) == LUA_TTABLE) {
        for (const char* mod : { "requests", "socket.http", "ssl.https", "copas", "copas.http", "http.request", "socket", "socket.core", "ssl", "ssl.core" }) {
          g_lua.getfield(L, -1, mod);
          if (g_lua.type(L, -1) == LUA_TTABLE) { wrap_http_module_table(L, -1); wrapped_http = true; }
          g_lua.settop(L, saved_top + 2);
        }
      }
    }
    g_lua.settop(L, saved_top);
    patch_socket_metatables(L);
    if (wrapped_http || has_global_fn("require")) added_flags |= 0x1u;
  }

  if ((prev_flags & 0x2u) == 0
      && (has_global_fn("addEventHandler") || has_global_fn("sampHasDialogRespond")
          || has_global_fn("sampGetCurrentDialogEditboxText") || has_global_fn("onSendRpc"))) {
    wrap_global("sampHasDialogRespond", lua_dg_sampHasDialogRespond);
    wrap_global("sampSetDialogClientside", lua_dg_sampSetDialogClientside);
    wrap_global("sampGetCurrentDialogEditboxText", lua_dg_sampGetDialogEditboxText);
    wrap_global("addEventHandler", lua_dg_addEventHandler);
    wrap_global("onSendRpc", lua_dg_onSendRpc_wrapper);

    if (g_lua.getmetatable(L, LUA_GLOBALSINDEX) != 0 && g_lua.type(L, -1) == LUA_TTABLE) {
      g_lua.getfield(L, -1, "__newindex");
      if (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_dg_global_newindex) {
        g_lua.pushcclosure(L, lua_dg_global_newindex, 1);
        g_lua.setfield(L, -2, "__newindex");
      }
      g_lua.settop(L, saved_top);
    } else {
      g_lua.settop(L, saved_top);
      g_lua.createtable(L, 0, 1);
      g_lua.pushnil(L);
      g_lua.pushcclosure(L, lua_dg_global_newindex, 1);
      g_lua.setfield(L, -2, "__newindex");
      g_lua.setmetatable(L, LUA_GLOBALSINDEX);
    }
    added_flags |= 0x2u;
  }

  g_lua.settop(L, saved_top);
  g_in_lua_guard = false;

  std::uint8_t total_flags = static_cast<std::uint8_t>(prev_flags | added_flags);
  if (total_flags == 0 && !has_real_path) return;

  bool upgraded_path = false;
  std::string logged_path;
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    if (g_states.size() > 512) g_states.clear();
    auto& entry = g_states[L];
    if (has_real_path && entry.path != resolved) {
      entry.path = resolved;
      upgraded_path = true;
    } else if (entry.path.empty()) {
      entry.path = resolved;
    }
    entry.flags |= added_flags;
    logged_path = entry.path;
    if ((entry.flags & 0x3u) == 0x3u && !clean_script_path(entry.path).empty()) {
      g_fast_L.store(L, std::memory_order_release);
      g_fast_flags.store(entry.flags, std::memory_order_release);
    }
  }

  if ((added_flags != 0 || upgraded_path) && (has_real_path || (total_flags & 0x2u) != 0 || call_nargs < 0)) {
    dg_standalone::core::log_info("Installed DialogGuard wrappers on lua_State=%p (%s)",
        static_cast<void*>(L), logged_path.c_str());
  }
}

// ------ LuaJIT Hook Trampolines ------

struct memory_reader_ctx { const char* data; size_t size; bool done; };
const char* memory_lua_reader(lua_State*, void* ud, size_t* size)
{
  auto* ctx = static_cast<memory_reader_ctx*>(ud);
  if (!ctx || ctx->done || ctx->size == 0) { if (size) *size = 0; return nullptr; }
  ctx->done = true;
  if (size) *size = ctx->size;
  return ctx->data;
}

std::string drain_lua_reader(lua_State* L, lua_Reader reader, void* data)
{
  constexpr std::size_t kMaxDrain = 32u * 1024u * 1024u;
  std::string buf;
  for (;;) {
    size_t sz = 0;
    const char* chunk = reader(L, data, &sz);
    if (!chunk || sz == 0) break;
    std::size_t take = std::min(sz, kMaxDrain - buf.size());
    buf.append(chunk, take);
    if (buf.size() >= kMaxDrain) break;
  }
  return buf;
}

bool check_runtime_chunk(lua_State* L, const char* buff, size_t sz, std::string_view label, dg_standalone::inspection_result& res_out)
{
  if (dg_standalone::core::is_lib_path(label)) return true;
  res_out = dg_standalone::core::inspect_buffer(buff, sz, label);
  if (res_out.suspicious) {
    dg_standalone::core::log_warn("Runtime flagged '%.*s' (sha256=%s, obf=%s, reason=%s)",
        static_cast<int>(label.size()), label.data(), res_out.sha256_hex.c_str(),
        res_out.obfuscator_hint.empty() ? "none" : res_out.obfuscator_hint.c_str(), res_out.reason.c_str());
    if (dg_standalone::core::auto_block_suspicious() && g_lua.pushlstring) {
      dg_standalone::core::show_toast(true, "DialogGuard blocked a suspicious script!");
      std::string err = "[DialogGuard] Blocked suspicious script: " + res_out.reason;
      g_lua.pushlstring(L, err.data(), err.size());
      return false;
    }
  }
  return true;
}

void finish_lua_load(lua_State* L, int st, std::string_view label, const std::string& sha256_hex)
{
  if (st == LUA_OK && !dg_standalone::core::is_lib_path(label) && !dg_standalone::core::is_chunk_trusted(label, sha256_hex)) {
    install_lua_state_guards(L, label);
  }
  --g_load_depth;
}

monethook::hook<int(lua_State*, lua_Reader, void*, const char*, const char*)> o_lua_loadx;
int h_lua_loadx(lua_State* L, lua_Reader reader, void* data, const char* chunkname, const char* mode)
{
  if (g_load_depth > 0 || !reader) return o_lua_loadx(L, reader, data, chunkname, mode);
  ++g_load_depth;
  std::string_view raw_name = chunkname ? std::string_view(chunkname) : std::string_view("<buffer>");
  std::string_view label = (!raw_name.empty() && raw_name.front() == '@') ? raw_name.substr(1) : raw_name;
  std::string raw = drain_lua_reader(L, reader, data);
  dg_standalone::inspection_result res;
  if (!check_runtime_chunk(L, raw.data(), raw.size(), label, res)) { --g_load_depth; return LUA_ERRSYNTAX; }
  memory_reader_ctx ctx { raw.data(), raw.size(), false };
  int st = o_lua_loadx(L, memory_lua_reader, &ctx, chunkname, mode);
  finish_lua_load(L, st, label, res.sha256_hex);
  return st;
}

monethook::hook<int(lua_State*, lua_Reader, void*, const char*)> o_lua_load;
int h_lua_load(lua_State* L, lua_Reader reader, void* data, const char* chunkname)
{
  if (g_load_depth > 0 || !reader) return o_lua_load(L, reader, data, chunkname);
  ++g_load_depth;
  std::string_view raw_name = chunkname ? std::string_view(chunkname) : std::string_view("<buffer>");
  std::string_view label = (!raw_name.empty() && raw_name.front() == '@') ? raw_name.substr(1) : raw_name;
  std::string raw = drain_lua_reader(L, reader, data);
  dg_standalone::inspection_result res;
  if (!check_runtime_chunk(L, raw.data(), raw.size(), label, res)) { --g_load_depth; return LUA_ERRSYNTAX; }
  memory_reader_ctx ctx { raw.data(), raw.size(), false };
  int st = o_lua_load(L, memory_lua_reader, &ctx, chunkname);
  finish_lua_load(L, st, label, res.sha256_hex);
  return st;
}

monethook::hook<int(lua_State*, const char*, size_t, const char*, const char*)> o_luaL_loadbufferx;
int h_luaL_loadbufferx(lua_State* L, const char* buff, size_t sz, const char* name, const char* mode)
{
  if (g_load_depth > 0) return o_luaL_loadbufferx(L, buff, sz, name, mode);
  ++g_load_depth;
  std::string_view raw_name = name ? std::string_view(name) : std::string_view("<buffer>");
  std::string_view label = (!raw_name.empty() && raw_name.front() == '@') ? raw_name.substr(1) : raw_name;
  dg_standalone::inspection_result res;
  if (!check_runtime_chunk(L, buff, sz, label, res)) { --g_load_depth; return LUA_ERRSYNTAX; }
  int st = o_luaL_loadbufferx(L, buff, sz, name, mode);
  finish_lua_load(L, st, label, res.sha256_hex);
  return st;
}

monethook::hook<int(lua_State*, const char*, size_t, const char*)> o_luaL_loadbuffer;
int h_luaL_loadbuffer(lua_State* L, const char* buff, size_t sz, const char* name)
{
  if (g_load_depth > 0) return o_luaL_loadbuffer(L, buff, sz, name);
  ++g_load_depth;
  std::string_view raw_name = name ? std::string_view(name) : std::string_view("<buffer>");
  std::string_view label = (!raw_name.empty() && raw_name.front() == '@') ? raw_name.substr(1) : raw_name;
  dg_standalone::inspection_result res;
  if (!check_runtime_chunk(L, buff, sz, label, res)) { --g_load_depth; return LUA_ERRSYNTAX; }
  int st = o_luaL_loadbuffer(L, buff, sz, name);
  finish_lua_load(L, st, label, res.sha256_hex);
  return st;
}

monethook::hook<int(lua_State*, const char*, const char*)> o_luaL_loadfilex;
int h_luaL_loadfilex(lua_State* L, const char* filename, const char* mode)
{
  if (g_load_depth > 0 || !filename) return o_luaL_loadfilex(L, filename, mode);
  ++g_load_depth;
  dg_standalone::inspection_result res;
  if (!dg_standalone::core::is_lib_path(filename)) {
    res = dg_standalone::core::inspect_file(filename);
    if (res.suspicious && dg_standalone::core::auto_block_suspicious() && g_lua.pushlstring) {
      dg_standalone::core::show_toast(true, "DialogGuard blocked a suspicious Lua file!");
      std::string err = "[DialogGuard] Blocked suspicious file: " + res.reason;
      g_lua.pushlstring(L, err.data(), err.size());
      --g_load_depth;
      return LUA_ERRSYNTAX;
    }
  }
  int st = o_luaL_loadfilex(L, filename, mode);
  finish_lua_load(L, st, filename, res.sha256_hex);
  return st;
}

monethook::hook<int(lua_State*, int, int, int)> o_lua_pcall;
int call_orig_pcall(lua_State* L, int nargs, int nresults, int errfunc)
{
  return o_lua_pcall.applied() ? o_lua_pcall(L, nargs, nresults, errfunc) : g_lua.pcall(L, nargs, nresults, errfunc);
}

int h_lua_pcall(lua_State* L, int nargs, int nresults, int errfunc)
{
  if (!g_in_lua_guard && L && !(L == g_fast_L.load(std::memory_order_relaxed) && g_fast_flags.load(std::memory_order_relaxed) == 0x3u)) {
    install_lua_state_guards(L, "lua_pcall", nargs);
  }
  active_lua_scope scope(L);
  return o_lua_pcall(L, nargs, nresults, errfunc);
}

monethook::hook<int(lua_State*, int)> o_lua_resume;
int h_lua_resume(lua_State* L, int narg)
{
  if (!g_in_lua_guard && L && !(L == g_fast_L.load(std::memory_order_relaxed) && g_fast_flags.load(std::memory_order_relaxed) == 0x3u)) {
    install_lua_state_guards(L, "lua_resume", narg);
  }
  active_lua_scope scope(L);
  return o_lua_resume(L, narg);
}

monethook::hook<void(lua_State*, int, int)> o_lua_call;
void h_lua_call(lua_State* L, int nargs, int nresults)
{
  if (!g_in_lua_guard && L && !(L == g_fast_L.load(std::memory_order_relaxed) && g_fast_flags.load(std::memory_order_relaxed) == 0x3u)) {
    install_lua_state_guards(L, "lua_call", nargs);
  }
  active_lua_scope scope(L);
  o_lua_call(L, nargs, nresults);
}

monethook::hook<void(lua_State*)> o_lua_close;
void h_lua_close(lua_State* L)
{
  if (g_fast_L.load(std::memory_order_relaxed) == L) {
    g_fast_L.store(nullptr, std::memory_order_relaxed);
    g_fast_flags.store(0, std::memory_order_relaxed);
  }
  { std::lock_guard<std::mutex> lock(g_states_mutex); g_states.erase(L); }
  o_lua_close(L);
}

bool detect_builtin_monetloader_guard()
{
  if (dlsym(RTLD_DEFAULT, "monetloader_dialog_guard_version") != nullptr) return true;
  monethook::library_map::snapshot();
  for (const auto& e : monethook::library_map::get()) {
    std::string l = to_lower(e.first);
    if (l.find("monetloader") != std::string::npos || l.find("libmp") != std::string::npos) {
      if (void* h = dlopen(e.first.c_str(), RTLD_LAZY | RTLD_NOLOAD)) {
        bool found = dlsym(h, "monetloader_dialog_guard_version") != nullptr;
        dlclose(h);
        if (found) return true;
      }
    }
  }
  return false;
}

bool try_hook_luajit()
{
  if (g_luajit_hooked.load(std::memory_order_acquire) || !dg_standalone::core::hook_luajit_runtime()) return false;

  monethook::library_map::snapshot();
  for (int pass = 0; pass < 2; ++pass) {
    for (const auto& entry : monethook::library_map::get()) {
      std::string l = to_lower(entry.first);
      if (l.find("dialogguard") != std::string::npos) continue;
      if (pass == 0) {
        if (l.find("luajit") == std::string::npos && l.find("liblua") == std::string::npos
            && l.find("monetloader") == std::string::npos && l.find("moonloader") == std::string::npos
            && l.find("libmp") == std::string::npos) continue;
      } else {
        if (l.find("/system/") != std::string::npos || l.find("/vendor/") != std::string::npos
            || l.find("/apex/") != std::string::npos || l.find(".so") == std::string::npos) continue;
      }

      void* h = dlopen(entry.first.c_str(), RTLD_LAZY | RTLD_NOLOAD);
      if (!h) continue;

      g_lua.loadx = reinterpret_cast<decltype(g_lua.loadx)>(dlsym(h, "lua_loadx"));
      g_lua.load = reinterpret_cast<decltype(g_lua.load)>(dlsym(h, "lua_load"));
      g_lua.loadbufferx = reinterpret_cast<decltype(g_lua.loadbufferx)>(dlsym(h, "luaL_loadbufferx"));
      g_lua.loadbuffer = reinterpret_cast<decltype(g_lua.loadbuffer)>(dlsym(h, "luaL_loadbuffer"));
      g_lua.loadfilex = reinterpret_cast<decltype(g_lua.loadfilex)>(dlsym(h, "luaL_loadfilex"));
      g_lua.pcall = reinterpret_cast<decltype(g_lua.pcall)>(dlsym(h, "lua_pcall"));
      g_lua.resume = reinterpret_cast<decltype(g_lua.resume)>(dlsym(h, "lua_resume"));
      g_lua.call = reinterpret_cast<decltype(g_lua.call)>(dlsym(h, "lua_call"));

      if (!g_lua.loadx && !g_lua.load && !g_lua.loadbufferx && !g_lua.loadbuffer
          && !g_lua.loadfilex && !g_lua.pcall && !g_lua.resume && !g_lua.call) {
        dlclose(h);
        continue;
      }

      g_lua.close = reinterpret_cast<decltype(g_lua.close)>(dlsym(h, "lua_close"));
      g_lua.gettop = reinterpret_cast<decltype(g_lua.gettop)>(dlsym(h, "lua_gettop"));
      g_lua.settop = reinterpret_cast<decltype(g_lua.settop)>(dlsym(h, "lua_settop"));
      g_lua.checkstack = reinterpret_cast<decltype(g_lua.checkstack)>(dlsym(h, "lua_checkstack"));
      g_lua.type = reinterpret_cast<decltype(g_lua.type)>(dlsym(h, "lua_type"));
      g_lua.tolstring = reinterpret_cast<decltype(g_lua.tolstring)>(dlsym(h, "lua_tolstring"));
      g_lua.tointeger = reinterpret_cast<decltype(g_lua.tointeger)>(dlsym(h, "lua_tointeger"));
      g_lua.toboolean = reinterpret_cast<decltype(g_lua.toboolean)>(dlsym(h, "lua_toboolean"));
      g_lua.tocfunction = reinterpret_cast<decltype(g_lua.tocfunction)>(dlsym(h, "lua_tocfunction"));
      g_lua.topointer = reinterpret_cast<decltype(g_lua.topointer)>(dlsym(h, "lua_topointer"));
      g_lua.pushnil = reinterpret_cast<decltype(g_lua.pushnil)>(dlsym(h, "lua_pushnil"));
      g_lua.pushboolean = reinterpret_cast<decltype(g_lua.pushboolean)>(dlsym(h, "lua_pushboolean"));
      g_lua.pushinteger = reinterpret_cast<decltype(g_lua.pushinteger)>(dlsym(h, "lua_pushinteger"));
      g_lua.pushlstring = reinterpret_cast<decltype(g_lua.pushlstring)>(dlsym(h, "lua_pushlstring"));
      g_lua.pushstring = reinterpret_cast<decltype(g_lua.pushstring)>(dlsym(h, "lua_pushstring"));
      g_lua.pushvalue = reinterpret_cast<decltype(g_lua.pushvalue)>(dlsym(h, "lua_pushvalue"));
      g_lua.pushcclosure = reinterpret_cast<decltype(g_lua.pushcclosure)>(dlsym(h, "lua_pushcclosure"));
      g_lua.getfield = reinterpret_cast<decltype(g_lua.getfield)>(dlsym(h, "lua_getfield"));
      g_lua.setfield = reinterpret_cast<decltype(g_lua.setfield)>(dlsym(h, "lua_setfield"));
      g_lua.rawgeti = reinterpret_cast<decltype(g_lua.rawgeti)>(dlsym(h, "lua_rawgeti"));
      g_lua.rawset = reinterpret_cast<decltype(g_lua.rawset)>(dlsym(h, "lua_rawset"));
      g_lua.createtable = reinterpret_cast<decltype(g_lua.createtable)>(dlsym(h, "lua_createtable"));
      g_lua.getmetatable = reinterpret_cast<decltype(g_lua.getmetatable)>(dlsym(h, "lua_getmetatable"));
      g_lua.setmetatable = reinterpret_cast<decltype(g_lua.setmetatable)>(dlsym(h, "lua_setmetatable"));
      g_lua.error = reinterpret_cast<decltype(g_lua.error)>(dlsym(h, "lua_error"));
      g_lua.getstack = reinterpret_cast<decltype(g_lua.getstack)>(dlsym(h, "lua_getstack"));
      g_lua.getinfo = reinterpret_cast<decltype(g_lua.getinfo)>(dlsym(h, "lua_getinfo"));

      bool any_load_hooked = false, any_hooked = false;
      if (g_lua.loadx && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.loadx))) {
        o_lua_loadx = { reinterpret_cast<std::uintptr_t>(g_lua.loadx), h_lua_loadx };
        if (hook_ok(o_lua_loadx.apply())) any_load_hooked = any_hooked = true;
      }
      if (g_lua.load && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.load))) {
        o_lua_load = { reinterpret_cast<std::uintptr_t>(g_lua.load), h_lua_load };
        if (hook_ok(o_lua_load.apply())) any_load_hooked = any_hooked = true;
      }
      if (!any_load_hooked) {
        if (g_lua.loadbufferx && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.loadbufferx))) {
          o_luaL_loadbufferx = { reinterpret_cast<std::uintptr_t>(g_lua.loadbufferx), h_luaL_loadbufferx };
          if (hook_ok(o_luaL_loadbufferx.apply())) any_hooked = true;
        } else if (g_lua.loadbuffer && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.loadbuffer))) {
          o_luaL_loadbuffer = { reinterpret_cast<std::uintptr_t>(g_lua.loadbuffer), h_luaL_loadbuffer };
          if (hook_ok(o_luaL_loadbuffer.apply())) any_hooked = true;
        }
        if (g_lua.loadfilex && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.loadfilex))) {
          o_luaL_loadfilex = { reinterpret_cast<std::uintptr_t>(g_lua.loadfilex), h_luaL_loadfilex };
          if (hook_ok(o_luaL_loadfilex.apply())) any_hooked = true;
        }
      }

      if (g_lua.pcall && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.pcall))) {
        o_lua_pcall = { reinterpret_cast<std::uintptr_t>(g_lua.pcall), h_lua_pcall };
        if (hook_ok(o_lua_pcall.apply())) any_hooked = true;
      }
      if (g_lua.resume && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.resume))) {
        o_lua_resume = { reinterpret_cast<std::uintptr_t>(g_lua.resume), h_lua_resume };
        if (hook_ok(o_lua_resume.apply())) any_hooked = true;
      }
      if (g_lua.call && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.call))) {
        o_lua_call = { reinterpret_cast<std::uintptr_t>(g_lua.call), h_lua_call };
        if (hook_ok(o_lua_call.apply())) any_hooked = true;
      }
      if (g_lua.close && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.close))) {
        o_lua_close = { reinterpret_cast<std::uintptr_t>(g_lua.close), h_lua_close };
        o_lua_close.apply();
      }

      if (any_hooked) {
        g_luajit_hooked.store(true, std::memory_order_release);
        dg_standalone::core::log_info("Hooked Lua runtime '%s' (loadx=%p, load=%p, pcall=%p, resume=%p, call=%p)",
            entry.first.c_str(), reinterpret_cast<void*>(g_lua.loadx),
            reinterpret_cast<void*>(g_lua.load), reinterpret_cast<void*>(g_lua.pcall),
            reinterpret_cast<void*>(g_lua.resume), reinterpret_cast<void*>(g_lua.call));
        return true;
      }
      dlclose(h);
    }
  }
  return false;
}

// ------ Native TLS & Socket Interception ------

template <std::size_t Slot>
struct ssl_slots {
  static inline monethook::hook<int(void*, const void*, int)> o_write {};
  static inline monethook::hook<long(void*, int, long, void*)> o_ctrl {};
  static inline monethook::hook<int(void*, const char*)> o_sni {};
  static inline monethook::hook<void(void*)> o_free {};

  static int h_write(void* ssl, const void* buf, int num)
  {
    if (num > 0) {
      std::string ctx = t_active_L ? resolve_script_path(t_active_L, "SSL_write") : std::string("SSL_write");
      if (inspect_conn_http_buffer(reinterpret_cast<std::uintptr_t>(ssl), buf, static_cast<std::size_t>(num), true, "runtime_tls", ctx)) {
        errno = EACCES;
        return -1;
      }
    }
    return o_write(ssl, buf, num);
  }
  static long h_ctrl(void* ssl, int cmd, long larg, void* parg)
  {
    if (cmd == 55 && larg == 0 && parg != nullptr) {
      set_conn_host(reinterpret_cast<std::uintptr_t>(ssl), static_cast<const char*>(parg));
    }
    return o_ctrl(ssl, cmd, larg, parg);
  }
  static int h_sni(void* ssl, const char* host)
  {
    if (host) set_conn_host(reinterpret_cast<std::uintptr_t>(ssl), host);
    return o_sni(ssl, host);
  }
  static void h_free(void* ssl)
  {
    clear_conn_state(reinterpret_cast<std::uintptr_t>(ssl));
    o_free(ssl);
  }
};

std::atomic<std::size_t> g_ssl_w_idx { 0 }, g_ssl_c_idx { 0 }, g_ssl_s_idx { 0 }, g_ssl_f_idx { 0 };

monethook::hook<ssize_t(int, const void*, size_t, int)> o_send;
ssize_t h_send(int fd, const void* buf, size_t len, int flags)
{
  std::uintptr_t key = (fd >= 0) ? (static_cast<std::uintptr_t>(fd) + 1u) : 0;
  std::string ctx = t_active_L ? resolve_script_path(t_active_L, "send") : std::string("send");
  if (inspect_conn_http_buffer(key, buf, len, false, "runtime_http", ctx)) { errno = EACCES; return -1; }
  return o_send(fd, buf, len, flags);
}

monethook::hook<ssize_t(int, const void*, size_t, int, const struct sockaddr*, socklen_t)> o_sendto;
ssize_t h_sendto(int fd, const void* buf, size_t len, int flags, const struct sockaddr* dest, socklen_t alen)
{
  std::uintptr_t key = (fd >= 0) ? (static_cast<std::uintptr_t>(fd) + 1u) : 0;
  std::string ctx = t_active_L ? resolve_script_path(t_active_L, "sendto") : std::string("sendto");
  if (inspect_conn_http_buffer(key, buf, len, false, "runtime_http", ctx)) { errno = EACCES; return -1; }
  return o_sendto(fd, buf, len, flags, dest, alen);
}

void try_hook_native_net(bool refresh_map = true)
{
  if (!dg_standalone::core::hook_native_net()) return;

  if (!g_native_net_hooked.load(std::memory_order_acquire)) {
    if (void* h = dlopen("libc.so", RTLD_LAZY | RTLD_NOLOAD)) {
      bool ok = false;
      if (void* p = dlsym(h, "send"); p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
        o_send = { reinterpret_cast<std::uintptr_t>(p), h_send };
        ok |= hook_ok(o_send.apply());
      }
      if (void* p = dlsym(h, "sendto"); p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
        o_sendto = { reinterpret_cast<std::uintptr_t>(p), h_sendto };
        ok |= hook_ok(o_sendto.apply());
      }
      dlclose(h);
      if (ok) {
        g_native_net_hooked.store(true, std::memory_order_release);
        dg_standalone::core::log_info("Hooked native libc send/sendto");
      }
    }
  }

  if (refresh_map) monethook::library_map::snapshot();
  for (const auto& entry : monethook::library_map::get()) {
    std::string l = to_lower(entry.first);
    if (l.find("ssl") == std::string::npos && l.find("conscrypt") == std::string::npos
        && l.find("curl") == std::string::npos && l.find("monetloader") == std::string::npos) continue;
    void* h = dlopen(entry.first.c_str(), RTLD_LAZY | RTLD_NOLOAD);
    if (!h) continue;

    auto hook_slot = [](void* sym, auto& counter, auto apply_fn) {
      if (!sym || !mark_addr_hooked(reinterpret_cast<std::uintptr_t>(sym))) return;
      std::size_t s = counter.fetch_add(1, std::memory_order_relaxed);
      if (s == 0) apply_fn(ssl_slots<0>{}, reinterpret_cast<std::uintptr_t>(sym));
      else if (s == 1) apply_fn(ssl_slots<1>{}, reinterpret_cast<std::uintptr_t>(sym));
      else if (s == 2) apply_fn(ssl_slots<2>{}, reinterpret_cast<std::uintptr_t>(sym));
      else if (s == 3) apply_fn(ssl_slots<3>{}, reinterpret_cast<std::uintptr_t>(sym));
    };

    hook_slot(dlsym(h, "SSL_write"), g_ssl_w_idx, [&](auto tag, std::uintptr_t a) {
      using S = decltype(tag); S::o_write = { a, S::h_write }; S::o_write.apply();
      dg_standalone::core::log_info("Hooked SSL_write in '%s'", entry.first.c_str());
    });
    hook_slot(dlsym(h, "SSL_ctrl"), g_ssl_c_idx, [](auto tag, std::uintptr_t a) {
      using S = decltype(tag); S::o_ctrl = { a, S::h_ctrl }; S::o_ctrl.apply();
    });
    hook_slot(dlsym(h, "SSL_set_tlsext_host_name"), g_ssl_s_idx, [](auto tag, std::uintptr_t a) {
      using S = decltype(tag); S::o_sni = { a, S::h_sni }; S::o_sni.apply();
    });
    hook_slot(dlsym(h, "SSL_free"), g_ssl_f_idx, [](auto tag, std::uintptr_t a) {
      using S = decltype(tag); S::o_free = { a, S::h_free }; S::o_free.apply();
    });
    dlclose(h);
  }
}

// ------ SA-MP / RakNet Universal Dialog Tracker ------

void parse_show_dialog_bitstream(RakNet::BitStream* bs)
{
  if (!bs) return;
  bs->ResetReadPointer();
  std::int16_t did = -1;
  if (!bs->Read(did)) { bs->ResetReadPointer(); return; }
  if (did < 0) { dg_standalone::core::on_server_hide_dialog(); bs->ResetReadPointer(); return; }

  std::uint8_t dstyle = 0, tlen = 0, b1 = 0, b2 = 0;
  char title[256] {}, info[4096] {};
  bs->Read(dstyle);
  if (bs->Read(tlen) && tlen > 0) bs->Read(title, tlen);
  title[tlen] = '\0';
  if (bs->Read(b1) && b1 > 0) bs->IgnoreBits(static_cast<unsigned int>(b1) * 8u);
  if (bs->Read(b2) && b2 > 0) bs->IgnoreBits(static_cast<unsigned int>(b2) * 8u);
  RakNet::StringCompressor::Instance()->DecodeString(info, sizeof(info), bs);
  info[sizeof(info) - 1] = '\0';
  bs->ResetReadPointer();

  dg_standalone::core::on_server_show_dialog(did, dstyle, title, info);
}

class ISAMPFUNCS_Compat {
  public:
  virtual ~ISAMPFUNCS_Compat() = default;
  virtual void AddReceivePacketListener(void (*)(uint8_t, RakNet::BitStream*)) = 0;
  virtual void AddReceiveRawPacketListener(void (*)(RakNet::Packet*)) = 0;
  virtual void AddReceiveIgnoreRPCListener(void (*)(RakNet::Packet*)) = 0;
  virtual void AddReceiveRPCListener(void (*)(int, RakNet::BitStream*)) = 0;
};

void on_amlsamp_receive_rpc(int rpc_id, RakNet::BitStream* bs)
{
  if (rpc_id == RakNet::RPC_ScrShowDialog && bs) parse_show_dialog_bitstream(bs);
}

std::uintptr_t g_samp_start = 0, g_samp_end = 0, g_rci_offset = 0;

monethook::hook<bool(RakClientInterface*, int*, RakNet::BitStream*, RakNet::PacketPriority, RakNet::PacketReliability, char, bool, RakNet::NetworkID, RakNet::BitStream*)> o_samp_rci_rpc;
bool h_samp_rci_rpc(RakClientInterface* self, int* uniqueID, RakNet::BitStream* bs, RakNet::PacketPriority prio, RakNet::PacketReliability rel, char ch, bool ts, RakNet::NetworkID nid, RakNet::BitStream* reply)
{
  if (uniqueID && *uniqueID == RakNet::RPC_DialogResponse) {
    std::uint16_t did = 0;
    if (bs) { bs->ResetReadPointer(); bs->Read(did); bs->ResetReadPointer(); }
    dg_standalone::core::on_client_dialog_response(did);
  }
  return o_samp_rci_rpc(self, uniqueID, bs, prio, rel, ch, ts, nid, reply);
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
void* h_samp_netgame_ctor(char* self, const char* addr, int port, const char* nick, const char* pass)
{
  void* res = o_samp_netgame_ctor(self, addr, port, nick, pass);
  if (self && g_rci_offset != 0) {
    auto* rci = *reinterpret_cast<RakClientInterface**>(self + g_rci_offset);
    if (rci && rci->vtbl && !o_samp_rci_rpc.applied()) {
      auto rpc_addr = reinterpret_cast<std::uintptr_t>(rci->vtbl->RPC);
      if (rpc_addr >= g_samp_start && rpc_addr < g_samp_end && mark_addr_hooked(rpc_addr)) {
        o_samp_rci_rpc = { rpc_addr, h_samp_rci_rpc };
        o_samp_rci_rpc.apply();
      }
    }
  }
  return res;
}

bool try_hook_samp()
{
  if (g_samp_hooked.load(std::memory_order_acquire) || !dg_standalone::core::hook_samp_runtime()) return false;
  RakNet::StringCompressor::AddReference();

  if (void* aml_h = dlopen("libAML.so", RTLD_LAZY | RTLD_NOLOAD)) {
    using GetIface = void* (*)(const char*);
    if (auto gi = reinterpret_cast<GetIface>(dlsym(aml_h, "GetInterface"))) {
      if (auto* amlsamp = reinterpret_cast<ISAMPFUNCS_Compat*>(gi("AMLSAMP"))) {
        amlsamp->AddReceiveRPCListener(on_amlsamp_receive_rpc);
        dg_standalone::core::set_samp_tracker_active(true);
        g_samp_hooked.store(true, std::memory_order_release);
        dg_standalone::core::log_info("Attached SA-MP RPC tracker via AMLSAMP");
        dlclose(aml_h);
        return true;
      }
    }
    dlclose(aml_h);
  }

  std::string samp_name = "libsamp.so", rx_pat, ng_pat;
  std::uintptr_t rci_off = 0;
  if (auto cp = dg_standalone::core::get_compat_profile_path(); !cp.empty()) {
    if (std::ifstream ifs(cp); ifs) {
      rapidjson::IStreamWrapper wrap(ifs);
      rapidjson::Document doc;
      if (!doc.ParseStream<rapidjson::kParseCommentsFlag | rapidjson::kParseTrailingCommasFlag>(wrap).HasParseError() && doc.IsObject()) {
        if (doc.HasMember("samp_name") && doc["samp_name"].IsString()) samp_name = doc["samp_name"].GetString();
        if (doc.HasMember("receiveignorerpc_pattern") && doc["receiveignorerpc_pattern"].IsString()) rx_pat = doc["receiveignorerpc_pattern"].GetString();
        if (doc.HasMember("cnetgame_ctor_pattern") && doc["cnetgame_ctor_pattern"].IsString()) ng_pat = doc["cnetgame_ctor_pattern"].GetString();
        if (doc.HasMember("rakclientinterface_netgame_offset") && doc["rakclientinterface_netgame_offset"].IsNumber()) rci_off = static_cast<std::uintptr_t>(doc["rakclientinterface_netgame_offset"].GetDouble());
      }
    }
  }

  monethook::library_map::snapshot();
  std::string samp_path;
  for (const auto& e : monethook::library_map::get()) {
    std::string l = to_lower(e.first);
    if (l.find(samp_name) != std::string::npos || l.find("libsamp") != std::string::npos
        || l.find("libsampmobile") != std::string::npos || l.find("libarizona") != std::string::npos) {
      samp_path = e.first;
      g_samp_start = e.second.start;
      g_samp_end = e.second.end;
      break;
    }
  }
  if (samp_path.empty()) return false;

  if (!rx_pat.empty()) {
    auto sr = monethook::scanner::pattern_scan(samp_path, rx_pat);
    if (sr.first == monethook::scanner::result::success && sr.second != 0) {
#ifdef __thumb__
      sr.second |= 1;
#endif
      if (mark_addr_hooked(sr.second)) {
        o_samp_receiveignorerpc = { sr.second, h_samp_receiveignorerpc };
        if (hook_ok(o_samp_receiveignorerpc.apply())) {
          dg_standalone::core::set_samp_tracker_active(true);
          g_samp_hooked.store(true, std::memory_order_release);
          dg_standalone::core::log_info("Hooked ReceiveIgnoreRPC in '%s' at 0x%zx", samp_path.c_str(), static_cast<std::size_t>(sr.second));
        }
      }
    }
  } else if (void* hs = dlopen(samp_path.c_str(), RTLD_LAZY | RTLD_NOLOAD)) {
    if (void* sym = dlsym(hs, "ReceiveIgnoreRPC")) {
      auto a = reinterpret_cast<std::uintptr_t>(sym);
      if (mark_addr_hooked(a)) {
        o_samp_receiveignorerpc = { a, h_samp_receiveignorerpc };
        if (hook_ok(o_samp_receiveignorerpc.apply())) {
          dg_standalone::core::set_samp_tracker_active(true);
          g_samp_hooked.store(true, std::memory_order_release);
          dg_standalone::core::log_info("Hooked exported ReceiveIgnoreRPC in '%s'", samp_path.c_str());
        }
      }
    }
    dlclose(hs);
  }

  if (!ng_pat.empty() && rci_off != 0) {
    auto sn = monethook::scanner::pattern_scan(samp_path, ng_pat);
    if (sn.first == monethook::scanner::result::success && sn.second != 0) {
#ifdef __thumb__
      sn.second |= 1;
#endif
      if (mark_addr_hooked(sn.second)) {
        g_rci_offset = rci_off;
        o_samp_netgame_ctor = { sn.second, h_samp_netgame_ctor };
        o_samp_netgame_ctor.apply();
      }
    }
  }
  return g_samp_hooked.load(std::memory_order_acquire);
}

void watcher_loop()
{
  dg_standalone::core::init();

  // Hook runtime BEFORE disk scan so we never miss early script loads
  try_hook_native_net(true);
  if (detect_builtin_monetloader_guard()) {
    g_deferred_builtin.store(true, std::memory_order_release);
  } else {
    try_hook_luajit();
    try_hook_samp();
  }

  dg_standalone::core::scan_disk_scripts();

  for (int i = 0; i < 400 && !g_stop_requested.load(std::memory_order_acquire); ++i) {
    if ((i % 20) == 0 && !g_deferred_builtin.load(std::memory_order_acquire) && detect_builtin_monetloader_guard()) {
      g_deferred_builtin.store(true, std::memory_order_release);
      dg_standalone::core::log_info("Built-in MonetLoader guard detected; keeping Lua HTTP + native net hooks active");
    }
    if (!g_luajit_hooked.load(std::memory_order_acquire)) try_hook_luajit();
    if (!g_deferred_builtin.load(std::memory_order_acquire) && !g_samp_hooked.load(std::memory_order_acquire)) try_hook_samp();
    if ((i % 10) == 0) try_hook_native_net(i > 0);

    std::this_thread::sleep_for(std::chrono::milliseconds(i < 100 ? 50 : 250));
  }
}

} // namespace

void dg_standalone::hooks::start_watcher()
{
  std::lock_guard<std::mutex> lock(g_watcher_mutex);
  if (g_watcher_thread.joinable()) return;
  g_stop_requested.store(false, std::memory_order_release);
  g_watcher_thread = std::thread(watcher_loop);
}

void dg_standalone::hooks::stop_watcher()
{
  g_stop_requested.store(true, std::memory_order_release);
  std::lock_guard<std::mutex> lock(g_watcher_mutex);
  if (g_watcher_thread.joinable()) g_watcher_thread.join();
}

bool dg_standalone::hooks::is_luajit_hooked() { return g_luajit_hooked.load(std::memory_order_acquire); }
bool dg_standalone::hooks::is_samp_hooked() { return g_samp_hooked.load(std::memory_order_acquire); }
bool dg_standalone::hooks::is_deferred_to_builtin() { return g_deferred_builtin.load(std::memory_order_acquire); }
