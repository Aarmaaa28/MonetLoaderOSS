#include "DialogGuard.h"
#include "DialogGuardReader.h"

#include "hook/monethook.h"
#include "lua.h"
#include "raknet/BitStream.h"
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
#include <deque>
#include <fstream>
#include <mutex>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <unordered_map>
#include <unordered_set>

namespace {

bool hook_succeeded(monethook::detail::hook_result r)
{
  return r == monethook::detail::hook_result::success;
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
std::once_flag g_samp_string_compressor_ref_once;
std::thread g_watcher_thread;
std::mutex g_watcher_mutex;

std::mutex g_hooked_addrs_mutex;
std::unordered_set<std::uintptr_t> g_hooked_addrs;

bool mark_address_hooked(std::uintptr_t addr)
{
  if (addr == 0) return false;
  std::lock_guard<std::mutex> lock(g_hooked_addrs_mutex);
  return g_hooked_addrs.insert(addr).second;
}

void unmark_address_hooked(std::uintptr_t addr)
{
  if (addr == 0) return;
  std::lock_guard<std::mutex> lock(g_hooked_addrs_mutex);
  g_hooked_addrs.erase(addr);
}

template <typename Hook>
bool mark_address_and_apply(std::uintptr_t addr, Hook& hook)
{
  if (!mark_address_hooked(addr)) return false;
  if (hook_succeeded(hook.apply()) || hook.applied()) return true;
  unmark_address_hooked(addr);
  return false;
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
  int (*getstack)(lua_State*, int, lua_Debug*) = nullptr;
  int (*getinfo)(lua_State*, const char*, lua_Debug*) = nullptr;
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
} g_lua;

class lua_stack_restore {
 public:
  lua_stack_restore(lua_State* state, int top) noexcept : state_(state), top_(top) {}
  ~lua_stack_restore()
  {
    if (state_ && g_lua.settop) g_lua.settop(state_, top_);
  }

  lua_stack_restore(const lua_stack_restore&) = delete;
  lua_stack_restore& operator=(const lua_stack_restore&) = delete;

 private:
  lua_State* state_;
  int top_;
};

class atomic_flag_release {
 public:
  explicit atomic_flag_release(std::atomic_flag& flag) noexcept : flag_(flag) {}
  ~atomic_flag_release() { flag_.clear(std::memory_order_release); }

  atomic_flag_release(const atomic_flag_release&) = delete;
  atomic_flag_release& operator=(const atomic_flag_release&) = delete;

 private:
  std::atomic_flag& flag_;
};

std::mutex g_states_mutex;
std::unordered_map<lua_State*, std::string> g_state_labels;
std::unordered_set<lua_State*> g_lua_api_states;
std::unordered_set<lua_State*> g_guarded_states;
std::atomic<lua_State*> g_last_guarded_state { nullptr };
thread_local int g_load_depth = 0;
thread_local bool g_in_lua_guard = false;

class lua_guard_install_scope {
 public:
  explicit lua_guard_install_scope(lua_State* state) noexcept
      : state_(state), previous_guard_state_(g_in_lua_guard)
  {
    g_in_lua_guard = true;
  }

  ~lua_guard_install_scope()
  {
    g_in_lua_guard = previous_guard_state_;
    if (committed_) return;

    {
      std::lock_guard<std::mutex> lock(g_states_mutex);
      g_guarded_states.erase(state_);
    }
    lua_State* expected = state_;
    g_last_guarded_state.compare_exchange_strong(expected, nullptr, std::memory_order_relaxed);
  }

  lua_guard_install_scope(const lua_guard_install_scope&) = delete;
  lua_guard_install_scope& operator=(const lua_guard_install_scope&) = delete;

  void commit() noexcept { committed_ = true; }

 private:
  lua_State* state_;
  bool previous_guard_state_;
  bool committed_ { false };
};

struct queued_samp_chat_message {
  std::string text;
  std::uint32_t color;
};
std::mutex g_samp_chat_queue_mutex;
std::deque<queued_samp_chat_message> g_samp_chat_queue;
std::atomic_flag g_samp_chat_flush_active = ATOMIC_FLAG_INIT;

void queue_samp_chat_message(std::string_view text, std::uint32_t color)
{
  if (text.empty()) return;
  std::lock_guard<std::mutex> lock(g_samp_chat_queue_mutex);
  if (g_samp_chat_queue.size() >= 64) g_samp_chat_queue.pop_front();
  g_samp_chat_queue.push_back({ std::string(text), color & 0xFFFFFFu });
}

bool has_lua_wrap_api()
{
  return g_lua.gettop && g_lua.settop && g_lua.type && g_lua.tolstring
      && g_lua.tointeger && g_lua.toboolean && g_lua.pushnil && g_lua.pushboolean
      && g_lua.pushinteger && g_lua.pushlstring && g_lua.pushstring && g_lua.pushvalue
      && g_lua.pushcclosure && g_lua.getfield && g_lua.setfield && g_lua.rawset
      && g_lua.createtable && g_lua.getmetatable && g_lua.setmetatable && g_lua.pcall;
}

std::string lua_state_label(lua_State* L)
{
  std::lock_guard<std::mutex> lock(g_states_mutex);
  auto it = g_state_labels.find(L);
  return it != g_state_labels.end() ? it->second : std::string("lua_state");
}

std::string monetloader_script_path(lua_State* L)
{
  if (!L || !g_lua.gettop || !g_lua.settop || !g_lua.getfield || !g_lua.type || !g_lua.tolstring) return {};
  const int saved_top = g_lua.gettop(L);
  if (g_lua.checkstack && !g_lua.checkstack(L, 3)) return {};

  g_lua.getfield(L, LUA_GLOBALSINDEX, "script");
  const int script_type = g_lua.type(L, -1);
  if (script_type != LUA_TTABLE && script_type != LUA_TUSERDATA) {
    g_lua.settop(L, saved_top);
    return {};
  }
  g_lua.getfield(L, -1, "this");
  const int info_type = g_lua.type(L, -1);
  if (info_type != LUA_TTABLE && info_type != LUA_TUSERDATA) {
    g_lua.settop(L, saved_top);
    return {};
  }
  g_lua.getfield(L, -1, "path");
  size_t path_len = 0;
  const char* path_data = g_lua.tolstring(L, -1, &path_len);
  std::string path = path_data ? std::string(path_data, path_len) : std::string {};
  g_lua.settop(L, saved_top);
  return path;
}

bool is_dialogguard_companion(lua_State* L)
{
  std::string path = monetloader_script_path(L);
  if (path.empty()) path = lua_state_label(L);
  while (!path.empty() && (path.front() == '@' || path.front() == '=')) path.erase(path.begin());
  std::replace(path.begin(), path.end(), '\\', '/');
  const std::string normalized = to_lower(path);
  constexpr std::string_view suffix = "monetloader/dialogguard.lua";
  if (normalized.size() < suffix.size()) return false;
  const std::size_t suffix_start = normalized.size() - suffix.size();
  return normalized.compare(suffix_start, suffix.size(), suffix) == 0
      && (suffix_start == 0 || normalized[suffix_start - 1] == '/');
}

std::string lua_source_label(const lua_Debug& frame)
{
  if (!frame.what || std::strcmp(frame.what, "C") == 0 || !frame.source) return {};

  std::string_view source(frame.source);
  if (!source.empty() && (source.front() == '@' || source.front() == '=')) source.remove_prefix(1);
  if (source.empty() || source == "[C]") return {};
  return std::string(source);
}

std::string lua_function_source(lua_State* L, int function_index)
{
  if (!L || !g_lua.getinfo || !g_lua.gettop || !g_lua.settop || !g_lua.pushvalue || !g_lua.type) return {};

  const int saved_top = g_lua.gettop(L);
  if (function_index <= 0 || function_index > saved_top || g_lua.type(L, function_index) != LUA_TFUNCTION) return {};
  g_lua.pushvalue(L, function_index);
  lua_Debug frame {};
  const int found = g_lua.getinfo(L, ">S", &frame);
  g_lua.settop(L, saved_top);
  return found ? lua_source_label(frame) : std::string {};
}

std::string active_lua_source(lua_State* L)
{
  if (!L || !g_lua.getstack || !g_lua.getinfo) return {};

  for (int level = 0; level < 32; ++level) {
    lua_Debug frame {};
    if (!g_lua.getstack(L, level, &frame)) break;
    if (!g_lua.getinfo(L, "S", &frame)) continue;
    std::string source = lua_source_label(frame);
    if (!source.empty()) return source;
  }
  return {};
}

std::string lua_context_label(lua_State* L)
{
  // Lua debug sources can name a wrapper module; MonetLoader identifies the owning script.
  std::string path = monetloader_script_path(L);
  if (!path.empty()) return path;
  std::string source = active_lua_source(L);
  return source.empty() ? lua_state_label(L) : source;
}

std::string pending_lua_call_context(lua_State* L, int nargs, const char* fallback)
{
  std::string source;
  if (L && g_lua.gettop) source = lua_function_source(L, g_lua.gettop(L) - nargs);
  if (source.empty()) source = active_lua_source(L);
  return source.empty() ? std::string(fallback) : source;
}

int call_orig_pcall(lua_State* L, int nargs, int nresults, int errfunc);

// Invokes the global Lua function name(bs, extra...) for the bitstream at
// stack index 2. Results stay on the stack; the caller restores the top.
template <typename PushExtra>
bool bs_invoke(lua_State* L, const char* name, int nresults, PushExtra&& push_extra)
{
  g_lua.getfield(L, LUA_GLOBALSINDEX, name);
  if (g_lua.type(L, -1) != LUA_TFUNCTION) return false;
  g_lua.pushvalue(L, 2);
  return call_orig_pcall(L, 1 + push_extra(), nresults, 0) == LUA_OK;
}

void flush_samp_chat_messages(lua_State* L)
{
  if (!L || !g_lua.gettop || !g_lua.settop || !g_lua.getfield || !g_lua.type
      || !g_lua.pushvalue || !g_lua.pushlstring || !g_lua.pushinteger
      || g_samp_chat_flush_active.test_and_set(std::memory_order_acquire)) return;

  atomic_flag_release flush_lock(g_samp_chat_flush_active);
  const int saved_top = g_lua.gettop(L);
  lua_stack_restore restore_stack(L, saved_top);
  if (g_lua.checkstack && !g_lua.checkstack(L, 4)) return;

  g_lua.getfield(L, LUA_GLOBALSINDEX, "sampAddChatMessage");
  if (g_lua.type(L, -1) != LUA_TFUNCTION) return;
  const int function_index = g_lua.gettop(L);
  while (true) {
    queued_samp_chat_message message;
    {
      std::lock_guard<std::mutex> lock(g_samp_chat_queue_mutex);
      if (g_samp_chat_queue.empty()) break;
      message = std::move(g_samp_chat_queue.front());
      g_samp_chat_queue.pop_front();
    }

    g_lua.pushvalue(L, function_index);
    g_lua.pushlstring(L, message.text.data(), message.text.size());
    g_lua.pushinteger(L, static_cast<lua_Integer>(message.color));
    int status = LUA_ERRRUN;
    {
      struct lua_guard_state_restore {
        bool previous;
        lua_guard_state_restore() : previous(g_in_lua_guard) { g_in_lua_guard = true; }
        ~lua_guard_state_restore() { g_in_lua_guard = previous; }
      } guard_state;
      status = call_orig_pcall(L, 2, 0, 0);
    }
    g_lua.settop(L, function_index);
    if (status != LUA_OK) {
      std::lock_guard<std::mutex> lock(g_samp_chat_queue_mutex);
      if (g_samp_chat_queue.size() >= 64) g_samp_chat_queue.pop_back();
      g_samp_chat_queue.push_front(std::move(message));
      break;
    }
  }
}

// ------ Lua Runtime Wrappers (Dialog + HTTP + Socket) ------

int lua_dg_samp_has_dialog_respond(lua_State* L)
{
  if (dg_standalone::core::should_protect_active_dialog() && dg_standalone::core::protect_clientside_api()) {
    lua_Integer did = g_lua.gettop(L) >= 1 ? g_lua.tointeger(L, 1) : 0;
    dg_standalone::core::record_blocked_event(lua_state_label(L), static_cast<std::uint16_t>(did), false);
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

int lua_dg_samp_set_dialog_clientside(lua_State* L)
{
  if (g_lua.gettop(L) >= 1 && g_lua.toboolean(L, 1) != 0
      && dg_standalone::core::protect_clientside_api() && dg_standalone::core::should_protect_active_dialog()) {
    dg_standalone::core::record_blocked_event(lua_state_label(L), 0, false);
    return 0;
  }
  int nargs = g_lua.gettop(L);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  call_orig_pcall(L, nargs, LUA_MULTRET, 0);
  return g_lua.gettop(L) - nargs;
}

int lua_dg_send_dialog_response(lua_State* L)
{
  const int nargs = g_lua.gettop(L);
  if (nargs >= 1 && g_lua.type(L, 1) == LUA_TNUMBER) {
    const auto dialog_id = static_cast<std::uint16_t>(g_lua.tointeger(L, 1));
    if (dg_standalone::core::should_protect_dialog_response(dialog_id)) {
      const bool redact = dg_standalone::core::get_action() == dg_standalone::guard_action::redact
          && nargs >= 4 && g_lua.type(L, 4) == LUA_TSTRING;
      if (redact) {
        g_lua.pushvalue(L, lua_upvalueindex(1));
        g_lua.pushvalue(L, 1);
        g_lua.pushinteger(L, 0);
        g_lua.pushinteger(L, 0);
        g_lua.pushstring(L, "[REDACTED]");
        for (int i = 5; i <= nargs; ++i) g_lua.pushvalue(L, i);
        call_orig_pcall(L, nargs, 0, 0);
      }
      dg_standalone::core::record_blocked_event(lua_state_label(L), dialog_id, redact);
      return 0;
    }
  }
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    g_lua.pushstring(L, "DialogGuard could not forward the dialog response.");
    return 2;
  }
  return g_lua.gettop(L) - nargs;
}

int lua_dg_rpc_sender(lua_State* L)
{
  const int nargs = g_lua.gettop(L);
  if (nargs >= 2 && g_lua.type(L, 1) == LUA_TNUMBER
      && static_cast<int>(g_lua.tointeger(L, 1)) == RakNet::RPC_DialogResponse
      && (g_lua.type(L, 2) == LUA_TUSERDATA || g_lua.type(L, 2) == LUA_TLIGHTUSERDATA)) {
    // Calls the global Lua function name(bs, extra...) and leaves its results on
    // the stack; the caller restores the top with settop(base) afterwards.
    const int base = g_lua.gettop(L);
    int dialog_id = -1;
    if (bs_invoke(L, "raknetBitStreamResetReadPointer", 0, [] { return 0; })
        && bs_invoke(L, "raknetBitStreamReadInt16", 1, [] { return 0; })
        && g_lua.type(L, -1) == LUA_TNUMBER) {
      dialog_id = static_cast<int>(g_lua.tointeger(L, -1));
    }
    g_lua.settop(L, base);
    if (dialog_id >= 0 && dg_standalone::core::should_protect_dialog_response(static_cast<std::uint16_t>(dialog_id))) {
      if (dg_standalone::core::get_action() == dg_standalone::guard_action::redact) {
        // Rewrite the bitstream in place as a sanitized response.
        bs_invoke(L, "raknetBitStreamResetWritePointer", 0, [] { return 0; });
        bs_invoke(L, "raknetBitStreamWriteInt16", 0, [&] { g_lua.pushinteger(L, dialog_id); return 1; });
        bs_invoke(L, "raknetBitStreamWriteInt8", 0, [&] { g_lua.pushinteger(L, 0); return 1; });
        bs_invoke(L, "raknetBitStreamWriteInt16", 0, [&] { g_lua.pushinteger(L, 0); return 1; });
        bs_invoke(L, "raknetBitStreamWriteInt8", 0, [&] { g_lua.pushinteger(L, 10); return 1; });
        bs_invoke(L, "raknetBitStreamWriteString", 0, [&] { g_lua.pushstring(L, "[REDACTED]"); return 1; });
        g_lua.settop(L, base);
        dg_standalone::core::record_blocked_event(lua_state_label(L), static_cast<std::uint16_t>(dialog_id), true);
      } else {
        dg_standalone::core::record_blocked_event(lua_state_label(L), static_cast<std::uint16_t>(dialog_id), false);
        return 0;
      }
    }
  }
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    g_lua.pushstring(L, "DialogGuard could not forward the RPC.");
    return 2;
  }
  return g_lua.gettop(L) - nargs;
}

// Passive onReceiveRpc observer: mirrors incoming ShowDialog into the dialog
// state from the loader's own event stream, so tracking works without any
// native SAMP hook. Registered through addEventHandler (one per script state).
int lua_dg_on_receive_rpc(lua_State* L)
{
  const int nargs = g_lua.gettop(L);
  if (nargs < 2 || g_lua.type(L, 1) != LUA_TNUMBER
      || static_cast<int>(g_lua.tointeger(L, 1)) != RakNet::RPC_ScrShowDialog
      || (g_lua.type(L, 2) != LUA_TUSERDATA && g_lua.type(L, 2) != LUA_TLIGHTUSERDATA)) return 0;
  const int base = nargs;
  int id = -1, style = 0;
  std::string title, text;
  auto read_str = [&](std::string* out) {
    if (!bs_invoke(L, "raknetBitStreamReadInt8", 1, [] { return 0; }) || g_lua.type(L, -1) != LUA_TNUMBER)
      return false;
    const int len = static_cast<int>(g_lua.tointeger(L, -1));
    if (len <= 0) {
      if (out) out->clear();
      return true;
    }
    if (!bs_invoke(L, "raknetBitStreamReadString", 1, [&] { g_lua.pushinteger(L, len); return 1; })
        || g_lua.type(L, -1) != LUA_TSTRING) return false;
    if (out) {
      size_t n = 0;
      const char* s = g_lua.tolstring(L, -1, &n);
      if (const void* z = std::memchr(s, 0, n)) n = static_cast<size_t>(static_cast<const char*>(z) - s);
      out->assign(s, n);
    }
    return true;
  };
  bool ok = bs_invoke(L, "raknetBitStreamResetReadPointer", 0, [] { return 0; })
      && bs_invoke(L, "raknetBitStreamReadInt16", 1, [] { return 0; })
      && g_lua.type(L, -1) == LUA_TNUMBER;
  if (ok) id = static_cast<int>(g_lua.tointeger(L, -1));
  if (ok) ok = bs_invoke(L, "raknetBitStreamReadInt8", 1, [] { return 0; }) && g_lua.type(L, -1) == LUA_TNUMBER;
  if (ok) style = static_cast<int>(g_lua.tointeger(L, -1));
  if (ok) ok = read_str(&title) && read_str(nullptr) && read_str(nullptr);
  if (ok) ok = bs_invoke(L, "raknetBitStreamDecodeString", 1, [&] { g_lua.pushinteger(L, 4096); return 1; })
      && g_lua.type(L, -1) == LUA_TSTRING;
  if (ok) {
    size_t n = 0;
    const char* s = g_lua.tolstring(L, -1, &n);
    if (const void* z = std::memchr(s, 0, n)) n = static_cast<size_t>(static_cast<const char*>(z) - s);
    text.assign(s, n);
  }
  g_lua.settop(L, base);
  if (ok && id >= 0 && id <= 0x7FFF) {
    dg_standalone::core::on_server_show_dialog(static_cast<std::int16_t>(id),
        static_cast<std::uint8_t>(style), std::move(title), std::move(text));
    dg_standalone::core::set_samp_tracker_active(true);
  }
  return 0;
}

// The two RPC events that can carry dialog data: ShowDialog (61) arrives on
// onReceiveRpc, DialogResponse (62) leaves on onSendRpc. Packet events carry
// no dialog data and are left alone.
bool is_rpc_event(std::string_view name)
{
  return name == "onSendRpc" || name == "onReceiveRpc";
}

// Wraps a script's RPC handler. Upvalues: [1] original handler, [2] event
// name, [3] the dialog RPC id to intercept. Any other RPC id passes straight
// through to the script; a dialog id is flagged and swallowed so the script
// never sees the data (unload is queued by record_rpc_reader).
int lua_dg_rpc_handler_guard(lua_State* L)
{
  const int nargs = g_lua.gettop(L);
  if (nargs >= 1 && g_lua.type(L, 1) == LUA_TNUMBER
      && g_lua.tointeger(L, 1) == g_lua.tointeger(L, lua_upvalueindex(3))
      && !is_dialogguard_companion(L)
      && dg_standalone::core::is_enabled()
      && dg_standalone::core::get_mode() != dg_standalone::protection_mode::off) {
    size_t len = 0;
    const char* event = g_lua.tolstring(L, lua_upvalueindex(2), &len);
    dg_standalone::core::record_rpc_reader(lua_context_label(L),
        event ? std::string_view(event, len) : std::string_view("onReceiveRpc"));
    return 0;
  }
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    return 1;
  }
  return g_lua.gettop(L) - nargs;
}

int lua_dg_add_event_handler(lua_State* L)
{
  const int nargs = g_lua.gettop(L);
  if (nargs >= 2 && g_lua.type(L, 1) == LUA_TSTRING && g_lua.type(L, 2) == LUA_TFUNCTION) {
    size_t len = 0;
    const char* name = g_lua.tolstring(L, 1, &len);
    const std::string_view event(name ? name : "", len);
    // Exempt DialogGuard's own observer closure (see install_lua_state_guards).
    // tocfunction only: g_in_lua_guard is also set while flushing chat, and
    // scripts may register handlers from a chat callback.
    const bool own_observer = g_lua.tocfunction
        && g_lua.tocfunction(L, 2) == lua_dg_on_receive_rpc;
    if (name && !own_observer && is_rpc_event(event)) {
      // Register a guarded copy instead of the raw handler: other RPC ids
      // still reach the script, dialog ids never do.
      g_lua.pushvalue(L, 2);
      g_lua.pushvalue(L, 1);
      g_lua.pushinteger(L, event == "onReceiveRpc"
          ? static_cast<lua_Integer>(RakNet::RPC_ScrShowDialog)
          : static_cast<lua_Integer>(RakNet::RPC_DialogResponse));
      g_lua.pushcclosure(L, lua_dg_rpc_handler_guard, 3);
      const int guarded = g_lua.gettop(L);
      g_lua.pushvalue(L, lua_upvalueindex(1));
      g_lua.pushvalue(L, 1);
      g_lua.pushvalue(L, guarded);
      for (int i = 3; i <= nargs; ++i) g_lua.pushvalue(L, i);
      if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
        if (g_lua.error) return g_lua.error(L);
        g_lua.settop(L, nargs);
        g_lua.pushnil(L);
        g_lua.pushstring(L, "DialogGuard blocked this event handler.");
        return 2;
      }
      return g_lua.gettop(L) - nargs - 1;
    }
  }
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    g_lua.pushstring(L, "DialogGuard blocked this event handler.");
    return 2;
  }
  return g_lua.gettop(L) - nargs;
}

int lua_dg_global_newindex(lua_State* L)
{
  if (g_lua.type(L, 2) == LUA_TSTRING && g_lua.type(L, 3) == LUA_TFUNCTION) {
    size_t len = 0;
    const char* key = g_lua.tolstring(L, 2, &len);
    const std::string_view event(key ? key : "", len);
    if (key && is_rpc_event(event)) {
      // Global function style ("function onReceiveRpc(...)"): store a guarded
      // copy so the loader's GOOD_EVENTS scan still wires it up, but dialog
      // RPCs never reach the script.
      g_lua.pushvalue(L, 3);
      g_lua.pushvalue(L, 2);
      g_lua.pushinteger(L, event == "onReceiveRpc"
          ? static_cast<lua_Integer>(RakNet::RPC_ScrShowDialog)
          : static_cast<lua_Integer>(RakNet::RPC_DialogResponse));
      g_lua.pushcclosure(L, lua_dg_rpc_handler_guard, 3);
      if (g_lua.type(L, lua_upvalueindex(1)) == LUA_TFUNCTION) {
        g_lua.pushvalue(L, lua_upvalueindex(1));
        g_lua.pushvalue(L, 1);
        g_lua.pushvalue(L, 2);
        g_lua.pushvalue(L, 4);
        call_orig_pcall(L, 3, 0, 0);
        return 0;
      }
      g_lua.pushvalue(L, 2);
      g_lua.pushvalue(L, 4);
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

bool inspect_and_handle_urls(lua_State* L, std::string_view raw, std::string_view layer)
{
  if (raw.empty() || !dg_standalone::core::is_enabled()) return false;
  const std::string context = lua_context_label(L);
  bool blocked = false;
  for (const auto& url : dg_standalone::core::extract_urls(raw, layer)) {
    const bool block = dg_standalone::core::should_block_url(url);
    dg_standalone::core::record_detected_url(url, context, block);
    dg_standalone::core::request_script_unload(context);
    blocked = blocked || block;
  }
  return blocked;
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
      if (s && len > 0 && inspect_and_handle_urls(L, std::string_view(s, len), "lua_http")) should_block = true;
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
    }
  }

  if (should_block) {
    g_lua.pushnil(L);
    g_lua.pushstring(L, "DialogGuard blocked this URL request.");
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
constexpr std::size_t kMaxHttpCaptureBytes = 16u * 1024u;
std::mutex g_conn_mutex;
std::unordered_map<std::uintptr_t, std::string> g_conn_host;
std::unordered_map<std::uintptr_t, std::string> g_pending_http;

void set_connection_host(std::uintptr_t key, std::string_view host)
{
  if (!key || host.empty()) return;
  std::lock_guard<std::mutex> lock(g_conn_mutex);
  if (g_conn_host.size() > 2048) g_conn_host.clear();
  g_conn_host[key] = std::string(host);
}

void clear_connection_state(std::uintptr_t key)
{
  if (!key) return;
  std::lock_guard<std::mutex> lock(g_conn_mutex);
  g_conn_host.erase(key);
  g_pending_http.erase(key);
}

bool inspect_connection_http_buffer(std::uintptr_t conn_key, const void* buf, std::size_t len, bool is_tls, std::string_view layer, std::string_view context)
{
  if (!buf || len == 0 || !dg_standalone::core::is_enabled()) return false;
  try {
    const std::string_view data(static_cast<const char*>(buf), std::min<std::size_t>(len, kMaxHttpCaptureBytes));
    const bool has_request_line = dg_standalone::core::is_http_request_line_candidate(data);
    std::string host;
    std::string payload;
    {
      std::lock_guard<std::mutex> lock(g_conn_mutex);
      if (const auto found = g_conn_host.find(conn_key); found != g_conn_host.end()) host = found->second;
      auto pending = conn_key != 0 ? g_pending_http.find(conn_key) : g_pending_http.end();
      if (conn_key != 0 && pending != g_pending_http.end()) {
        const std::size_t remaining = kMaxHttpCaptureBytes
            - std::min(pending->second.size(), kMaxHttpCaptureBytes);
        pending->second.append(data.data(), std::min(data.size(), remaining));
        payload = pending->second;
        if (!dg_standalone::core::is_http_request_line_candidate(payload)) {
          g_pending_http.erase(pending);
          return false;
        }
        if (payload.find("\r\n\r\n") != std::string::npos || payload.find("\n\n") != std::string::npos
            || payload.size() >= kMaxHttpCaptureBytes)
          g_pending_http.erase(pending);
      } else if (has_request_line) {
        if (conn_key != 0) {
          if (data.find("\r\n\r\n") == std::string_view::npos && data.find("\n\n") == std::string_view::npos) {
            if (g_pending_http.size() > 1024) g_pending_http.clear();
            g_pending_http[conn_key] = std::string(data.substr(0, kMaxHttpCaptureBytes));
          }
        }
        payload.assign(data);
      } else {
        return false;
      }
    }

    bool blocked = false;
    for (const auto& url : dg_standalone::core::analyze_http_payload(payload, host, is_tls, layer)) {
      const bool block = dg_standalone::core::should_block_url(url);
      dg_standalone::core::record_detected_url(url, context, block);
      dg_standalone::core::request_script_unload(context);
      blocked = blocked || block;
    }
    return blocked;
  } catch (...) {
    dg_standalone::core::log_warn("Could not inspect an outbound request; letting it through.");
    return false;
  }
}

std::uintptr_t lua_object_key(lua_State* L, int idx)
{
  return (g_lua.topointer && g_lua.gettop(L) >= idx) ? reinterpret_cast<std::uintptr_t>(g_lua.topointer(L, idx)) : 0;
}

int lua_dg_socket_connect_sni_wrapper(lua_State* L)
{
  int nargs = g_lua.gettop(L);
  if (nargs >= 2 && g_lua.type(L, 2) == LUA_TSTRING) {
    size_t len = 0;
    const char* host = g_lua.tolstring(L, 2, &len);
    if (host && len > 0) set_connection_host(lua_object_key(L, 1), std::string_view(host, len));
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

int lua_dg_socket_close_wrapper(lua_State* L)
{
  const int nargs = g_lua.gettop(L);
  clear_connection_state(lua_object_key(L, 1));
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    size_t error_length = 0;
    const char* error = g_lua.tolstring(L, -1, &error_length);
    const std::string message = error ? std::string(error, error_length) : std::string("close failed");
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    g_lua.pushlstring(L, message.data(), message.size());
    return 2;
  }
  return g_lua.gettop(L) - nargs;
}

int lua_dg_socket_send_wrapper(lua_State* L)
{
  int nargs = g_lua.gettop(L);
  if (nargs >= 2 && g_lua.type(L, 2) == LUA_TSTRING) {
    size_t len = 0;
    const char* data = g_lua.tolstring(L, 2, &len);
    if (data && inspect_connection_http_buffer(lua_object_key(L, 1), data, len, true, "lua_sock_send", lua_context_label(L))) {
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
    patch("send", lua_dg_socket_send_wrapper);
    patch("close", lua_dg_socket_close_wrapper);
    patch("connect", lua_dg_socket_connect_sni_wrapper);
    patch("sni", lua_dg_socket_connect_sni_wrapper);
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

int lua_dg_socket_factory_wrapper(lua_State* L)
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
    if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_dg_socket_factory_wrapper)) {
      g_lua.pushcclosure(L, lua_dg_socket_factory_wrapper, 1);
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

int lua_dg_api_is_enabled(lua_State* L)
{
  g_lua.pushboolean(L, dg_standalone::core::is_enabled());
  return 1;
}

int lua_dg_api_set_enabled(lua_State* L)
{
  if (is_dialogguard_companion(L) && g_lua.gettop(L) > 0)
    dg_standalone::core::set_enabled(g_lua.toboolean(L, 1) != 0);
  return 0;
}

int lua_dg_api_automatic_unload(lua_State* L)
{
  g_lua.pushboolean(L, dg_standalone::core::automatically_unload_detected_scripts());
  return 1;
}

int lua_dg_api_set_automatic_unload(lua_State* L)
{
  if (is_dialogguard_companion(L) && g_lua.gettop(L) > 0)
    dg_standalone::core::set_automatically_unload_detected_scripts(g_lua.toboolean(L, 1) != 0);
  return 0;
}

int lua_dg_api_block_detected_urls(lua_State* L)
{
  g_lua.pushboolean(L, dg_standalone::core::block_detected_urls());
  return 1;
}

int lua_dg_api_set_block_detected_urls(lua_State* L)
{
  if (is_dialogguard_companion(L) && g_lua.gettop(L) > 0)
    dg_standalone::core::set_block_detected_urls(g_lua.toboolean(L, 1) != 0);
  return 0;
}

int lua_dg_api_get_mode(lua_State* L)
{
  g_lua.pushinteger(L, static_cast<lua_Integer>(dg_standalone::core::get_mode()));
  return 1;
}

int lua_dg_api_set_mode(lua_State* L)
{
  if (is_dialogguard_companion(L) && g_lua.gettop(L) > 0) {
    const lua_Integer mode = g_lua.tointeger(L, 1);
    if (mode >= static_cast<lua_Integer>(dg_standalone::protection_mode::off)
        && mode <= static_cast<lua_Integer>(dg_standalone::protection_mode::all_server))
      dg_standalone::core::set_mode(static_cast<dg_standalone::protection_mode>(mode));
  }
  return 0;
}

int lua_dg_api_get_action(lua_State* L)
{
  g_lua.pushinteger(L, static_cast<lua_Integer>(dg_standalone::core::get_action()));
  return 1;
}

int lua_dg_api_set_action(lua_State* L)
{
  if (is_dialogguard_companion(L) && g_lua.gettop(L) > 0) {
    const lua_Integer action = g_lua.tointeger(L, 1);
    if (action == static_cast<lua_Integer>(dg_standalone::guard_action::block)
        || action == static_cast<lua_Integer>(dg_standalone::guard_action::redact))
      dg_standalone::core::set_action(static_cast<dg_standalone::guard_action>(action));
  }
  return 0;
}

int lua_dg_api_take_script_unload_request(lua_State* L)
{
  const std::string path = is_dialogguard_companion(L)
      ? dg_standalone::core::take_script_unload_request() : std::string {};
  if (path.empty()) g_lua.pushnil(L);
  else g_lua.pushlstring(L, path.data(), path.size());
  return 1;
}

void set_lua_api_function(lua_State* L, int table, const char* name, lua_CFunction function)
{
  g_lua.pushstring(L, name);
  g_lua.pushcclosure(L, function, 0);
  g_lua.rawset(L, table);
}

bool install_lua_api(lua_State* L)
{
  if (!L || !g_lua.createtable || !g_lua.pushstring || !g_lua.pushcclosure
      || !g_lua.pushinteger || !g_lua.rawset) return false;
  const int saved_top = g_lua.gettop(L);
  lua_stack_restore restore_stack(L, saved_top);
  if (g_lua.checkstack && !g_lua.checkstack(L, 3)) return false;

  g_lua.getfield(L, LUA_GLOBALSINDEX, "dialog_guard");
  const bool reuse_table = g_lua.type(L, -1) == LUA_TTABLE;
  if (!reuse_table) {
    g_lua.settop(L, saved_top);
    g_lua.createtable(L, 0, 12);
  }
  const int table = g_lua.gettop(L);
  g_lua.pushstring(L, "version");
  g_lua.pushinteger(L, 3);
  g_lua.rawset(L, table);
  set_lua_api_function(L, table, "is_enabled", lua_dg_api_is_enabled);
  set_lua_api_function(L, table, "set_enabled", lua_dg_api_set_enabled);
  set_lua_api_function(L, table, "auto_unload", lua_dg_api_automatic_unload);
  set_lua_api_function(L, table, "set_auto_unload", lua_dg_api_set_automatic_unload);
  set_lua_api_function(L, table, "block_urls", lua_dg_api_block_detected_urls);
  set_lua_api_function(L, table, "set_block_urls", lua_dg_api_set_block_detected_urls);
  set_lua_api_function(L, table, "mode", lua_dg_api_get_mode);
  set_lua_api_function(L, table, "set_mode", lua_dg_api_set_mode);
  set_lua_api_function(L, table, "action", lua_dg_api_get_action);
  set_lua_api_function(L, table, "set_action", lua_dg_api_set_action);
  set_lua_api_function(L, table, "take_unload_request", lua_dg_api_take_script_unload_request);
  g_lua.pushstring(L, "dialog_guard");
  g_lua.pushvalue(L, table);
  g_lua.rawset(L, LUA_GLOBALSINDEX);
  g_lua.settop(L, saved_top);
  return true;
}

void install_lua_state_guards(lua_State* L, std::string_view label)
{
  if (!L || !has_lua_wrap_api() || g_in_lua_guard) return;
  lua_stack_restore restore_stack(L, g_lua.gettop(L));
  bool install_api = false;
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    auto [it, inserted] = g_state_labels.try_emplace(L, std::string(label));
    if (!inserted && (it->second.empty() || it->second == "lua_state"
        || it->second.front() == '<' || it->second.find('/') == std::string::npos)
        && !label.empty() && label.find('/') != std::string_view::npos) {
      it->second.assign(label);
    }
    install_api = g_lua_api_states.insert(L).second;
  }
  if (install_api) {
    try {
      if (!install_lua_api(L)) {
        std::lock_guard<std::mutex> lock(g_states_mutex);
        g_lua_api_states.erase(L);
      }
    } catch (...) {
      std::lock_guard<std::mutex> lock(g_states_mutex);
      g_lua_api_states.erase(L);
      throw;
    }
  }
  if (!dg_standalone::core::is_enabled()) return;
  if (g_lua.checkstack && !g_lua.checkstack(L, 8)) return;
  const int saved_top = g_lua.gettop(L);
  auto wrap_global = [&](const char* name, lua_CFunction fn) {
    g_lua.getfield(L, LUA_GLOBALSINDEX, name);
    if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != fn)) {
      g_lua.pushcclosure(L, fn, 1);
      g_lua.setfield(L, LUA_GLOBALSINDEX, name);
    } else {
      g_lua.settop(L, saved_top);
    }
  };

  // Refreshed on every attempt: samp globals register per script state and
  // scripts may replace them, so these must stay guarded. addEventHandler is
  // wrapped to stop scripts from attaching to the raw RPC/packet stream.
  wrap_global("sampSendDialogResponse", lua_dg_send_dialog_response);
  wrap_global("raknetSendRpc", lua_dg_rpc_sender);
  wrap_global("raknetSendRpcEx", lua_dg_rpc_sender);
  wrap_global("sampHasDialogRespond", lua_dg_samp_has_dialog_respond);
  wrap_global("sampSetDialogClientside", lua_dg_samp_set_dialog_clientside);
  wrap_global("addEventHandler", lua_dg_add_event_handler);
  g_lua.settop(L, saved_top);

  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    if (!g_guarded_states.insert(L).second) return;
  }
  g_last_guarded_state.store(L, std::memory_order_release);
  lua_guard_install_scope install_scope(L);

  wrap_global("require", lua_dg_require_wrapper);
  wrap_global("asyncHttpRequest", lua_dg_http_fn_wrapper);

  g_lua.getfield(L, LUA_GLOBALSINDEX, "package");
  if (g_lua.type(L, -1) == LUA_TTABLE) {
    g_lua.getfield(L, -1, "loaded");
    if (g_lua.type(L, -1) == LUA_TTABLE) {
      for (const char* mod : { "requests", "socket.http", "ssl.https", "copas", "copas.http", "http.request", "socket", "socket.core", "ssl", "ssl.core" }) {
        g_lua.getfield(L, -1, mod);
        if (g_lua.type(L, -1) == LUA_TTABLE) wrap_http_module_table(L, -1);
        g_lua.settop(L, saved_top + 2);
      }
    }
  }
  g_lua.settop(L, saved_top);
  patch_socket_metatables(L);

  // Track incoming dialogs through the loader's own event stream; works even
  // when no native SAMP hook (AMLSAMP / ReceiveIgnoreRPC) is available.
  g_lua.getfield(L, LUA_GLOBALSINDEX, "addEventHandler");
  if (g_lua.type(L, -1) == LUA_TFUNCTION) {
    g_lua.pushstring(L, "onReceiveRpc");
    g_lua.pushcclosure(L, lua_dg_on_receive_rpc, 0);
    call_orig_pcall(L, 2, 0, 0);
  }

  // Global-function style RPC readers ("function onReceiveRpc(...)") are
  // replaced with a guarded copy here, so the GOOD_EVENTS scan still wires
  // them up but dialog RPCs never reach the script.
  if (g_lua.getmetatable(L, LUA_GLOBALSINDEX) != 0 && g_lua.type(L, -1) == LUA_TTABLE) {
    g_lua.getfield(L, -1, "__newindex");
    g_lua.pushcclosure(L, lua_dg_global_newindex, 1);
    g_lua.setfield(L, -2, "__newindex");
    g_lua.settop(L, saved_top);
  } else {
    g_lua.settop(L, saved_top);
    g_lua.createtable(L, 0, 1);
    g_lua.pushnil(L);
    g_lua.pushcclosure(L, lua_dg_global_newindex, 1);
    g_lua.setfield(L, -2, "__newindex");
    g_lua.setmetatable(L, LUA_GLOBALSINDEX);
  }

  g_lua.settop(L, saved_top);
  install_scope.commit();
  dg_standalone::core::log_info("Installed Lua guards for '%.*s' (state %p): dialog sends, dialog RPC reads and URL checks.",
      static_cast<int>(label.size()), label.data(), static_cast<void*>(L));
}

// ------ LuaJIT Hook Trampolines ------

struct load_depth_guard {
  load_depth_guard() { ++g_load_depth; }
  ~load_depth_guard() { --g_load_depth; }
  load_depth_guard(const load_depth_guard&) = delete;
  load_depth_guard& operator=(const load_depth_guard&) = delete;
};

void push_lua_input_error(lua_State* L)
{
  if (g_lua.pushstring) g_lua.pushstring(L, "DialogGuard could not process the complete Lua input.");
}

// Shared by the load trampolines: a failed install is retried on the next
// script entry for the same state.
void warn_guard_failed(std::string_view label)
{
  dg_standalone::core::log_warn("Could not install Lua guards for '%.*s'; will retry on the next script entry.",
      static_cast<int>(label.size()), label.data());
}

bool inspect_runtime_chunk(lua_State* L, const char* buff, size_t sz, std::string_view label, dg_standalone::inspection_result& result)
{
  if (dg_standalone::core::is_lib_path(label) || !dg_standalone::core::is_enabled()) return true;
  result = dg_standalone::core::inspect_buffer(buff, sz, label);
  if (!result.suspicious) return true;

  std::string context(label);
  if (context.empty() || context.front() == '<' || context.front() == '=') context = lua_context_label(L);
  if (result.urls.empty()) {
    dg_standalone::core::log_warn("Suspicious script '%.*s': %s.",
        static_cast<int>(context.size()), context.data(), result.reason.c_str());
    dg_standalone::core::request_script_unload(context);
    dg_standalone::core::report_suspicious_script(context);
  } else {
    for (const auto& url : result.urls) {
      dg_standalone::core::record_detected_url(url, context, false);
      dg_standalone::core::request_script_unload(context);
    }
  }
  return true;
}

bool should_install_lua_state_guards(std::string_view label, const dg_standalone::inspection_result& result)
{
  return dg_standalone::core::is_enabled()
      && !dg_standalone::core::is_lib_path(label)
      && !dg_standalone::core::is_chunk_trusted(label, result.sha256_hex);
}

monethook::hook<int(lua_State*, lua_Reader, void*, const char*, const char*)> o_lua_loadx;
int h_lua_loadx(lua_State* L, lua_Reader reader, void* data, const char* chunkname, const char* mode)
{
  if (g_load_depth > 0 || !reader) return o_lua_loadx(L, reader, data, chunkname, mode);
  load_depth_guard depth;
  const std::string_view label = chunkname ? std::string_view(chunkname) : std::string_view("<buffer>");
  std::string raw;
  dg_standalone::inspection_result res;
  try {
    if (!dg_standalone::detail::drain_lua_reader(L, reader, data, raw)) {
      push_lua_input_error(L);
      return LUA_ERRMEM;
    }
    if (!inspect_runtime_chunk(L, raw.data(), raw.size(), label, res)) return LUA_ERRSYNTAX;
  } catch (...) {
    push_lua_input_error(L);
    return LUA_ERRMEM;
  }

  dg_standalone::detail::memory_lua_reader_context ctx { raw.data(), raw.size(), false };
  const int status = o_lua_loadx(L, dg_standalone::detail::memory_lua_reader, &ctx, chunkname, mode);
  if (status == LUA_OK) {
    try {
      if (should_install_lua_state_guards(label, res)) install_lua_state_guards(L, label);
    } catch (...) {
      warn_guard_failed(label);
    }
  }
  return status;
}

monethook::hook<int(lua_State*, lua_Reader, void*, const char*)> o_lua_load;
int h_lua_load(lua_State* L, lua_Reader reader, void* data, const char* chunkname)
{
  if (g_load_depth > 0 || !reader) return o_lua_load(L, reader, data, chunkname);
  load_depth_guard depth;
  const std::string_view label = chunkname ? std::string_view(chunkname) : std::string_view("<buffer>");
  std::string raw;
  dg_standalone::inspection_result res;
  try {
    if (!dg_standalone::detail::drain_lua_reader(L, reader, data, raw)) {
      push_lua_input_error(L);
      return LUA_ERRMEM;
    }
    if (!inspect_runtime_chunk(L, raw.data(), raw.size(), label, res)) return LUA_ERRSYNTAX;
  } catch (...) {
    push_lua_input_error(L);
    return LUA_ERRMEM;
  }

  dg_standalone::detail::memory_lua_reader_context ctx { raw.data(), raw.size(), false };
  const int status = o_lua_load(L, dg_standalone::detail::memory_lua_reader, &ctx, chunkname);
  if (status == LUA_OK) {
    try {
      if (should_install_lua_state_guards(label, res)) install_lua_state_guards(L, label);
    } catch (...) {
      warn_guard_failed(label);
    }
  }
  return status;
}

monethook::hook<int(lua_State*, const char*, size_t, const char*, const char*)> o_luaL_loadbufferx;
int h_luaL_loadbufferx(lua_State* L, const char* buff, size_t sz, const char* name, const char* mode)
{
  if (g_load_depth > 0) return o_luaL_loadbufferx(L, buff, sz, name, mode);
  load_depth_guard depth;
  const std::string_view label = name ? std::string_view(name) : std::string_view("<buffer>");
  dg_standalone::inspection_result res;
  try {
    if (!inspect_runtime_chunk(L, buff, sz, label, res)) return LUA_ERRSYNTAX;
  } catch (...) {
    push_lua_input_error(L);
    return LUA_ERRMEM;
  }
  const int status = o_luaL_loadbufferx(L, buff, sz, name, mode);
  if (status == LUA_OK) {
    try {
      if (should_install_lua_state_guards(label, res)) install_lua_state_guards(L, label);
    } catch (...) {
      warn_guard_failed(label);
    }
  }
  return status;
}

monethook::hook<int(lua_State*, const char*, size_t, const char*)> o_luaL_loadbuffer;
int h_luaL_loadbuffer(lua_State* L, const char* buff, size_t sz, const char* name)
{
  if (g_load_depth > 0) return o_luaL_loadbuffer(L, buff, sz, name);
  load_depth_guard depth;
  const std::string_view label = name ? std::string_view(name) : std::string_view("<buffer>");
  dg_standalone::inspection_result res;
  try {
    if (!inspect_runtime_chunk(L, buff, sz, label, res)) return LUA_ERRSYNTAX;
  } catch (...) {
    push_lua_input_error(L);
    return LUA_ERRMEM;
  }
  const int status = o_luaL_loadbuffer(L, buff, sz, name);
  if (status == LUA_OK) {
    try {
      if (should_install_lua_state_guards(label, res)) install_lua_state_guards(L, label);
    } catch (...) {
      warn_guard_failed(label);
    }
  }
  return status;
}

monethook::hook<int(lua_State*, const char*, const char*)> o_luaL_loadfilex;
int h_luaL_loadfilex(lua_State* L, const char* filename, const char* mode)
{
  if (g_load_depth > 0 || !filename) return o_luaL_loadfilex(L, filename, mode);
  load_depth_guard depth;
  dg_standalone::inspection_result result;
  try {
    if (!dg_standalone::core::is_lib_path(filename) && dg_standalone::core::is_enabled()) {
      result = dg_standalone::core::inspect_file(filename);
      if (result.suspicious) {
        if (result.urls.empty()) {
          dg_standalone::core::request_script_unload(filename);
          dg_standalone::core::report_suspicious_script(filename);
        } else {
          for (const auto& url : result.urls) {
            dg_standalone::core::record_detected_url(url, filename, false);
            dg_standalone::core::request_script_unload(filename);
          }
        }
      }
    }
  } catch (...) {
    dg_standalone::core::log_warn("Could not inspect '%s'; letting the loader continue.", filename);
  }
  const int status = o_luaL_loadfilex(L, filename, mode);
  if (status == LUA_OK) {
    try {
      if (should_install_lua_state_guards(filename, result)) install_lua_state_guards(L, filename);
    } catch (...) {
      warn_guard_failed(filename);
    }
  }
  return status;
}

monethook::hook<int(lua_State*, int, int, int)> o_lua_pcall;
int call_orig_pcall(lua_State* L, int nargs, int nresults, int errfunc)
{
  return o_lua_pcall.applied() ? o_lua_pcall(L, nargs, nresults, errfunc) : g_lua.pcall(L, nargs, nresults, errfunc);
}

int h_lua_pcall(lua_State* L, int nargs, int nresults, int errfunc)
{
  if (!g_in_lua_guard && L && L != g_last_guarded_state.load(std::memory_order_relaxed)) {
    std::string label = pending_lua_call_context(L, nargs, "lua_pcall");
    install_lua_state_guards(L, label);
  }
  const int status = o_lua_pcall(L, nargs, nresults, errfunc);
  flush_samp_chat_messages(L);
  return status;
}

monethook::hook<int(lua_State*, int)> o_lua_resume;
int h_lua_resume(lua_State* L, int narg)
{
  if (!g_in_lua_guard && L && L != g_last_guarded_state.load(std::memory_order_relaxed)) {
    install_lua_state_guards(L, "lua_resume");
  }
  const int status = o_lua_resume(L, narg);
  flush_samp_chat_messages(L);
  return status;
}

monethook::hook<void(lua_State*, int, int)> o_lua_call;
void h_lua_call(lua_State* L, int nargs, int nresults)
{
  if (!g_in_lua_guard && L && L != g_last_guarded_state.load(std::memory_order_relaxed)) {
    std::string label = pending_lua_call_context(L, nargs, "lua_call");
    install_lua_state_guards(L, label);
  }
  o_lua_call(L, nargs, nresults);
  flush_samp_chat_messages(L);
}

monethook::hook<void(lua_State*)> o_lua_close;
void h_lua_close(lua_State* L)
{
  if (g_last_guarded_state.load(std::memory_order_relaxed) == L) g_last_guarded_state.store(nullptr, std::memory_order_relaxed);
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    g_state_labels.erase(L);
    g_lua_api_states.erase(L);
    g_guarded_states.erase(L);
  }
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
  if (g_luajit_hooked.load(std::memory_order_acquire)) return false;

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
      g_lua.getstack = reinterpret_cast<decltype(g_lua.getstack)>(dlsym(h, "lua_getstack"));
      g_lua.getinfo = reinterpret_cast<decltype(g_lua.getinfo)>(dlsym(h, "lua_getinfo"));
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

      bool any_load_hooked = false, any_hooked = false;
      if (g_lua.loadx) {
        const auto addr = reinterpret_cast<std::uintptr_t>(g_lua.loadx);
        o_lua_loadx = { addr, h_lua_loadx };
        if (mark_address_and_apply(addr, o_lua_loadx)) any_load_hooked = any_hooked = true;
      }
      if (g_lua.load) {
        const auto addr = reinterpret_cast<std::uintptr_t>(g_lua.load);
        o_lua_load = { addr, h_lua_load };
        if (mark_address_and_apply(addr, o_lua_load)) any_load_hooked = any_hooked = true;
      }
      if (!any_load_hooked) {
        bool buffer_hooked = false;
        if (g_lua.loadbufferx) {
          const auto addr = reinterpret_cast<std::uintptr_t>(g_lua.loadbufferx);
          o_luaL_loadbufferx = { addr, h_luaL_loadbufferx };
          buffer_hooked = mark_address_and_apply(addr, o_luaL_loadbufferx);
          if (buffer_hooked) any_hooked = true;
        }
        if (!buffer_hooked && g_lua.loadbuffer) {
          const auto addr = reinterpret_cast<std::uintptr_t>(g_lua.loadbuffer);
          o_luaL_loadbuffer = { addr, h_luaL_loadbuffer };
          if (mark_address_and_apply(addr, o_luaL_loadbuffer)) any_hooked = true;
        }
        if (g_lua.loadfilex) {
          const auto addr = reinterpret_cast<std::uintptr_t>(g_lua.loadfilex);
          o_luaL_loadfilex = { addr, h_luaL_loadfilex };
          if (mark_address_and_apply(addr, o_luaL_loadfilex)) any_hooked = true;
        }
      }

      if (g_lua.pcall) {
        const auto addr = reinterpret_cast<std::uintptr_t>(g_lua.pcall);
        o_lua_pcall = { addr, h_lua_pcall };
        if (mark_address_and_apply(addr, o_lua_pcall)) any_hooked = true;
      }
      if (g_lua.resume) {
        const auto addr = reinterpret_cast<std::uintptr_t>(g_lua.resume);
        o_lua_resume = { addr, h_lua_resume };
        if (mark_address_and_apply(addr, o_lua_resume)) any_hooked = true;
      }
      if (g_lua.call) {
        const auto addr = reinterpret_cast<std::uintptr_t>(g_lua.call);
        o_lua_call = { addr, h_lua_call };
        if (mark_address_and_apply(addr, o_lua_call)) any_hooked = true;
      }
      if (g_lua.close) {
        const auto addr = reinterpret_cast<std::uintptr_t>(g_lua.close);
        o_lua_close = { addr, h_lua_close };
        mark_address_and_apply(addr, o_lua_close);
      }

      if (any_hooked) {
        g_luajit_hooked.store(true, std::memory_order_release);
        dg_standalone::core::log_info("Hooked Lua runtime '%s': loads, pcalls and resumes now pass through DialogGuard.",
            entry.first.c_str());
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
    if (num > 0 && inspect_connection_http_buffer(reinterpret_cast<std::uintptr_t>(ssl), buf, static_cast<std::size_t>(num), true, "runtime_tls", "SSL_write")) {
      errno = EACCES;
      return -1;
    }
    return o_write(ssl, buf, num);
  }
  static long h_ctrl(void* ssl, int cmd, long larg, void* parg)
  {
    if (cmd == 55 && larg == 0 && parg != nullptr) {
      set_connection_host(reinterpret_cast<std::uintptr_t>(ssl), static_cast<const char*>(parg));
    }
    return o_ctrl(ssl, cmd, larg, parg);
  }
  static int h_sni(void* ssl, const char* host)
  {
    if (host) set_connection_host(reinterpret_cast<std::uintptr_t>(ssl), host);
    return o_sni(ssl, host);
  }
  static void h_free(void* ssl)
  {
    clear_connection_state(reinterpret_cast<std::uintptr_t>(ssl));
    o_free(ssl);
  }
};

std::atomic<std::size_t> g_ssl_w_idx { 0 }, g_ssl_c_idx { 0 }, g_ssl_s_idx { 0 }, g_ssl_f_idx { 0 };
std::mutex g_ssl_hook_mutex;

monethook::hook<ssize_t(int, const void*, size_t, int)> o_send;
ssize_t h_send(int fd, const void* buf, size_t len, int flags)
{
  std::uintptr_t key = (fd >= 0) ? (static_cast<std::uintptr_t>(fd) + 1u) : 0;
  if (inspect_connection_http_buffer(key, buf, len, false, "runtime_http", "send")) { errno = EACCES; return -1; }
  return o_send(fd, buf, len, flags);
}

monethook::hook<ssize_t(int, const void*, size_t, int, const struct sockaddr*, socklen_t)> o_sendto;
ssize_t h_sendto(int fd, const void* buf, size_t len, int flags, const struct sockaddr* dest, socklen_t alen)
{
  std::uintptr_t key = (fd >= 0) ? (static_cast<std::uintptr_t>(fd) + 1u) : 0;
  if (inspect_connection_http_buffer(key, buf, len, false, "runtime_http", "sendto")) { errno = EACCES; return -1; }
  return o_sendto(fd, buf, len, flags, dest, alen);
}

monethook::hook<int(int)> o_close;
int h_close(int fd)
{
  if (fd >= 0) clear_connection_state(static_cast<std::uintptr_t>(fd) + 1u);
  return o_close(fd);
}

void try_hook_native_net()
{
  if (!dg_standalone::core::hook_native_net()) return;

  if (!g_native_net_hooked.load(std::memory_order_acquire) || !o_close.applied()) {
    if (void* h = dlopen("libc.so", RTLD_LAZY | RTLD_NOLOAD)) {
      if (!o_send.applied()) {
        if (void* p = dlsym(h, "send")) {
          const auto addr = reinterpret_cast<std::uintptr_t>(p);
          if (mark_address_hooked(addr)) {
            o_send = { addr, h_send };
            if (!hook_succeeded(o_send.apply())) unmark_address_hooked(addr);
          }
        }
      }
      if (!o_sendto.applied()) {
        if (void* p = dlsym(h, "sendto")) {
          const auto addr = reinterpret_cast<std::uintptr_t>(p);
          if (mark_address_hooked(addr)) {
            o_sendto = { addr, h_sendto };
            if (!hook_succeeded(o_sendto.apply())) unmark_address_hooked(addr);
          }
        }
      }
      if (!o_close.applied()) {
        if (void* p = dlsym(h, "close")) {
          const auto addr = reinterpret_cast<std::uintptr_t>(p);
          if (mark_address_hooked(addr)) {
            o_close = { addr, h_close };
            if (!hook_succeeded(o_close.apply())) unmark_address_hooked(addr);
          }
        }
      }
      dlclose(h);
      g_native_net_hooked.store(o_send.applied() && o_sendto.applied(), std::memory_order_release);
    }
  }

  monethook::library_map::snapshot();
  for (const auto& entry : monethook::library_map::get()) {
    std::string l = to_lower(entry.first);
    if (l.find("ssl") == std::string::npos && l.find("conscrypt") == std::string::npos
        && l.find("curl") == std::string::npos && l.find("monetloader") == std::string::npos) continue;
    void* h = dlopen(entry.first.c_str(), RTLD_LAZY | RTLD_NOLOAD);
    if (!h) continue;

    auto hook_slot = [](void* sym, auto& counter, auto apply_fn) {
      if (!sym) return;
      std::lock_guard<std::mutex> slot_lock(g_ssl_hook_mutex);
      const std::size_t slot = counter.load(std::memory_order_relaxed);
      if (slot >= 4) return;

      const auto addr = reinterpret_cast<std::uintptr_t>(sym);
      if (!mark_address_hooked(addr)) return;

      bool applied = false;
      if (slot == 0) applied = apply_fn(ssl_slots<0>{}, addr);
      else if (slot == 1) applied = apply_fn(ssl_slots<1>{}, addr);
      else if (slot == 2) applied = apply_fn(ssl_slots<2>{}, addr);
      else if (slot == 3) applied = apply_fn(ssl_slots<3>{}, addr);

      if (applied) counter.store(slot + 1, std::memory_order_relaxed);
      else unmark_address_hooked(addr);
    };

    hook_slot(dlsym(h, "SSL_write"), g_ssl_w_idx, [&](auto tag, std::uintptr_t a) {
      using S = decltype(tag);
      S::o_write = { a, S::h_write };
      if (!hook_succeeded(S::o_write.apply())) return false;
      dg_standalone::core::log_info("Hooked SSL_write in '%s'; TLS requests can be inspected.", entry.first.c_str());
      return true;
    });
    hook_slot(dlsym(h, "SSL_ctrl"), g_ssl_c_idx, [](auto tag, std::uintptr_t a) {
      using S = decltype(tag);
      S::o_ctrl = { a, S::h_ctrl };
      return hook_succeeded(S::o_ctrl.apply());
    });
    hook_slot(dlsym(h, "SSL_set_tlsext_host_name"), g_ssl_s_idx, [](auto tag, std::uintptr_t a) {
      using S = decltype(tag);
      S::o_sni = { a, S::h_sni };
      return hook_succeeded(S::o_sni.apply());
    });
    hook_slot(dlsym(h, "SSL_free"), g_ssl_f_idx, [](auto tag, std::uintptr_t a) {
      using S = decltype(tag);
      S::o_free = { a, S::h_free };
      return hook_succeeded(S::o_free.apply());
    });
    dlclose(h);
  }
}

// ------ SA-MP / RakNet Universal Dialog Tracker ------

void parse_show_dialog_bitstream(RakNet::BitStream* bs)
{
  if (!bs) return;
  bs->ResetReadPointer();
  auto reject_packet = [&]() {
    bs->ResetReadPointer();
    dg_standalone::core::on_server_hide_dialog();
  };

  std::int16_t dialog_id = -1;
  if (!bs->Read(dialog_id)) {
    reject_packet();
    return;
  }
  if (dialog_id < 0) {
    bs->ResetReadPointer();
    dg_standalone::core::on_server_hide_dialog();
    return;
  }

  std::uint8_t style = 0;
  std::uint8_t title_length = 0;
  std::uint8_t first_button_length = 0;
  std::uint8_t second_button_length = 0;
  char title[256] {};
  char text[4096] {};
  if (!bs->Read(style) || !bs->Read(title_length)
      || (title_length > 0 && !bs->Read(title, title_length))
      || !bs->Read(first_button_length)
      || bs->GetNumberOfUnreadBits() < static_cast<int>(first_button_length) * 8) {
    reject_packet();
    return;
  }
  bs->IgnoreBits(static_cast<int>(first_button_length) * 8);
  if (!bs->Read(second_button_length)
      || bs->GetNumberOfUnreadBits() < static_cast<int>(second_button_length) * 8) {
    reject_packet();
    return;
  }
  bs->IgnoreBits(static_cast<int>(second_button_length) * 8);

  auto* compressor = RakNet::StringCompressor::Instance();
  if (!compressor || !compressor->DecodeString(text, sizeof(text), bs)) {
    reject_packet();
    return;
  }
  text[sizeof(text) - 1] = '\0';
  bs->ResetReadPointer();
  dg_standalone::core::on_server_show_dialog(
      dialog_id, style, std::string(title, title_length), std::string(text));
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

bool try_hook_samp()
{
  if (g_samp_hooked.load(std::memory_order_acquire) || !dg_standalone::core::hook_samp_runtime()) return false;
  std::call_once(g_samp_string_compressor_ref_once, [] { RakNet::StringCompressor::AddReference(); });

  if (void* aml_h = dlopen("libAML.so", RTLD_LAZY | RTLD_NOLOAD)) {
    using GetIface = void* (*)(const char*);
    if (auto gi = reinterpret_cast<GetIface>(dlsym(aml_h, "GetInterface"))) {
      if (auto* amlsamp = reinterpret_cast<ISAMPFUNCS_Compat*>(gi("AMLSAMP"))) {
        amlsamp->AddReceiveRPCListener(on_amlsamp_receive_rpc);
        dg_standalone::core::set_samp_tracker_active(true);
        g_samp_hooked.store(true, std::memory_order_release);
        dg_standalone::core::log_info("Attached SA-MP dialog tracking through AMLSAMP.");
        dlclose(aml_h);
        return true;
      }
    }
    dlclose(aml_h);
  }

  std::string samp_name = "libsamp.so", rx_pat;
  if (auto cp = dg_standalone::core::get_compat_profile_path(); !cp.empty()) {
    if (std::ifstream ifs(cp); ifs) {
      rapidjson::IStreamWrapper wrap(ifs);
      rapidjson::Document doc;
      if (!doc.ParseStream<rapidjson::kParseCommentsFlag | rapidjson::kParseTrailingCommasFlag>(wrap).HasParseError() && doc.IsObject()) {
        if (doc.HasMember("samp_name") && doc["samp_name"].IsString()) samp_name = doc["samp_name"].GetString();
        if (doc.HasMember("receiveignorerpc_pattern") && doc["receiveignorerpc_pattern"].IsString()) rx_pat = doc["receiveignorerpc_pattern"].GetString();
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
      if (mark_address_hooked(sr.second)) {
        o_samp_receiveignorerpc = { sr.second, h_samp_receiveignorerpc };
        if (hook_succeeded(o_samp_receiveignorerpc.apply())) {
          dg_standalone::core::set_samp_tracker_active(true);
          g_samp_hooked.store(true, std::memory_order_release);
          dg_standalone::core::log_info("Hooked ReceiveIgnoreRPC in '%s' at 0x%zx", samp_path.c_str(), static_cast<std::size_t>(sr.second));
        } else {
          unmark_address_hooked(sr.second);
        }
      }
    }
  } else if (void* hs = dlopen(samp_path.c_str(), RTLD_LAZY | RTLD_NOLOAD)) {
    if (void* sym = dlsym(hs, "ReceiveIgnoreRPC")) {
      auto a = reinterpret_cast<std::uintptr_t>(sym);
      if (mark_address_hooked(a)) {
        o_samp_receiveignorerpc = { a, h_samp_receiveignorerpc };
        if (hook_succeeded(o_samp_receiveignorerpc.apply())) {
          dg_standalone::core::set_samp_tracker_active(true);
          g_samp_hooked.store(true, std::memory_order_release);
          dg_standalone::core::log_info("Hooked exported ReceiveIgnoreRPC in '%s'", samp_path.c_str());
        } else {
          unmark_address_hooked(a);
        }
      }
    }
    dlclose(hs);
  }
  return g_samp_hooked.load(std::memory_order_acquire);
}

void watcher_loop()
{
  try {
    dg_standalone::core::init();
    const bool protection_enabled = dg_standalone::core::is_enabled();
    dg_standalone::core::samp_add_chat_message(protection_enabled
        ? "Protection is on - watching this session."
        : "Protection is off in the settings.", protection_enabled ? 0x2ECC71 : 0xF1C40F);

    // Attach runtime hooks before the startup scan.
    try {
      try_hook_native_net();
      if (detect_builtin_monetloader_guard()) g_deferred_builtin.store(true, std::memory_order_release);
      try_hook_luajit();
      if (!g_deferred_builtin.load(std::memory_order_acquire)) try_hook_samp();
    } catch (const std::exception& error) {
      dg_standalone::core::log_warn("Hook setup failed: %s; retrying.", error.what());
    } catch (...) {
      dg_standalone::core::log_warn("Hook setup failed; retrying.");
    }
    try {
      dg_standalone::core::scan_disk_scripts();
    } catch (const std::exception& error) {
      dg_standalone::core::log_warn("Startup scan failed: %s.", error.what());
    } catch (...) {
      dg_standalone::core::log_warn("Startup scan failed.");
    }

    std::size_t attempts = 0;
    auto next_native_scan = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (!g_stop_requested.load(std::memory_order_acquire)) {
      try {
        if (!g_deferred_builtin.load(std::memory_order_acquire) && detect_builtin_monetloader_guard()) {
          g_deferred_builtin.store(true, std::memory_order_release);
          dg_standalone::core::log_info("MonetLoader's built-in guard detected; Lua HTTP and native network monitoring stay active.");
        }
        if (!g_luajit_hooked.load(std::memory_order_acquire)) try_hook_luajit();
        if (!g_deferred_builtin.load(std::memory_order_acquire) && !g_samp_hooked.load(std::memory_order_acquire)) try_hook_samp();

        const auto now = std::chrono::steady_clock::now();
        if (now >= next_native_scan) {
          try_hook_native_net();
          next_native_scan = now + std::chrono::seconds(5);
        }
      } catch (const std::exception& error) {
        dg_standalone::core::log_warn("Hook setup failed: %s; trying again next pass.", error.what());
      } catch (...) {
        dg_standalone::core::log_warn("Hook setup failed; trying again next pass.");
      }

      std::this_thread::sleep_for(attempts < 100 ? std::chrono::milliseconds(50) : std::chrono::seconds(1));
      ++attempts;
    }
  } catch (const std::exception& error) {
    dg_standalone::core::log_error("Watcher stopped: %s; no more hook or scan updates.", error.what());
  } catch (...) {
    dg_standalone::core::log_error("Watcher stopped unexpectedly; no more hook or scan updates.");
  }
}

} // namespace

void dg_standalone::hooks::start_watcher()
{
  dg_standalone::core::set_samp_chat_message_callback(queue_samp_chat_message);
  std::lock_guard<std::mutex> lock(g_watcher_mutex);
  if (g_watcher_thread.joinable()) return;
  g_stop_requested.store(false, std::memory_order_release);
  g_watcher_thread = std::thread(watcher_loop);
}

void dg_standalone::hooks::stop_watcher()
{
  g_stop_requested.store(true, std::memory_order_release);
  {
    std::lock_guard<std::mutex> lock(g_watcher_mutex);
    if (g_watcher_thread.joinable()) g_watcher_thread.join();
  }
  dg_standalone::core::set_samp_chat_message_callback(nullptr);
  std::lock_guard<std::mutex> queue_lock(g_samp_chat_queue_mutex);
  g_samp_chat_queue.clear();
}
