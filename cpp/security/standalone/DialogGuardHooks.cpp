#include "DialogGuard.h"
#include "DialogGuardReader.h"
#include "DialogGuardResponse.h"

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
#include <chrono>
#include <cstring>
#include <dlfcn.h>
#include <deque>
#include <fstream>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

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
std::atomic<bool> g_samp_tracker_hooked { false };
std::atomic<bool> g_samp_response_hooked { false };
std::atomic<bool> g_deferred_builtin { false };
std::once_flag g_samp_string_compressor_ref_once;
std::thread g_watcher_thread;
std::mutex g_watcher_mutex;
std::atomic<bool> g_watcher_running { false };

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

// --- LuaJIT runtime hooks ---
struct {
  int (*loadx)(lua_State*, lua_Reader, void*, const char*, const char*) = nullptr;
  int (*load)(lua_State*, lua_Reader, void*, const char*) = nullptr;
  int (*loadbufferx)(lua_State*, const char*, size_t, const char*, const char*) = nullptr;
  int (*loadbuffer)(lua_State*, const char*, size_t, const char*) = nullptr;
  int (*loadfilex)(lua_State*, const char*, const char*) = nullptr;
  void (*close)(lua_State*) = nullptr;
  int (*gettop)(lua_State*) = nullptr;
  void (*settop)(lua_State*, int) = nullptr;
  void (*replace)(lua_State*, int) = nullptr;
  int (*checkstack)(lua_State*, int) = nullptr;
  int (*type)(lua_State*, int) = nullptr;
  int (*getstack)(lua_State*, int, lua_Debug*) = nullptr;
  int (*getinfo)(lua_State*, const char*, lua_Debug*) = nullptr;
  const char* (*tolstring)(lua_State*, int, size_t*) = nullptr;
  lua_Integer (*tointeger)(lua_State*, int) = nullptr;
  int (*toboolean)(lua_State*, int) = nullptr;
  lua_CFunction (*tocfunction)(lua_State*, int) = nullptr;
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

std::mutex g_states_mutex;
std::unordered_map<lua_State*, std::string> g_state_labels;
std::unordered_set<lua_State*> g_lua_api_states;
std::unordered_set<lua_State*> g_guarded_states;
std::atomic<lua_State*> g_last_guarded_state { nullptr };
std::atomic<lua_State*> g_last_api_state { nullptr };
thread_local int g_load_depth = 0;
thread_local bool g_in_lua_guard = false;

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
  return g_lua.gettop && g_lua.settop && g_lua.replace && g_lua.type && g_lua.tolstring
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
  // Lua may report a wrapper module as the source; use MonetLoader's script path when available.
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

void flush_samp_chat_messages(lua_State* L)
{
  if (!L || !g_lua.gettop || !g_lua.settop || !g_lua.getfield || !g_lua.type
      || !g_lua.pushvalue || !g_lua.pushlstring || !g_lua.pushinteger
      || g_samp_chat_flush_active.test_and_set(std::memory_order_acquire)) return;

  const int saved_top = g_lua.gettop(L);
  if (g_lua.checkstack && !g_lua.checkstack(L, 4)) {
    g_samp_chat_flush_active.clear(std::memory_order_release);
    return;
  }
  g_lua.getfield(L, LUA_GLOBALSINDEX, "sampAddChatMessage");
  if (g_lua.type(L, -1) != LUA_TFUNCTION) {
    g_lua.settop(L, saved_top);
    g_samp_chat_flush_active.clear(std::memory_order_release);
    return;
  }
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
    const bool was_in_guard = g_in_lua_guard;
    g_in_lua_guard = true;
    const int status = call_orig_pcall(L, 2, 0, 0);
    g_in_lua_guard = was_in_guard;
    g_lua.settop(L, function_index);
    if (status != LUA_OK) {
      std::lock_guard<std::mutex> lock(g_samp_chat_queue_mutex);
      if (g_samp_chat_queue.size() >= 64) g_samp_chat_queue.pop_back();
      g_samp_chat_queue.push_front(std::move(message));
      break;
    }
  }
  g_lua.settop(L, saved_top);
  g_samp_chat_flush_active.clear(std::memory_order_release);
}

// Wrappers for Lua's dialog-response APIs.

int call_lua_upvalue(lua_State* L)
{
  const int nargs = g_lua.gettop(L);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    return 0;
  }
  return g_lua.gettop(L) - nargs;
}

int lua_dg_samp_has_dialog_respond(lua_State* L)
{
  if (!dg_standalone::core::is_enabled()) return call_lua_upvalue(L);
  if (dg_standalone::core::should_protect_active_dialog() && dg_standalone::core::protect_client_dialog_api()) {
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
  if (!dg_standalone::core::is_enabled()) return call_lua_upvalue(L);
  if (g_lua.gettop(L) >= 1 && g_lua.toboolean(L, 1) != 0
      && dg_standalone::core::protect_client_dialog_api() && dg_standalone::core::should_protect_active_dialog()) {
    dg_standalone::core::record_blocked_event(lua_state_label(L), 0, false);
    return 0;
  }
  int nargs = g_lua.gettop(L);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  call_orig_pcall(L, nargs, LUA_MULTRET, 0);
  return g_lua.gettop(L) - nargs;
}

bool call_lua_bitstream_noresult(lua_State* L, const char* name, int bs_index)
{
  const int saved_top = g_lua.gettop(L);
  g_lua.getfield(L, LUA_GLOBALSINDEX, name);
  if (g_lua.type(L, -1) != LUA_TFUNCTION) {
    g_lua.settop(L, saved_top);
    return false;
  }
  g_lua.pushvalue(L, bs_index);
  const bool ok = call_orig_pcall(L, 1, 0, 0) == LUA_OK;
  g_lua.settop(L, saved_top);
  return ok;
}

bool call_lua_bitstream_integer(lua_State* L, const char* name, int bs_index, lua_Integer& result)
{
  const int saved_top = g_lua.gettop(L);
  g_lua.getfield(L, LUA_GLOBALSINDEX, name);
  if (g_lua.type(L, -1) != LUA_TFUNCTION) {
    g_lua.settop(L, saved_top);
    return false;
  }
  g_lua.pushvalue(L, bs_index);
  const bool called = call_orig_pcall(L, 1, 1, 0) == LUA_OK;
  const bool ok = called && g_lua.type(L, -1) == LUA_TNUMBER;
  if (ok) result = g_lua.tointeger(L, -1);
  g_lua.settop(L, saved_top);
  return ok;
}

bool call_lua_bitstream_write_integer(lua_State* L, const char* name, int bs_index, lua_Integer value)
{
  const int saved_top = g_lua.gettop(L);
  g_lua.getfield(L, LUA_GLOBALSINDEX, name);
  if (g_lua.type(L, -1) != LUA_TFUNCTION) {
    g_lua.settop(L, saved_top);
    return false;
  }
  g_lua.pushvalue(L, bs_index);
  g_lua.pushinteger(L, value);
  const bool ok = call_orig_pcall(L, 2, 0, 0) == LUA_OK;
  g_lua.settop(L, saved_top);
  return ok;
}

bool call_lua_bitstream_write_string(lua_State* L, int bs_index, std::string_view value)
{
  const int saved_top = g_lua.gettop(L);
  g_lua.getfield(L, LUA_GLOBALSINDEX, "raknetBitStreamWriteString");
  if (g_lua.type(L, -1) != LUA_TFUNCTION) {
    g_lua.settop(L, saved_top);
    return false;
  }
  g_lua.pushvalue(L, bs_index);
  g_lua.pushlstring(L, value.data(), value.size());
  const bool ok = call_orig_pcall(L, 2, 0, 0) == LUA_OK;
  g_lua.settop(L, saved_top);
  return ok;
}

bool read_lua_dialog_response(lua_State* L, int bs_index,
    dg_standalone::detail::dialog_response_fields& fields)
{
  fields = {};
  lua_Integer bits = -1;
  const lua_Integer max_bits = static_cast<lua_Integer>(
      dg_standalone::detail::kMaxDialogResponseSize * 8);
  if (!call_lua_bitstream_integer(L, "raknetBitStreamGetNumberOfBitsUsed", bs_index, bits)
      || bits < 16 || bits > max_bits || (bits & 7) != 0) return false;

  lua_Integer address = 0;
  if (!call_lua_bitstream_integer(L, "raknetBitStreamGetDataPtr", bs_index, address) || address == 0)
    return false;

  const auto* data = reinterpret_cast<const unsigned char*>(
      static_cast<std::uintptr_t>(static_cast<std::uint64_t>(address)));
  return dg_standalone::detail::read_dialog_response(data, static_cast<std::size_t>(bits / 8), fields);
}

bool rewrite_lua_dialog_response(lua_State* L, int bs_index,
    const dg_standalone::detail::dialog_response_fields& fields, std::string_view replacement)
{
  if (!fields.valid || replacement.size() > UINT8_MAX) return false;

  // Keep the dialog ID, button, and list item unchanged; replace only the input text.
  if (!call_lua_bitstream_noresult(L, "raknetBitStreamResetWritePointer", bs_index)
      || !call_lua_bitstream_write_integer(L, "raknetBitStreamWriteInt16", bs_index, fields.dialog_id)
      || !call_lua_bitstream_write_integer(L, "raknetBitStreamWriteInt8", bs_index, fields.button)
      || !call_lua_bitstream_write_integer(L, "raknetBitStreamWriteInt16", bs_index, fields.list_item)
      || !call_lua_bitstream_write_integer(L, "raknetBitStreamWriteInt8", bs_index,
          static_cast<lua_Integer>(replacement.size()))
      || !call_lua_bitstream_write_string(L, bs_index, replacement)) return false;
  return call_lua_bitstream_noresult(L, "raknetBitStreamResetReadPointer", bs_index);
}

int call_lua_event_handler(lua_State* L, int nargs, bool skip_observer)
{
  if (skip_observer) {
    g_lua.settop(L, nargs);
    g_lua.pushboolean(L, 0);
    return 1;
  }

  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    g_lua.settop(L, nargs);
    g_lua.pushboolean(L, 0);
    return 1;
  }
  return g_lua.gettop(L) - nargs;
}

std::string_view response_replacement(dg_standalone::guard_action action)
{
  return action == dg_standalone::guard_action::redact ? "[REDACTED]" : "[BLOCKED]";
}

int lua_dg_samp_send_dialog_response(lua_State* L)
{
  if (!dg_standalone::core::is_enabled()) return call_lua_upvalue(L);

  dg_standalone::guard_action action {};
  if (!dg_standalone::core::get_active_dialog_response_action(action)) return call_lua_upvalue(L);

  const int original_top = g_lua.gettop(L);
  const lua_Integer raw_id = original_top >= 1 && g_lua.type(L, 1) == LUA_TNUMBER
      ? g_lua.tointeger(L, 1) : 0;
  const std::uint16_t dialog_id = raw_id >= 0 && raw_id <= 65535
      ? static_cast<std::uint16_t>(raw_id) : 0;
  const std::string_view replacement = response_replacement(action);

  size_t input_size = 0;
  const char* input = original_top >= 4 && g_lua.type(L, 4) == LUA_TSTRING
      ? g_lua.tolstring(L, 4, &input_size) : nullptr;
  const bool already_replaced = input && input_size == replacement.size()
      && std::memcmp(input, replacement.data(), replacement.size()) == 0;

  if (!g_lua.replace) {
    dg_standalone::core::record_blocked_event(lua_state_label(L), dialog_id, false);
    return 0;
  }
  while (g_lua.gettop(L) < 4) g_lua.pushnil(L);
  g_lua.pushlstring(L, replacement.data(), replacement.size());
  g_lua.replace(L, 4);

  if (!already_replaced) {
    dg_standalone::core::record_blocked_event(lua_state_label(L), dialog_id,
        action == dg_standalone::guard_action::redact);
  }
  if (action == dg_standalone::guard_action::block) return 0;

  const int results = call_lua_upvalue(L);
  dg_standalone::core::on_client_dialog_response(dialog_id);
  return results;
}

int lua_dg_on_send_rpc_wrapper(lua_State* L)
{
  if (!dg_standalone::core::is_enabled()) return call_lua_upvalue(L);
  const int nargs = g_lua.gettop(L);
  if (nargs < 1 || g_lua.type(L, 1) != LUA_TNUMBER
      || static_cast<int>(g_lua.tointeger(L, 1)) != RakNet::RPC_DialogResponse) return call_lua_upvalue(L);

  dg_standalone::guard_action action {};
  if (!dg_standalone::core::get_active_dialog_response_action(action)) return call_lua_upvalue(L);

  const std::string_view replacement = response_replacement(action);
  dg_standalone::detail::dialog_response_fields fields {};
  const bool valid = nargs >= 2
      && (g_lua.type(L, 2) == LUA_TUSERDATA || g_lua.type(L, 2) == LUA_TLIGHTUSERDATA)
      && read_lua_dialog_response(L, 2, fields);
  const bool already_replaced = valid
      && dg_standalone::detail::response_text_is(fields, replacement);
  const bool rewritten = valid && rewrite_lua_dialog_response(L, 2, fields, replacement);
  const std::uint16_t dialog_id = fields.has_dialog_id ? fields.dialog_id : 0;

  if (!rewritten) {
    if (!already_replaced)
      dg_standalone::core::record_blocked_event(lua_state_label(L), dialog_id, false);
    g_lua.settop(L, nargs);
    g_lua.pushboolean(L, 0);
    return 1;
  }
  if (!already_replaced) {
    dg_standalone::core::record_blocked_event(lua_state_label(L), dialog_id,
        action == dg_standalone::guard_action::redact);
  }
  return call_lua_event_handler(L, nargs, action == dg_standalone::guard_action::block);
}

int lua_dg_add_event_handler(lua_State* L)
{
  if (!dg_standalone::core::is_enabled()) return call_lua_upvalue(L);
  int nargs = g_lua.gettop(L);
  if (nargs >= 2 && g_lua.type(L, 1) == LUA_TSTRING && g_lua.type(L, 2) == LUA_TFUNCTION) {
    size_t len = 0;
    const char* name = g_lua.tolstring(L, 1, &len);
    if (name && std::string_view(name, len) == "onSendRpc") {
      g_lua.pushvalue(L, 2);
      g_lua.pushcclosure(L, lua_dg_on_send_rpc_wrapper, 1);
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
  if (!dg_standalone::core::is_enabled()) {
    if (g_lua.type(L, lua_upvalueindex(1)) == LUA_TFUNCTION) return call_lua_upvalue(L);
    g_lua.pushvalue(L, 2);
    g_lua.pushvalue(L, 3);
    g_lua.rawset(L, 1);
    return 0;
  }
  if (g_lua.type(L, 2) == LUA_TSTRING && g_lua.type(L, 3) == LUA_TFUNCTION) {
    size_t len = 0;
    const char* key = g_lua.tolstring(L, 2, &len);
    if (key && std::string_view(key, len) == "onSendRpc") {
      g_lua.pushvalue(L, 2);
      g_lua.pushvalue(L, 3);
      g_lua.pushcclosure(L, lua_dg_on_send_rpc_wrapper, 1);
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

int lua_dg_api_is_enabled(lua_State* L)
{
  g_lua.pushboolean(L, dg_standalone::core::is_enabled());
  return 1;
}

int lua_dg_api_is_paused_after_startup_scan(lua_State* L)
{
  g_lua.pushboolean(L, dg_standalone::core::is_paused_after_startup_scan());
  return 1;
}

int lua_dg_api_set_enabled(lua_State* L)
{
  if (is_dialogguard_companion(L) && g_lua.gettop(L) > 0) {
    const bool enabled = g_lua.toboolean(L, 1) != 0;
    dg_standalone::core::set_enabled(enabled);
    if (enabled) dg_standalone::hooks::start_watcher();
    else dg_standalone::hooks::stop_watcher();
  }
  return 0;
}

int lua_dg_api_client_dialog_api_protection(lua_State* L)
{
  g_lua.pushboolean(L, dg_standalone::core::protect_client_dialog_api());
  return 1;
}

int lua_dg_api_set_client_dialog_api_protection(lua_State* L)
{
  if (is_dialogguard_companion(L) && g_lua.gettop(L) > 0)
    dg_standalone::core::set_client_dialog_api_protection(g_lua.toboolean(L, 1) != 0);
  return 0;
}

int lua_dg_api_show_alerts(lua_State* L)
{
  g_lua.pushboolean(L, dg_standalone::core::show_alerts());
  return 1;
}

int lua_dg_api_set_show_alerts(lua_State* L)
{
  if (is_dialogguard_companion(L) && g_lua.gettop(L) > 0)
    dg_standalone::core::set_show_alerts(g_lua.toboolean(L, 1) != 0);
  return 0;
}

int lua_dg_api_log_blocked_actions(lua_State* L)
{
  g_lua.pushboolean(L, dg_standalone::core::log_blocked_actions());
  return 1;
}

int lua_dg_api_set_log_blocked_actions(lua_State* L)
{
  if (is_dialogguard_companion(L) && g_lua.gettop(L) > 0)
    dg_standalone::core::set_log_blocked_actions(g_lua.toboolean(L, 1) != 0);
  return 0;
}

int lua_dg_api_scan_scripts_at_startup(lua_State* L)
{
  g_lua.pushboolean(L, dg_standalone::core::scan_scripts_at_startup());
  return 1;
}

int lua_dg_api_set_scan_scripts_at_startup(lua_State* L)
{
  if (is_dialogguard_companion(L) && g_lua.gettop(L) > 0)
    dg_standalone::core::set_scan_scripts_at_startup(g_lua.toboolean(L, 1) != 0);
  return 0;
}

int lua_dg_api_continue_monitoring(lua_State* L)
{
  g_lua.pushboolean(L, dg_standalone::core::continue_monitoring());
  return 1;
}

int lua_dg_api_set_continue_monitoring(lua_State* L)
{
  if (is_dialogguard_companion(L) && g_lua.gettop(L) > 0)
    dg_standalone::core::set_continue_monitoring(g_lua.toboolean(L, 1) != 0);
  return 0;
}

int lua_dg_api_auto_unload_flagged_scripts(lua_State* L)
{
  g_lua.pushboolean(L, dg_standalone::core::auto_unload_flagged_scripts());
  return 1;
}

int lua_dg_api_set_auto_unload_flagged_scripts(lua_State* L)
{
  if (is_dialogguard_companion(L) && g_lua.gettop(L) > 0)
    dg_standalone::core::set_auto_unload_flagged_scripts(g_lua.toboolean(L, 1) != 0);
  return 0;
}

int lua_dg_api_trusted_scripts(lua_State* L)
{
  const std::string text = dg_standalone::core::trusted_scripts_text();
  g_lua.pushlstring(L, text.data(), text.size());
  return 1;
}

int lua_dg_api_set_trusted_scripts(lua_State* L)
{
  if (is_dialogguard_companion(L) && g_lua.gettop(L) > 0) {
    size_t len = 0;
    if (const char* text = g_lua.tolstring(L, 1, &len))
      dg_standalone::core::set_trusted_scripts_text(std::string_view(text, len));
  }
  return 0;
}

int lua_dg_api_sensitive_keywords(lua_State* L)
{
  const std::string text = dg_standalone::core::sensitive_keywords_text();
  g_lua.pushlstring(L, text.data(), text.size());
  return 1;
}

int lua_dg_api_set_sensitive_keywords(lua_State* L)
{
  if (is_dialogguard_companion(L) && g_lua.gettop(L) > 0) {
    size_t len = 0;
    if (const char* text = g_lua.tolstring(L, 1, &len))
      dg_standalone::core::set_sensitive_keywords_text(std::string_view(text, len));
  }
  return 0;
}

int lua_dg_api_protected_dialog_ids(lua_State* L)
{
  const std::string text = dg_standalone::core::protected_dialog_ids_text();
  g_lua.pushlstring(L, text.data(), text.size());
  return 1;
}

int lua_dg_api_set_protected_dialog_ids(lua_State* L)
{
  if (is_dialogguard_companion(L) && g_lua.gettop(L) > 0) {
    size_t len = 0;
    if (const char* text = g_lua.tolstring(L, 1, &len))
      dg_standalone::core::set_protected_dialog_ids_text(std::string_view(text, len));
  }
  return 0;
}

int lua_dg_api_get_protection_mode(lua_State* L)
{
  g_lua.pushinteger(L, static_cast<lua_Integer>(dg_standalone::core::get_mode()));
  return 1;
}

int lua_dg_api_set_protection_mode(lua_State* L)
{
  if (is_dialogguard_companion(L) && g_lua.gettop(L) > 0) {
    const lua_Integer mode = g_lua.tointeger(L, 1);
    if (mode >= static_cast<lua_Integer>(dg_standalone::protection_mode::off)
        && mode <= static_cast<lua_Integer>(dg_standalone::protection_mode::all_server)) {
      dg_standalone::core::set_mode(static_cast<dg_standalone::protection_mode>(mode));
      if (dg_standalone::core::is_enabled()) dg_standalone::hooks::start_watcher();
      else dg_standalone::hooks::stop_watcher();
    }
  }
  return 0;
}

int lua_dg_api_get_response_action(lua_State* L)
{
  g_lua.pushinteger(L, static_cast<lua_Integer>(dg_standalone::core::get_action()));
  return 1;
}

int lua_dg_api_set_response_action(lua_State* L)
{
  if (is_dialogguard_companion(L) && g_lua.gettop(L) > 0) {
    const lua_Integer action = g_lua.tointeger(L, 1);
    if (action == static_cast<lua_Integer>(dg_standalone::guard_action::block)
        || action == static_cast<lua_Integer>(dg_standalone::guard_action::redact))
      dg_standalone::core::set_action(static_cast<dg_standalone::guard_action>(action));
  }
  return 0;
}

int lua_dg_api_take_script_unload(lua_State* L)
{
  const std::string path = is_dialogguard_companion(L)
      ? dg_standalone::core::take_script_unload() : std::string {};
  if (path.empty()) g_lua.pushnil(L);
  else g_lua.pushlstring(L, path.data(), path.size());
  return 1;
}

int lua_dg_api_finish_script_unload(lua_State* L)
{
  if (is_dialogguard_companion(L)) dg_standalone::core::finish_script_unload();
  return 0;
}

int lua_dg_api_get_script_url_count(lua_State* L)
{
  g_lua.pushinteger(L, static_cast<lua_Integer>(dg_standalone::core::script_url_count()));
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
      || !g_lua.pushinteger || !g_lua.pushboolean || !g_lua.pushlstring
      || !g_lua.tolstring || !g_lua.rawset) return false;
  const int saved_top = g_lua.gettop(L);
  if (g_lua.checkstack && !g_lua.checkstack(L, 3)) return false;

  g_lua.getfield(L, LUA_GLOBALSINDEX, "dialog_guard");
  const bool reuse_table = g_lua.type(L, -1) == LUA_TTABLE;
  if (!reuse_table) {
    g_lua.settop(L, saved_top);
    g_lua.createtable(L, 0, 32);
  }
  const int table = g_lua.gettop(L);
  g_lua.pushstring(L, "version");
  g_lua.pushinteger(L, 6);
  g_lua.rawset(L, table);

  static constexpr const char* old_api_names[] {
    "is_paused_after_startup_scan", "protect_client_dialog_api", "protect_clientside_api",
    "set_protect_clientside_api",
    "notify_toast", "set_notify_toast", "log_events", "set_log_events",
    "scan_scripts", "set_scan_scripts", "keep_monitoring_after_scan",
    "set_keep_monitoring_after_scan", "auto_unload", "set_auto_unload",
    "mode", "set_mode", "action", "set_action", "take_unload_request",
    "complete_unload_request", "detected_urls_count", "block_urls", "set_block_urls",
    "block_detected_urls", "set_block_detected_urls"
  };
  for (const char* name : old_api_names) {
    g_lua.pushstring(L, name);
    g_lua.pushnil(L);
    g_lua.rawset(L, table);
  }

  set_lua_api_function(L, table, "is_enabled", lua_dg_api_is_enabled);
  set_lua_api_function(L, table, "startup_scan_paused", lua_dg_api_is_paused_after_startup_scan);
  set_lua_api_function(L, table, "set_enabled", lua_dg_api_set_enabled);
  set_lua_api_function(L, table, "client_dialog_api_protection", lua_dg_api_client_dialog_api_protection);
  set_lua_api_function(L, table, "set_client_dialog_api_protection", lua_dg_api_set_client_dialog_api_protection);
  set_lua_api_function(L, table, "show_alerts", lua_dg_api_show_alerts);
  set_lua_api_function(L, table, "set_show_alerts", lua_dg_api_set_show_alerts);
  set_lua_api_function(L, table, "log_blocked_actions", lua_dg_api_log_blocked_actions);
  set_lua_api_function(L, table, "set_log_blocked_actions", lua_dg_api_set_log_blocked_actions);
  set_lua_api_function(L, table, "scan_scripts_at_startup", lua_dg_api_scan_scripts_at_startup);
  set_lua_api_function(L, table, "set_scan_scripts_at_startup", lua_dg_api_set_scan_scripts_at_startup);
  set_lua_api_function(L, table, "continue_monitoring", lua_dg_api_continue_monitoring);
  set_lua_api_function(L, table, "set_continue_monitoring", lua_dg_api_set_continue_monitoring);
  set_lua_api_function(L, table, "auto_unload_flagged_scripts", lua_dg_api_auto_unload_flagged_scripts);
  set_lua_api_function(L, table, "set_auto_unload_flagged_scripts", lua_dg_api_set_auto_unload_flagged_scripts);
  set_lua_api_function(L, table, "trusted_scripts", lua_dg_api_trusted_scripts);
  set_lua_api_function(L, table, "set_trusted_scripts", lua_dg_api_set_trusted_scripts);
  set_lua_api_function(L, table, "sensitive_keywords", lua_dg_api_sensitive_keywords);
  set_lua_api_function(L, table, "set_sensitive_keywords", lua_dg_api_set_sensitive_keywords);
  set_lua_api_function(L, table, "protected_dialog_ids", lua_dg_api_protected_dialog_ids);
  set_lua_api_function(L, table, "set_protected_dialog_ids", lua_dg_api_set_protected_dialog_ids);
  set_lua_api_function(L, table, "protection_mode", lua_dg_api_get_protection_mode);
  set_lua_api_function(L, table, "set_protection_mode", lua_dg_api_set_protection_mode);
  set_lua_api_function(L, table, "response_action", lua_dg_api_get_response_action);
  set_lua_api_function(L, table, "set_response_action", lua_dg_api_set_response_action);
  set_lua_api_function(L, table, "take_script_unload", lua_dg_api_take_script_unload);
  set_lua_api_function(L, table, "finish_script_unload", lua_dg_api_finish_script_unload);
  set_lua_api_function(L, table, "script_url_count", lua_dg_api_get_script_url_count);

  g_lua.pushstring(L, "dialog_guard");
  g_lua.pushvalue(L, table);
  g_lua.rawset(L, LUA_GLOBALSINDEX);
  g_lua.settop(L, saved_top);
  return true;
}

void prepare_lua_state(lua_State* L, std::string_view label, bool protect)
{
  if (!L || !has_lua_wrap_api() || g_in_lua_guard) return;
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
  if (install_api && !install_lua_api(L)) {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    g_lua_api_states.erase(L);
    return;
  }
  g_last_api_state.store(L, std::memory_order_release);
  if (!protect || !dg_standalone::core::is_enabled()) return;
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    if (!g_guarded_states.insert(L).second) return;
  }
  g_last_guarded_state.store(L, std::memory_order_release);
  g_in_lua_guard = true;

  if (g_lua.checkstack) g_lua.checkstack(L, 8);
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

  g_lua.getfield(L, LUA_GLOBALSINDEX, "addEventHandler");
  const bool has_event_handler = g_lua.type(L, -1) == LUA_TFUNCTION;
  g_lua.settop(L, saved_top);
  g_lua.getfield(L, LUA_GLOBALSINDEX, "sampHasDialogRespond");
  const bool has_dialog_api = g_lua.type(L, -1) == LUA_TFUNCTION;
  g_lua.settop(L, saved_top);
  g_lua.getfield(L, LUA_GLOBALSINDEX, "sampSendDialogResponse");
  const bool has_send_dialog_response = g_lua.type(L, -1) == LUA_TFUNCTION;
  g_lua.settop(L, saved_top);

  if (has_event_handler || has_dialog_api || has_send_dialog_response) {
    wrap_global("sampHasDialogRespond", lua_dg_samp_has_dialog_respond);
    wrap_global("sampSetDialogClientside", lua_dg_samp_set_dialog_clientside);
    wrap_global("sampSendDialogResponse", lua_dg_samp_send_dialog_response);
    wrap_global("addEventHandler", lua_dg_add_event_handler);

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
  }

  g_lua.settop(L, saved_top);
  g_in_lua_guard = false;
  dg_standalone::core::log_info("Installed DialogGuard wrappers for Lua state %p (%.*s).",
      static_cast<void*>(L), static_cast<int>(label.size()), label.data());
}

void prepare_lua_state_safely(lua_State* L, std::string_view label, bool protect = true) noexcept
{
  try {
    prepare_lua_state(L, label, protect);
  } catch (...) {
    g_in_lua_guard = false;
    dg_standalone::core::log_warn("Couldn't set up Lua state (%.*s).",
        static_cast<int>(label.size()), label.data());
  }
}

// --- LuaJIT hook handlers ---

struct load_depth_guard {
  load_depth_guard() { ++g_load_depth; }
  ~load_depth_guard() { --g_load_depth; }
  load_depth_guard(const load_depth_guard&) = delete;
  load_depth_guard& operator=(const load_depth_guard&) = delete;
};

void push_lua_input_error(lua_State* L)
{
  if (g_lua.pushstring) g_lua.pushstring(L, "DialogGuard couldn't read the full Lua input.");
}

bool inspect_runtime_chunk(lua_State* L, const char* buff, size_t sz, std::string_view label, dg_standalone::inspection_result& result)
{
  if (dg_standalone::core::is_lib_path(label) || !dg_standalone::core::is_enabled()) return true;
  result = dg_standalone::core::inspect_buffer(buff, sz, label);
  if (!result.suspicious) return true;

  std::string context(label);
  if (context.empty() || context.front() == '<' || context.front() == '=') context = lua_context_label(L);
  if (result.urls.empty()) {
    dg_standalone::core::log_warn("Flagged script '%.*s' as suspicious: %s.",
        static_cast<int>(context.size()), context.data(), result.reason.c_str());
    dg_standalone::core::queue_script_unload(context);
    dg_standalone::core::report_suspicious_script(context);
  } else {
    for (const auto& url : result.urls) {
      dg_standalone::core::record_script_url(url, context);
      dg_standalone::core::queue_script_unload(context);
    }
  }
  return true;
}

monethook::hook<int(lua_State*, lua_Reader, void*, const char*, const char*)> o_lua_loadx;
int h_lua_loadx(lua_State* L, lua_Reader reader, void* data, const char* chunkname, const char* mode)
{
  if (g_load_depth > 0 || !reader) return o_lua_loadx(L, reader, data, chunkname, mode);
  load_depth_guard depth;
  const std::string_view label = chunkname ? std::string_view(chunkname) : std::string_view("<buffer>");
  if (!dg_standalone::core::is_enabled()) {
    const int status = o_lua_loadx(L, reader, data, chunkname, mode);
    if (status == LUA_OK && !dg_standalone::core::is_lib_path(label))
      prepare_lua_state_safely(L, label, false);
    return status;
  }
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
  if (status == LUA_OK && !dg_standalone::core::is_lib_path(label)) {
    const bool protect = dg_standalone::core::is_enabled()
        && !dg_standalone::core::is_chunk_trusted(label, res.sha256_hex);
    prepare_lua_state_safely(L, label, protect);
  }
  return status;
}

monethook::hook<int(lua_State*, lua_Reader, void*, const char*)> o_lua_load;
int h_lua_load(lua_State* L, lua_Reader reader, void* data, const char* chunkname)
{
  if (g_load_depth > 0 || !reader) return o_lua_load(L, reader, data, chunkname);
  load_depth_guard depth;
  const std::string_view label = chunkname ? std::string_view(chunkname) : std::string_view("<buffer>");
  if (!dg_standalone::core::is_enabled()) {
    const int status = o_lua_load(L, reader, data, chunkname);
    if (status == LUA_OK && !dg_standalone::core::is_lib_path(label))
      prepare_lua_state_safely(L, label, false);
    return status;
  }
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
  if (status == LUA_OK && !dg_standalone::core::is_lib_path(label)) {
    const bool protect = dg_standalone::core::is_enabled()
        && !dg_standalone::core::is_chunk_trusted(label, res.sha256_hex);
    prepare_lua_state_safely(L, label, protect);
  }
  return status;
}

monethook::hook<int(lua_State*, const char*, size_t, const char*, const char*)> o_luaL_loadbufferx;
int h_luaL_loadbufferx(lua_State* L, const char* buff, size_t sz, const char* name, const char* mode)
{
  if (g_load_depth > 0) return o_luaL_loadbufferx(L, buff, sz, name, mode);
  load_depth_guard depth;
  const std::string_view label = name ? std::string_view(name) : std::string_view("<buffer>");
  if (!dg_standalone::core::is_enabled()) {
    const int status = o_luaL_loadbufferx(L, buff, sz, name, mode);
    if (status == LUA_OK && !dg_standalone::core::is_lib_path(label))
      prepare_lua_state_safely(L, label, false);
    return status;
  }
  dg_standalone::inspection_result res;
  try {
    if (!inspect_runtime_chunk(L, buff, sz, label, res)) return LUA_ERRSYNTAX;
  } catch (...) {
    if (g_lua.pushstring) g_lua.pushstring(L, "DialogGuard couldn't inspect this Lua input.");
    return LUA_ERRMEM;
  }
  const int status = o_luaL_loadbufferx(L, buff, sz, name, mode);
  if (status == LUA_OK) {
    try {
      if (!dg_standalone::core::is_lib_path(label)) {
        const bool protect = dg_standalone::core::is_enabled()
            && !dg_standalone::core::is_chunk_trusted(label, res.sha256_hex);
        prepare_lua_state_safely(L, label, protect);
      }
    } catch (...) {
      dg_standalone::core::log_warn("Couldn't inspect Lua input (%.*s).", static_cast<int>(label.size()), label.data());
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
  if (!dg_standalone::core::is_enabled()) {
    const int status = o_luaL_loadbuffer(L, buff, sz, name);
    if (status == LUA_OK && !dg_standalone::core::is_lib_path(label))
      prepare_lua_state_safely(L, label, false);
    return status;
  }
  dg_standalone::inspection_result res;
  try {
    if (!inspect_runtime_chunk(L, buff, sz, label, res)) return LUA_ERRSYNTAX;
  } catch (...) {
    if (g_lua.pushstring) g_lua.pushstring(L, "DialogGuard couldn't inspect this Lua input.");
    return LUA_ERRMEM;
  }
  const int status = o_luaL_loadbuffer(L, buff, sz, name);
  if (status == LUA_OK) {
    try {
      if (!dg_standalone::core::is_lib_path(label)) {
        const bool protect = dg_standalone::core::is_enabled()
            && !dg_standalone::core::is_chunk_trusted(label, res.sha256_hex);
        prepare_lua_state_safely(L, label, protect);
      }
    } catch (...) {
      dg_standalone::core::log_warn("Couldn't inspect Lua input (%.*s).", static_cast<int>(label.size()), label.data());
    }
  }
  return status;
}

monethook::hook<int(lua_State*, const char*, const char*)> o_luaL_loadfilex;
int h_luaL_loadfilex(lua_State* L, const char* filename, const char* mode)
{
  if (g_load_depth > 0 || !filename) return o_luaL_loadfilex(L, filename, mode);
  load_depth_guard depth;
  if (!dg_standalone::core::is_enabled()) {
    const int status = o_luaL_loadfilex(L, filename, mode);
    if (status == LUA_OK && !dg_standalone::core::is_lib_path(filename))
      prepare_lua_state_safely(L, filename, false);
    return status;
  }
  try {
    if (!dg_standalone::core::is_lib_path(filename)) {
      const auto result = dg_standalone::core::inspect_file(filename);
      if (result.suspicious) {
        if (result.urls.empty()) {
          dg_standalone::core::queue_script_unload(filename);
          dg_standalone::core::report_suspicious_script(filename);
        } else {
          for (const auto& url : result.urls) {
            dg_standalone::core::record_script_url(url, filename);
            dg_standalone::core::queue_script_unload(filename);
          }
        }
      }
    }
  } catch (...) {
    dg_standalone::core::log_warn("Couldn't inspect Lua file '%s'; the loader will continue.", filename);
  }
  const int status = o_luaL_loadfilex(L, filename, mode);
  if (status == LUA_OK) {
    try {
      if (!dg_standalone::core::is_lib_path(filename)) prepare_lua_state_safely(L, filename);
    } catch (...) {
      dg_standalone::core::log_warn("Couldn't finish setting up Lua state for '%s'.", filename);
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
  if (!dg_standalone::core::is_enabled()) {
    if (!g_in_lua_guard && L && L != g_last_api_state.load(std::memory_order_relaxed))
      prepare_lua_state_safely(L, "lua_pcall", false);
    return o_lua_pcall(L, nargs, nresults, errfunc);
  }
  if (!g_in_lua_guard && L && L != g_last_guarded_state.load(std::memory_order_relaxed)) {
    std::string label = pending_lua_call_context(L, nargs, "lua_pcall");
    prepare_lua_state_safely(L, label);
  }
  const int status = o_lua_pcall(L, nargs, nresults, errfunc);
  flush_samp_chat_messages(L);
  return status;
}

monethook::hook<int(lua_State*, int)> o_lua_resume;
int h_lua_resume(lua_State* L, int narg)
{
  if (!dg_standalone::core::is_enabled()) {
    if (!g_in_lua_guard && L && L != g_last_api_state.load(std::memory_order_relaxed))
      prepare_lua_state_safely(L, "lua_resume", false);
    return o_lua_resume(L, narg);
  }
  if (!g_in_lua_guard && L && L != g_last_guarded_state.load(std::memory_order_relaxed)) {
    prepare_lua_state_safely(L, "lua_resume");
  }
  const int status = o_lua_resume(L, narg);
  flush_samp_chat_messages(L);
  return status;
}

monethook::hook<void(lua_State*, int, int)> o_lua_call;
void h_lua_call(lua_State* L, int nargs, int nresults)
{
  if (!dg_standalone::core::is_enabled()) {
    if (!g_in_lua_guard && L && L != g_last_api_state.load(std::memory_order_relaxed))
      prepare_lua_state_safely(L, "lua_call", false);
    o_lua_call(L, nargs, nresults);
    return;
  }
  if (!g_in_lua_guard && L && L != g_last_guarded_state.load(std::memory_order_relaxed)) {
    std::string label = pending_lua_call_context(L, nargs, "lua_call");
    prepare_lua_state_safely(L, label);
  }
  o_lua_call(L, nargs, nresults);
  flush_samp_chat_messages(L);
}

monethook::hook<void(lua_State*)> o_lua_close;
void h_lua_close(lua_State* L)
{
  if (g_last_guarded_state.load(std::memory_order_relaxed) == L) g_last_guarded_state.store(nullptr, std::memory_order_relaxed);
  if (g_last_api_state.load(std::memory_order_relaxed) == L) g_last_api_state.store(nullptr, std::memory_order_relaxed);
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
      g_lua.replace = reinterpret_cast<decltype(g_lua.replace)>(dlsym(h, "lua_replace"));
      g_lua.checkstack = reinterpret_cast<decltype(g_lua.checkstack)>(dlsym(h, "lua_checkstack"));
      g_lua.type = reinterpret_cast<decltype(g_lua.type)>(dlsym(h, "lua_type"));
      g_lua.getstack = reinterpret_cast<decltype(g_lua.getstack)>(dlsym(h, "lua_getstack"));
      g_lua.getinfo = reinterpret_cast<decltype(g_lua.getinfo)>(dlsym(h, "lua_getinfo"));
      g_lua.tolstring = reinterpret_cast<decltype(g_lua.tolstring)>(dlsym(h, "lua_tolstring"));
      g_lua.tointeger = reinterpret_cast<decltype(g_lua.tointeger)>(dlsym(h, "lua_tointeger"));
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
      if (any_hooked && g_lua.close) {
        const auto addr = reinterpret_cast<std::uintptr_t>(g_lua.close);
        o_lua_close = { addr, h_lua_close };
        mark_address_and_apply(addr, o_lua_close);
      }

      if (any_hooked) {
        g_luajit_hooked.store(true, std::memory_order_release);
        dg_standalone::core::log_info("Installed hooks for Lua runtime '%s' (loadx=%p, load=%p, pcall=%p, resume=%p, call=%p).",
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

// --- SA-MP dialog tracking ---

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
  if (dg_standalone::core::is_enabled() && rpc_id == RakNet::RPC_ScrShowDialog && bs)
    parse_show_dialog_bitstream(bs);
}

std::uintptr_t g_samp_start = 0, g_samp_end = 0, g_rci_offset = 0;

monethook::hook<bool(RakClientInterface*, int*, RakNet::BitStream*, RakNet::PacketPriority, RakNet::PacketReliability, char, bool, RakNet::NetworkID, RakNet::BitStream*)> o_samp_rci_rpc;
bool h_samp_rci_rpc(RakClientInterface* self, int* uniqueID, RakNet::BitStream* bs, RakNet::PacketPriority prio, RakNet::PacketReliability rel, char ch, bool ts, RakNet::NetworkID nid, RakNet::BitStream* reply)
{
  if (!dg_standalone::core::is_enabled() || !uniqueID || *uniqueID != RakNet::RPC_DialogResponse)
    return o_samp_rci_rpc(self, uniqueID, bs, prio, rel, ch, ts, nid, reply);

  dg_standalone::detail::dialog_response_fields fields {};
  const bool valid = dg_standalone::detail::read_dialog_response(bs, fields);
  dg_standalone::guard_action action {};
  if (!dg_standalone::core::get_active_dialog_response_action(action)) {
    if (valid) dg_standalone::core::on_client_dialog_response(fields.dialog_id);
    return o_samp_rci_rpc(self, uniqueID, bs, prio, rel, ch, ts, nid, reply);
  }

  const std::string_view replacement = response_replacement(action);
  if (!valid) {
    dg_standalone::core::record_blocked_event("native rpc", fields.dialog_id, false);
    return false;
  }

  const bool already_replaced = dg_standalone::detail::response_text_is(fields, replacement);
  if (!dg_standalone::detail::rewrite_dialog_response_text(bs, fields, replacement)) {
    dg_standalone::core::record_blocked_event("native rpc", fields.dialog_id, false);
    return false;
  }
  if (!already_replaced) {
    dg_standalone::core::record_blocked_event("native rpc", fields.dialog_id,
        action == dg_standalone::guard_action::redact);
  }
  if (action == dg_standalone::guard_action::block) return false;

  dg_standalone::core::on_client_dialog_response(fields.dialog_id);
  return o_samp_rci_rpc(self, uniqueID, bs, prio, rel, ch, ts, nid, reply);
}

monethook::hook<void*(char*, const char*, int, const char*, const char*)> o_samp_netgame_ctor;
void* h_samp_netgame_ctor(char* self, const char* addr, int port, const char* nick, const char* pass)
{
  void* res = o_samp_netgame_ctor(self, addr, port, nick, pass);
  if (!dg_standalone::core::is_enabled()) return res;
  if (self && g_rci_offset != 0) {
    auto* rci = *reinterpret_cast<RakClientInterface**>(self + g_rci_offset);
    if (rci && rci->vtbl && !o_samp_rci_rpc.applied()) {
      auto rpc_addr = reinterpret_cast<std::uintptr_t>(rci->vtbl->RPC);
      if (rpc_addr >= g_samp_start && rpc_addr < g_samp_end && mark_address_hooked(rpc_addr)) {
        o_samp_rci_rpc = { rpc_addr, h_samp_rci_rpc };
        if (hook_succeeded(o_samp_rci_rpc.apply())) {
          g_samp_response_hooked.store(true, std::memory_order_release);
          dg_standalone::core::log_info("Hooked RakClientInterface::RPC at 0x%zx", static_cast<std::size_t>(rpc_addr));
        } else {
          unmark_address_hooked(rpc_addr);
        }
      }
    }
  }
  return res;
}

bool try_hook_samp()
{
  if (!dg_standalone::core::is_enabled()
      || (g_samp_tracker_hooked.load(std::memory_order_acquire)
          && g_samp_response_hooked.load(std::memory_order_acquire))) return false;
  std::call_once(g_samp_string_compressor_ref_once, [] { RakNet::StringCompressor::AddReference(); });

  if (!g_samp_tracker_hooked.load(std::memory_order_acquire)) {
    if (void* aml_h = dlopen("libAML.so", RTLD_LAZY | RTLD_NOLOAD)) {
      using GetIface = void* (*)(const char*);
      if (auto gi = reinterpret_cast<GetIface>(dlsym(aml_h, "GetInterface"))) {
        if (auto* amlsamp = reinterpret_cast<ISAMPFUNCS_Compat*>(gi("AMLSAMP"))) {
          amlsamp->AddReceiveRPCListener(on_amlsamp_receive_rpc);
          dg_standalone::core::set_samp_tracker_active(true);
          g_samp_tracker_hooked.store(true, std::memory_order_release);
          dg_standalone::core::log_info("Attached the SA-MP RPC tracker through AMLSAMP.");
        }
      }
      dlclose(aml_h);
    }
  }

  // ReceiveIgnoreRPC exposes raw packets with RakNet mapping indices, not SA-MP RPC IDs.
  // Use AMLSAMP's decoded listener to track dialogs; without it, treat outgoing responses as protected.
  if (g_samp_response_hooked.load(std::memory_order_acquire)
      || o_samp_netgame_ctor.applied()) {
    return g_samp_tracker_hooked.load(std::memory_order_acquire);
  }

  std::string samp_name = "libsamp.so", ng_pat;
  std::uintptr_t rci_off = 0;
  if (auto cp = dg_standalone::core::get_compat_profile_path(); !cp.empty()) {
    if (std::ifstream ifs(cp); ifs) {
      rapidjson::IStreamWrapper wrap(ifs);
      rapidjson::Document doc;
      if (!doc.ParseStream<rapidjson::kParseCommentsFlag | rapidjson::kParseTrailingCommasFlag>(wrap).HasParseError() && doc.IsObject()) {
        if (doc.HasMember("samp_name") && doc["samp_name"].IsString()) samp_name = doc["samp_name"].GetString();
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
  if (samp_path.empty())
    return g_samp_tracker_hooked.load(std::memory_order_acquire)
        || g_samp_response_hooked.load(std::memory_order_acquire);

  if (!ng_pat.empty() && rci_off != 0) {
    auto sn = monethook::scanner::pattern_scan(samp_path, ng_pat);
    if (sn.first == monethook::scanner::result::success && sn.second != 0) {
#ifdef __thumb__
      sn.second |= 1;
#endif
      if (mark_address_hooked(sn.second)) {
        g_rci_offset = rci_off;
        o_samp_netgame_ctor = { sn.second, h_samp_netgame_ctor };
        if (!hook_succeeded(o_samp_netgame_ctor.apply())) unmark_address_hooked(sn.second);
      }
    }
  }
  return g_samp_tracker_hooked.load(std::memory_order_acquire)
      || g_samp_response_hooked.load(std::memory_order_acquire);
}

struct watcher_running_guard {
  watcher_running_guard() { g_watcher_running.store(true, std::memory_order_release); }
  ~watcher_running_guard() { g_watcher_running.store(false, std::memory_order_release); }
};

void watcher_loop()
{
  watcher_running_guard running;
  dg_standalone::core::init();
  if (!dg_standalone::core::is_enabled()) {
    // Keep /dgd available so the user can turn protection back on.
    while (!g_stop_requested.load(std::memory_order_acquire)
        && !dg_standalone::core::is_enabled()) {
      if (!g_luajit_hooked.load(std::memory_order_acquire)) try_hook_luajit();
      std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }
    if (g_stop_requested.load(std::memory_order_acquire)) return;
  }
  dg_standalone::core::samp_add_chat_message("Scanning Lua scripts...", 0x2ECC71);

  if (!dg_standalone::core::is_enabled()) return;
  if (detect_builtin_monetloader_guard()) g_deferred_builtin.store(true, std::memory_order_release);
  try_hook_luajit();
  if (!g_deferred_builtin.load(std::memory_order_acquire)) try_hook_samp();

  const bool scan_completed = dg_standalone::core::scan_disk_scripts();
  if (scan_completed && dg_standalone::core::is_enabled() && !dg_standalone::core::continue_monitoring()) {
    dg_standalone::core::pause_after_startup_scan();
    for (int i = 0; i < 300 && !g_stop_requested.load(std::memory_order_acquire)
            && !dg_standalone::core::is_enabled()
            && dg_standalone::core::has_pending_script_unloads(); ++i) {
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    if (!dg_standalone::core::is_enabled()) {
      g_stop_requested.store(true, std::memory_order_release);
      return;
    }
  }

  for (int i = 0; i < 400 && !g_stop_requested.load(std::memory_order_acquire)
          && dg_standalone::core::is_enabled(); ++i) {
    if (!g_deferred_builtin.load(std::memory_order_acquire) && detect_builtin_monetloader_guard()) {
      g_deferred_builtin.store(true, std::memory_order_release);
      dg_standalone::core::log_info("Detected MonetLoader's built-in dialog guard.");
    }
    if (!g_luajit_hooked.load(std::memory_order_acquire)) try_hook_luajit();
    if (!g_deferred_builtin.load(std::memory_order_acquire)
        && (!g_samp_tracker_hooked.load(std::memory_order_acquire)
            || !g_samp_response_hooked.load(std::memory_order_acquire))) try_hook_samp();

    std::this_thread::sleep_for(std::chrono::milliseconds(i < 100 ? 50 : 250));
  }
}

} // namespace

void dg_standalone::hooks::start_watcher()
{
  dg_standalone::core::set_samp_chat_message_callback(queue_samp_chat_message);
  std::lock_guard<std::mutex> lock(g_watcher_mutex);
  if (g_watcher_thread.joinable()) {
    if (g_watcher_running.load(std::memory_order_acquire)) return;
    g_watcher_thread.join();
  }
  g_stop_requested.store(false, std::memory_order_release);
  g_watcher_running.store(true, std::memory_order_release);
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
