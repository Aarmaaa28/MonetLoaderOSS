#include "dialog_guard.h"

#include "rapidjson/document.h"
#include "rapidjson/error/en.h"
#include "rapidjson/istreamwrapper.h"
#include "rapidjson/ostreamwrapper.h"
#include "rapidjson/prettywriter.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <fstream>
#include <mutex>
#include <openssl/sha.h>
#include <system_error>
#include <unordered_map>

#ifdef __ANDROID__
#include <android/log.h>
#endif

namespace {

constexpr std::uint8_t kDialogStyleInput = 1;
constexpr std::uint8_t kDialogStylePassword = 3;
constexpr std::size_t kMaxStaticScanBytes = 1024 * 1024;

std::mutex g_state_mutex;
std::mutex g_log_mutex;
std::mutex g_chat_mutex;

struct pending_chat_msg {
  std::uint32_t color_rgb { 0xFFAA00u };
  std::string text {};
};
std::deque<pending_chat_msg> g_pending_chat_msgs;
std::unordered_map<std::string, std::chrono::steady_clock::time_point> g_recent_chat_msgs;
std::atomic<bool> g_has_pending_chat { false };

dg_standalone::guard_config g_config {};
struct {
  bool active { false };
  bool server_originated { false };
  std::int16_t active_dialog_id { -1 };
  std::uint16_t response_dialog_id { 0 };
  std::uint8_t style { 0 };
  std::string caption {};
  std::string text {};
  std::chrono::steady_clock::time_point last_sensitive_at {};
} g_dialog {};

std::atomic<bool> g_samp_tracker_active { false };
std::atomic<std::uint64_t> g_blocked_count { 0 };
std::atomic<std::uint64_t> g_redacted_count { 0 };
std::atomic<std::uint64_t> g_scanned_count { 0 };
std::atomic<std::uint64_t> g_flagged_count { 0 };
std::atomic<std::uint64_t> g_captured_webhooks_count { 0 };

std::string g_aml_data_path, g_aml_data_root_path, g_aml_config_path;
void (*g_toast_cb)(bool, const char*) = nullptr;

std::vector<std::filesystem::path> g_storage_roots;
std::filesystem::path g_config_path, g_log_path, g_webhooks_log_path, g_compat_profile_path;
std::ofstream g_log_file, g_webhooks_log_file;
std::string g_last_captured_webhook;
std::unordered_set<std::string> g_seen_webhooks;
bool g_initialized = false;

std::string to_lower(std::string_view s)
{
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

bool contains_any(std::string_view haystack, std::initializer_list<const char*> needles)
{
  for (const char* n : needles) {
    if (haystack.find(n) != std::string_view::npos) {
      return true;
    }
  }
  return false;
}

int hex_val(char c)
{
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool is_url_char(unsigned char c)
{
  return (c > 0x20 && c < 0x7f)
      && c != '"' && c != '\'' && c != '`' && c != '<' && c != '>'
      && c != '{' && c != '}' && c != '[' && c != ']' && c != '('
      && c != ')' && c != ',' && c != ';' && c != '\\';
}

bool is_high_signal(std::string_view lower)
{
  return contains_any(lower, {
      "discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com",
      "api.telegram.org", "/api/webhooks", "/webhooks/", "lewisakura.moe",
      "lewisakura.dev", "hyra.io", "hyra.dev", "roproxy.com", "newstargeted.com",
      "onsendrpc", "onsenddialogresponse",
      "onshowdialog", "samphasdialogrespond", "sampget", "sampsend",
      "sendmessage", "senddocument", "asynchttprequest", "downloadurltofile",
      "socket.http", "socket.connect", "ssl.https", "ssl.wrap", "requests",
      "copas", "loadstring"
  });
}

bool has_lua_call_token(std::string_view lower, std::string_view name)
{
  auto is_ident = [](unsigned char c) {
    return std::isalnum(c) != 0 || c == '_';
  };
  for (std::size_t p = lower.find(name); p != std::string_view::npos; p = lower.find(name, p + 1)) {
    if (p > 0 && (is_ident(static_cast<unsigned char>(lower[p - 1])) || lower[p - 1] == '.')) continue;
    std::size_t q = p + name.size();
    while (q < lower.size() && std::isspace(static_cast<unsigned char>(lower[q]))) ++q;
    if (q < lower.size() && (lower[q] == '(' || lower[q] == '"' || lower[q] == '\'' || (lower[q] == '[' && q + 1 < lower.size() && (lower[q + 1] == '[' || lower[q + 1] == '=')))) {
      return true;
    }
  }
  return false;
}

bool has_heavy_lua_escapes(std::string_view raw)
{
  std::size_t hits = 0;
  for (std::size_t i = 0; i + 2 < raw.size(); ++i) {
    if (raw[i] != '\\') continue;
    char n = raw[i + 1];
    if ((n == 'x' && i + 3 < raw.size() && hex_val(raw[i + 2]) >= 0 && hex_val(raw[i + 3]) >= 0)
        || (n >= '0' && n <= '9')) {
      if (++hits >= 16) return true;
    }
  }
  return false;
}

bool has_large_byte_array(std::string_view raw)
{
  std::size_t count = 0;
  bool in_num = false;
  bool is_hex = false;
  int digits = 0;
  for (std::size_t i = 0; i < raw.size(); ++i) {
    unsigned char c = static_cast<unsigned char>(raw[i]);
    if (in_num && digits == 1 && !is_hex && (c == 'x' || c == 'X') && i > 0 && raw[i - 1] == '0') {
      is_hex = true;
      digits = 0;
    } else if ((c >= '0' && c <= '9') || (is_hex && ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))) {
      if (!in_num) { in_num = true; is_hex = false; digits = 1; }
      else ++digits;
    } else if (c == ',') {
      if (in_num && digits >= 1 && digits <= (is_hex ? 4 : 3)) {
        if (++count >= 32) return true;
      } else {
        count = 0;
      }
      in_num = false;
      is_hex = false;
      digits = 0;
    } else if (!std::isspace(c)) {
      in_num = false;
      is_hex = false;
      digits = 0;
      if (c != '{' && c != '}' && c != '(' && c != ')') count = 0;
    }
  }
  return false;
}

bool has_long_encoded_blob(std::string_view raw, std::string_view lower)
{
  if (!contains_any(lower, { "string.byte", "string.char", "table.concat", "bit.bxor", "bit32.bxor", "bxor", "loadstring", "setfenv", "getfenv", "ffi." })) {
    return false;
  }
  std::size_t run = 0;
  std::size_t non_alpha_sym = 0;
  for (std::size_t i = 0; i < raw.size(); ++i) {
    unsigned char c = static_cast<unsigned char>(raw[i]);
    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
        || c == '+' || c == '/' || c == '=' || c == '_' || c == '-') {
      ++run;
      if (c == '+' || c == '=' || (c >= '0' && c <= '9')) ++non_alpha_sym;
      if (run >= 160 && non_alpha_sym >= 8) return true;
    } else {
      run = 0;
      non_alpha_sym = 0;
    }
  }
  return false;
}

bool is_packed_vm_script(std::string_view raw, std::string_view lower)
{
  if (raw.size() < 4096) return false;
  std::size_t max_line = 0, cur = 0;
  for (char c : raw) {
    if (c == '\n') {
      if (cur > max_line) max_line = cur;
      cur = 0;
    } else {
      ++cur;
    }
  }
  if (cur > max_line) max_line = cur;

  std::size_t elseif_cnt = 0;
  for (std::size_t p = lower.find("elseif"); p != std::string::npos; p = lower.find("elseif", p + 6)) {
    if (++elseif_cnt >= 12) break;
  }
  bool has_vm_ops = contains_any(lower, { "getfenv", "setfenv", "string.char", "string.byte", "newproxy", "bit.bxor", "bit32.bxor" });
  if (elseif_cnt >= 12 && has_vm_ops) return true;
  if (max_line >= 4096 && (elseif_cnt >= 8 || has_vm_ops)) return true;
  return false;
}

// ------ Config & Storage Discovery ------

std::vector<std::string> default_keywords()
{
  return {
    "password", "pass", "passwd", "pwd", "pw",
    "sandi", "kata sandi", "pin", "kode", "code", "otp",
    "secret", "rahasia", "token", "auth", "login", "masuk",
    "register", "daftar", "akun", "account",
    "verifikasi", "verification", "verify", "2fa",
    "key", "kunci", "bank", "rekening",
    "email", "e-mail", "gmail", "parol", "vhod", "parol'"
  };
}

void reset_default_config(dg_standalone::guard_config& cfg)
{
  cfg = dg_standalone::guard_config {};
  cfg.sensitive_keywords = default_keywords();
}

const char* mode_to_str(dg_standalone::protection_mode m)
{
  switch (m) {
    case dg_standalone::protection_mode::off: return "off";
    case dg_standalone::protection_mode::password_only: return "password_only";
    case dg_standalone::protection_mode::sensitive: return "sensitive";
    case dg_standalone::protection_mode::all_server: return "all_server";
  }
  return "all_server";
}

dg_standalone::protection_mode parse_mode(std::string_view s)
{
  std::string l = to_lower(s);
  if (l == "off" || l == "disabled") return dg_standalone::protection_mode::off;
  if (l == "password_only" || l == "password") return dg_standalone::protection_mode::password_only;
  if (l == "sensitive") return dg_standalone::protection_mode::sensitive;
  return dg_standalone::protection_mode::all_server;
}

const char* action_to_str(dg_standalone::guard_action a)
{
  return a == dg_standalone::guard_action::redact ? "redact" : "block";
}

dg_standalone::guard_action parse_action(std::string_view s)
{
  return to_lower(s) == "redact" ? dg_standalone::guard_action::redact : dg_standalone::guard_action::block;
}

void write_config_file(const std::filesystem::path& path, const dg_standalone::guard_config& cfg)
{
  std::error_code ec;
  std::filesystem::create_directories(path.parent_path(), ec);

  rapidjson::Document doc(rapidjson::kObjectType);
  auto& alloc = doc.GetAllocator();

  doc.AddMember("enabled", cfg.enabled, alloc);
  doc.AddMember("protection_mode", rapidjson::Value(mode_to_str(cfg.mode), alloc), alloc);
  doc.AddMember("action", rapidjson::Value(action_to_str(cfg.action), alloc), alloc);
  doc.AddMember("protect_dialog_apis", cfg.protect_dialog_apis, alloc);
  doc.AddMember("notify_in_chat", cfg.notify_in_chat, alloc);
  doc.AddMember("notify_toast", cfg.notify_toast, alloc);
  doc.AddMember("log_events", cfg.log_events, alloc);
  doc.AddMember("scan_on_startup", cfg.scan_on_startup, alloc);
  doc.AddMember("block_suspicious_scripts", cfg.block_suspicious_scripts, alloc);
  doc.AddMember("unload_suspicious_scripts", cfg.unload_suspicious_scripts, alloc);
  doc.AddMember("quarantine_suspicious_scripts", cfg.quarantine_suspicious_scripts, alloc);
  doc.AddMember("capture_webhooks", cfg.capture_webhooks, alloc);
  doc.AddMember("block_webhooks", cfg.block_webhooks, alloc);
  doc.AddMember("hook_luajit", cfg.hook_luajit, alloc);
  doc.AddMember("hook_samp", cfg.hook_samp, alloc);
  doc.AddMember("hook_native_network", cfg.hook_native_network, alloc);
  doc.AddMember("protect_before_samp_hook", cfg.protect_before_samp_hook, alloc);

  auto add_str_array = [&](const char* key, const std::vector<std::string>& items) {
    rapidjson::Value arr(rapidjson::kArrayType);
    for (const auto& item : items) {
      arr.PushBack(rapidjson::Value(item.c_str(), alloc), alloc);
    }
    doc.AddMember(rapidjson::Value(key, alloc), arr, alloc);
  };
  add_str_array("trusted_scripts", cfg.trusted_scripts);
  add_str_array("trusted_urls", cfg.trusted_urls);
  add_str_array("sensitive_keywords", cfg.sensitive_keywords);

  rapidjson::Value dialog_ids(rapidjson::kArrayType);
  for (std::int32_t did : cfg.protected_dialog_ids) {
    dialog_ids.PushBack(did, alloc);
  }
  doc.AddMember("protected_dialog_ids", dialog_ids, alloc);

  std::ofstream ofs(path);
  if (ofs) {
    rapidjson::OStreamWrapper wrapper(ofs);
    rapidjson::PrettyWriter<rapidjson::OStreamWrapper> writer(wrapper);
    doc.Accept(writer);
  }
}

void apply_config_doc(const rapidjson::Document& doc, dg_standalone::guard_config& cfg)
{
  if (!doc.IsObject()) return;

  auto read_bool = [&](const char* key, bool& dst) {
    if (doc.HasMember(key) && doc[key].IsBool()) dst = doc[key].GetBool();
  };
  auto read_bool_alias = [&](const char* primary, const char* legacy, bool& dst) {
    read_bool(legacy, dst);
    read_bool(primary, dst);
  };
  auto trim_copy = [](std::string_view sv) {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) sv.remove_prefix(1);
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) sv.remove_suffix(1);
    return std::string(sv);
  };
  auto read_str_array = [&](const char* key, std::vector<std::string>& dst) {
    if (doc.HasMember(key) && doc[key].IsArray()) {
      dst.clear();
      for (const auto& e : doc[key].GetArray()) {
        if (e.IsString()) {
          std::string v = to_lower(trim_copy(e.GetString()));
          if (!v.empty()) dst.push_back(std::move(v));
        }
      }
    }
  };

  read_bool("enabled", cfg.enabled);
  read_bool_alias("protect_dialog_apis", "protect_clientside_api", cfg.protect_dialog_apis);
  read_bool_alias("notify_in_chat", "notify_chat", cfg.notify_in_chat);
  read_bool("notify_toast", cfg.notify_toast);
  read_bool_alias("log_events", "log_blocked_events", cfg.log_events);
  read_bool_alias("scan_on_startup", "scan_suspicious_scripts", cfg.scan_on_startup);
  read_bool_alias("block_suspicious_scripts", "auto_block_suspicious", cfg.block_suspicious_scripts);
  read_bool_alias("unload_suspicious_scripts", "auto_unload_suspicious", cfg.unload_suspicious_scripts);
  read_bool("quarantine_suspicious_scripts", cfg.quarantine_suspicious_scripts);
  read_bool("capture_webhooks", cfg.capture_webhooks);
  read_bool_alias("block_webhooks", "block_webhook_exfil", cfg.block_webhooks);
  read_bool_alias("hook_luajit", "hook_luajit_runtime", cfg.hook_luajit);
  read_bool_alias("hook_samp", "hook_samp_runtime", cfg.hook_samp);
  read_bool_alias("hook_native_network", "hook_native_net", cfg.hook_native_network);
  read_bool_alias("protect_before_samp_hook", "fail_closed_when_samp_unhooked", cfg.protect_before_samp_hook);

  if (doc.HasMember("mode") && doc["mode"].IsString()) cfg.mode = parse_mode(doc["mode"].GetString());
  if (doc.HasMember("protection_mode") && doc["protection_mode"].IsString()) cfg.mode = parse_mode(doc["protection_mode"].GetString());
  if (doc.HasMember("action") && doc["action"].IsString()) cfg.action = parse_action(doc["action"].GetString());

  read_str_array("trusted_scripts", cfg.trusted_scripts);
  read_str_array("trusted_urls", cfg.trusted_urls);
  read_str_array("sensitive_keywords", cfg.sensitive_keywords);

  if (doc.HasMember("protected_dialog_ids") && doc["protected_dialog_ids"].IsArray()) {
    cfg.protected_dialog_ids.clear();
    for (const auto& e : doc["protected_dialog_ids"].GetArray()) {
      if (e.IsInt()) cfg.protected_dialog_ids.insert(e.GetInt());
    }
  }
}

void push_unique_path(std::vector<std::filesystem::path>& out, const std::filesystem::path& p)
{
  if (p.empty()) return;
  std::filesystem::path norm = p.lexically_normal();
  if (std::find(out.begin(), out.end(), norm) == out.end()) {
    out.push_back(std::move(norm));
  }
}

void discover_storage_paths()
{
  g_storage_roots.clear();
  std::string pkg;
  if (std::ifstream ifs("/proc/self/cmdline", std::ios::binary); ifs) {
    std::getline(ifs, pkg, '\0');
    if (auto colon = pkg.find(':'); colon != std::string::npos) pkg.resize(colon);
  }

  auto add_root = [&](const std::filesystem::path& p) {
    if (p.empty()) return;
    if (p.filename() == "files" && p.has_parent_path()) push_unique_path(g_storage_roots, p.parent_path());
    push_unique_path(g_storage_roots, p);
  };

  add_root(g_aml_data_root_path);
  add_root(g_aml_data_path);
  if (!pkg.empty()) {
    push_unique_path(g_storage_roots, std::filesystem::path("/storage/emulated/0/Android/media") / pkg);
    push_unique_path(g_storage_roots, std::filesystem::path("/storage/emulated/0/Android/data") / pkg / "files");
    push_unique_path(g_storage_roots, std::filesystem::path("/storage/emulated/0/Android/data") / pkg);
    push_unique_path(g_storage_roots, std::filesystem::path("/sdcard/Android/media") / pkg);
    push_unique_path(g_storage_roots, std::filesystem::path("/sdcard/Android/data") / pkg / "files");
  }

  std::error_code ec;
  std::filesystem::path chosen_root;
  std::string loader_subdir;
  for (const auto& root : g_storage_roots) {
    for (const char* sub : { "monetloader", "moonloader" }) {
      if (std::filesystem::exists(root / sub, ec) && std::filesystem::is_directory(root / sub, ec)) {
        chosen_root = root;
        loader_subdir = sub;
        break;
      }
    }
    if (!chosen_root.empty()) break;
  }
  if (chosen_root.empty()) {
    for (const auto& root : g_storage_roots) {
      if (std::filesystem::exists(root, ec) && std::filesystem::is_directory(root, ec)) {
        chosen_root = root;
        break;
      }
    }
  }

  if (!chosen_root.empty()) {
    std::filesystem::path base = (!loader_subdir.empty()) ? (chosen_root / loader_subdir) : (chosen_root / "dialog_guard");
    g_config_path = (!loader_subdir.empty()) ? (base / "security" / "dialog_guard.json")
        : (!g_aml_config_path.empty() ? (std::filesystem::path(g_aml_config_path) / "dialog_guard.json") : (base / "dialog_guard.json"));
    g_log_path = (!loader_subdir.empty()) ? (base / "logs" / "dialog_guard.log") : (base / "dialog_guard.log");
    g_webhooks_log_path = (!loader_subdir.empty()) ? (base / "logs" / "dialog_guard_webhooks.log") : (base / "dialog_guard_webhooks.log");
  } else if (!g_aml_config_path.empty()) {
    g_config_path = std::filesystem::path(g_aml_config_path) / "dialog_guard.json";
    g_log_path = std::filesystem::path(g_aml_config_path) / "dialog_guard.log";
    g_webhooks_log_path = std::filesystem::path(g_aml_config_path) / "dialog_guard_webhooks.log";
  }

  for (const auto& root : g_storage_roots) {
    auto cand = root / "monetloader" / "compat" / "profile.json";
    if (std::filesystem::exists(cand, ec) && std::filesystem::is_regular_file(cand, ec)) {
      g_compat_profile_path = cand;
      break;
    }
  }
}

void write_log_line(int prio, const char* level, const char* fmt, std::va_list args)
{
  char buf[1024];
  std::vsnprintf(buf, sizeof(buf), fmt, args);
  buf[sizeof(buf) - 1] = '\0';

#ifdef __ANDROID__
  __android_log_print(prio, "DialogGuard", "[%s] %s", level, buf);
#else
  (void)prio;
#endif

  std::lock_guard<std::mutex> lock(g_log_mutex);
  if (g_log_file.is_open()) {
    std::time_t tt = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    std::tm tm_now {};
    localtime_r(&tt, &tm_now);
    char ts[32];
    std::strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_now);
    g_log_file << "[" << ts << "] (" << level << ") " << buf << '\n';
    g_log_file.flush();
  }
}

// ------ Static Deobfuscation & LuaJIT Bytecode Parser ------

std::string unescape_lua_raw(std::string_view in)
{
  std::string out;
  out.reserve(in.size());
  for (std::size_t i = 0; i < in.size(); ++i) {
    if (in[i] == '\\' && i + 1 < in.size()) {
      char n = in[i + 1];
      if (n == 'x' && i + 3 < in.size()) {
        int h1 = hex_val(in[i + 2]), h2 = hex_val(in[i + 3]);
        if (h1 >= 0 && h2 >= 0) {
          out.push_back(static_cast<char>(static_cast<unsigned char>((h1 << 4) | h2)));
          i += 3;
          continue;
        }
      } else if (n >= '0' && n <= '9') {
        int val = 0;
        std::size_t d = 0;
        while (d < 3 && i + 1 + d < in.size() && in[i + 1 + d] >= '0' && in[i + 1 + d] <= '9') {
          int c = val * 10 + (in[i + 1 + d] - '0');
          if (c > 255) break;
          val = c;
          ++d;
        }
        if (d > 0) {
          out.push_back(static_cast<char>(static_cast<unsigned char>(val)));
          i += d;
          continue;
        }
      } else {
        out.push_back(n == 'n' ? '\n' : (n == 'r' ? '\r' : (n == 't' ? '\t' : n)));
        ++i;
        continue;
      }
    }
    out.push_back(in[i]);
  }
  return out;
}

std::string normalize_url_escapes(std::string_view in)
{
  std::string out;
  out.reserve(in.size());
  for (std::size_t i = 0; i < in.size(); ++i) {
    if (in[i] == '\\' && i + 1 < in.size() && in[i + 1] == '/') {
      out.push_back('/');
      ++i;
    } else if (in[i] == '\\' && i + 5 < in.size() && (in[i + 1] == 'u' || in[i + 1] == 'U')
               && in[i + 2] == '0' && in[i + 3] == '0') {
      int h1 = hex_val(in[i + 4]), h2 = hex_val(in[i + 5]);
      if (h1 >= 0 && h2 >= 0) {
        unsigned char ch = static_cast<unsigned char>((h1 << 4) | h2);
        if (ch >= 0x20 && ch <= 0x7e) {
          out.push_back(static_cast<char>(ch));
          i += 5;
          continue;
        }
      }
      out.push_back(in[i]);
    } else if (in[i] == '%' && i + 2 < in.size()) {
      int h1 = hex_val(in[i + 1]), h2 = hex_val(in[i + 2]);
      if (h1 >= 0 && h2 >= 0) {
        unsigned char ch = static_cast<unsigned char>((h1 << 4) | h2);
        if (ch >= 0x20 && ch <= 0x7e) {
          out.push_back(static_cast<char>(ch));
          i += 2;
          continue;
        }
      }
      out.push_back(in[i]);
    } else {
      out.push_back(in[i]);
    }
  }
  return out;
}

std::string_view extract_url_host(std::string_view url)
{
  std::size_t pos = url.find("://");
  if (pos == std::string_view::npos) return {};
  pos += 3;
  if (auto at = url.find('@', pos); at != std::string_view::npos) {
    std::size_t slash = url.find('/', pos);
    if (slash == std::string_view::npos || at < slash) pos = at + 1;
  }
  std::size_t end = pos;
  while (end < url.size() && url[end] != '/' && url[end] != ':' && url[end] != '?' && url[end] != '#') ++end;
  return url.substr(pos, end - pos);
}

bool host_matches(std::string_view host, std::string_view domain)
{
  if (host.empty() || domain.empty() || host.size() < domain.size()) return false;
  if (host == domain) return true;
  return host.size() > domain.size()
      && host[host.size() - domain.size() - 1] == '.'
      && host.substr(host.size() - domain.size()) == domain;
}

std::string unescape_lua(std::string_view in)
{
  std::string out;
  out.reserve(in.size());
  for (std::size_t i = 0; i < in.size(); ++i) {
    if (in[i] == '\\' && i + 1 < in.size()) {
      char n = in[i + 1];
      if (n == 'z') {
        i += 2;
        while (i < in.size() && std::isspace(static_cast<unsigned char>(in[i]))) ++i;
        --i;
        continue;
      }
      if (n == 'x' && i + 3 < in.size()) {
        int h1 = hex_val(in[i + 2]), h2 = hex_val(in[i + 3]);
        if (h1 >= 0 && h2 >= 0) {
          unsigned char ch = static_cast<unsigned char>((h1 << 4) | h2);
          if ((ch >= 0x20 && ch <= 0x7e) || ch == '\n' || ch == '\r' || ch == '\t') {
            out.push_back(static_cast<char>(ch));
            i += 3;
            continue;
          }
        }
      } else if (n >= '0' && n <= '9') {
        int val = 0;
        std::size_t d = 0;
        while (d < 3 && i + 1 + d < in.size() && in[i + 1 + d] >= '0' && in[i + 1 + d] <= '9') {
          int c = val * 10 + (in[i + 1 + d] - '0');
          if (c > 255) break;
          val = c;
          ++d;
        }
        if (d > 0 && ((val >= 0x20 && val <= 0x7e) || val == '\n' || val == '\r' || val == '\t')) {
          out.push_back(static_cast<char>(val));
          i += d;
          continue;
        }
      } else if (n == 'n' || n == 'r' || n == 't' || n == '\\' || n == '"' || n == '\'' || n == '/') {
        out.push_back(n == 'n' ? '\n' : (n == 'r' ? '\r' : (n == 't' ? '\t' : n)));
        ++i;
        continue;
      }
    }
    out.push_back(in[i]);
  }
  return out;
}

std::string fold_concats(std::string_view in)
{
  std::string out;
  out.reserve(in.size());
  for (std::size_t i = 0; i < in.size();) {
    char q = in[i];
    if (q == '"' || q == '\'') {
      auto read_lit = [&](std::size_t s, char quote, std::string& dst, std::size_t& after) -> bool {
        if (s >= in.size() || in[s] != quote) return false;
        for (std::size_t j = s + 1; j < in.size(); ++j) {
          if (in[j] == '\\' && j + 1 < in.size()) {
            dst.push_back(in[j]);
            dst.push_back(in[j + 1]);
            ++j;
          } else if (in[j] == quote) {
            after = j + 1;
            return true;
          } else if (in[j] == '\n' || in[j] == '\r') {
            return false;
          } else {
            dst.push_back(in[j]);
          }
        }
        return false;
      };
      std::string combined;
      std::size_t scan = 0;
      if (read_lit(i, q, combined, scan)) {
        bool chained = false;
        while (scan < in.size()) {
          std::size_t p = scan;
          while (p < in.size() && std::isspace(static_cast<unsigned char>(in[p]))) ++p;
          if (p + 1 >= in.size() || in[p] != '.' || in[p + 1] != '.') break;
          p += 2;
          while (p < in.size() && std::isspace(static_cast<unsigned char>(in[p]))) ++p;
          if (p >= in.size() || (in[p] != '"' && in[p] != '\'')) break;
          std::string next;
          std::size_t after = 0;
          if (!read_lit(p, in[p], next, after)) break;
          combined += next;
          scan = after;
          chained = true;
        }
        if (chained) {
          out.push_back('"');
          out += combined;
          out.push_back('"');
          i = scan;
          continue;
        }
      }
    }
    out.push_back(in[i++]);
  }
  return out;
}

std::string decode_b64_or_hex_raw(std::string_view tok, bool is_hex)
{
  if (is_hex) {
    if (tok.size() < 16 || (tok.size() % 2) != 0 || tok.size() > 65536) return {};
    std::string out;
    out.reserve(tok.size() / 2);
    for (std::size_t i = 0; i < tok.size(); i += 2) {
      int a = hex_val(tok[i]), b = hex_val(tok[i + 1]);
      if (a < 0 || b < 0) return {};
      out.push_back(static_cast<char>(static_cast<unsigned char>((a << 4) | b)));
    }
    return out;
  }

  if (tok.size() < 12 || tok.size() > 65536) return {};
  static const std::array<int, 256> kDec = []() {
    std::array<int, 256> t {};
    t.fill(-1);
    for (int i = 'A'; i <= 'Z'; ++i) t[i] = i - 'A';
    for (int i = 'a'; i <= 'z'; ++i) t[i] = 26 + (i - 'a');
    for (int i = '0'; i <= '9'; ++i) t[i] = 52 + (i - '0');
    t['+'] = t['-'] = 62;
    t['/'] = t['_'] = 63;
    return t;
  }();
  std::string out;
  out.reserve((tok.size() * 3) / 4);
  int val = 0, valb = -8;
  for (unsigned char c : tok) {
    if (c == '=') break;
    int d = kDec[c];
    if (d == -1) return {};
    val = (val << 6) + d;
    valb += 6;
    if (valb >= 0) {
      out.push_back(static_cast<char>(static_cast<unsigned char>((val >> valb) & 0xff)));
      valb -= 8;
    }
  }
  return out.size() >= 6 ? out : std::string {};
}

bool is_printable_text(std::string_view s)
{
  for (unsigned char ch : s) {
    if ((ch < 0x20 || ch > 0x7e) && ch != '\n' && ch != '\r' && ch != '\t') return false;
  }
  return !s.empty();
}

bool eval_lua_num_expr(std::string_view expr, long long& out);

std::string decode_byte_list(std::string_view body, bool* all_printable_out)
{
  std::string out;
  bool printable = true;
  std::size_t pos = 0;
  while (pos < body.size()) {
    std::size_t comma = body.find(',', pos);
    std::string_view item = (comma == std::string_view::npos) ? body.substr(pos) : body.substr(pos, comma - pos);
    while (!item.empty() && std::isspace(static_cast<unsigned char>(item.front()))) item.remove_prefix(1);
    while (!item.empty() && std::isspace(static_cast<unsigned char>(item.back()))) item.remove_suffix(1);
    if (item.empty()) {
      if (comma == std::string_view::npos) break;
      return {};
    }
    if (item.size() > 160) return {};
    long long v = -1;
    bool parsed = false;
    if (item.size() <= 24) {
      char buf[25] {};
      std::memcpy(buf, item.data(), item.size());
      char* end = nullptr;
      v = std::strtoll(buf, &end, 0);
      if (end != buf) {
        while (*end && std::isspace(static_cast<unsigned char>(*end))) ++end;
        if (*end == '\0') parsed = true;
      }
    }
    if (!parsed) {
      if (!eval_lua_num_expr(item, v)) return {};
    }
    if (v < 0 || v > 255) return {};
    if ((v < 0x20 || v > 0x7e) && v != '\n' && v != '\r' && v != '\t') printable = false;
    out.push_back(static_cast<char>(static_cast<unsigned char>(v)));
    if (comma == std::string_view::npos) break;
    pos = comma + 1;
  }
  if (all_printable_out) *all_printable_out = printable;
  if (out.size() < 4 || (!printable && out.size() < 12)) return {};
  return out;
}

void try_repeating_xor_crib(std::string_view blob, std::vector<std::string>& out, std::unordered_set<std::string>& seen)
{
  if (blob.size() < 24 || blob.size() > 8192) return;
  static constexpr std::string_view kCribs[] = {
      "https://discord.com/api/",
      "https://discordapp.com/api/",
      "https://api.telegram.org/bot",
      "/api/webhooks/"
  };
  for (std::string_view crib : kCribs) {
    if (blob.size() < crib.size()) continue;
    for (std::size_t off = 0; off + crib.size() <= blob.size(); ++off) {
      for (std::size_t klen = 2; klen <= 16 && klen <= crib.size() - 4; ++klen) {
        bool consistent = true;
        std::array<unsigned char, 16> key {};
        for (std::size_t i = 0; i < klen; ++i) {
          key[i] = static_cast<unsigned char>(blob[off + i]) ^ static_cast<unsigned char>(crib[i]);
        }
        for (std::size_t i = klen; i < crib.size(); ++i) {
          unsigned char dec = static_cast<unsigned char>(blob[off + i]) ^ key[i % klen];
          if (dec != static_cast<unsigned char>(crib[i])) {
            consistent = false;
            break;
          }
        }
        if (!consistent) continue;

        std::string cand;
        cand.reserve(blob.size());
        bool all_ok = true;
        for (std::size_t i = 0; i < blob.size(); ++i) {
          std::size_t ki = (i >= off) ? ((i - off) % klen) : ((klen - ((off - i) % klen)) % klen);
          unsigned char d = static_cast<unsigned char>(blob[i]) ^ key[ki];
          if ((d < 0x20 || d > 0x7e) && d != '\n' && d != '\r' && d != '\t') {
            all_ok = false;
            break;
          }
          cand.push_back(static_cast<char>(d));
        }
        if (all_ok && seen.insert(cand).second) {
          out.push_back(std::move(cand));
          return;
        }
      }
    }
  }
}

void try_xor_bruteforce(std::string_view blob, std::vector<std::string>& out, std::unordered_set<std::string>& seen)
{
  if (blob.size() < 10 || blob.size() > 32768) return;
  for (int key = 1; key <= 255; ++key) {
    std::string cand_xor, cand_sub;
    cand_xor.reserve(blob.size());
    cand_sub.reserve(blob.size());
    bool ok_xor = true, ok_sub = true;
    for (unsigned char c : blob) {
      if (ok_xor) {
        unsigned char d = static_cast<unsigned char>(c ^ key);
        if ((d < 0x20 || d > 0x7e) && d != '\n' && d != '\r' && d != '\t') ok_xor = false;
        else cand_xor.push_back(static_cast<char>(d));
      }
      if (ok_sub) {
        unsigned char d = static_cast<unsigned char>((c - key) & 0xff);
        if ((d < 0x20 || d > 0x7e) && d != '\n' && d != '\r' && d != '\t') ok_sub = false;
        else cand_sub.push_back(static_cast<char>(d));
      }
      if (!ok_xor && !ok_sub) break;
    }
    if (ok_xor && is_high_signal(to_lower(cand_xor)) && seen.insert(cand_xor).second) {
      out.push_back(std::move(cand_xor));
    }
    if (ok_sub && is_high_signal(to_lower(cand_sub)) && seen.insert(cand_sub).second) {
      out.push_back(std::move(cand_sub));
    }
  }
  try_repeating_xor_crib(blob, out, seen);
}

void extract_luajit_bytecode_strings(const unsigned char* p, std::size_t len, std::vector<std::string>& out, std::unordered_set<std::string>& seen)
{
  auto add_str = [&](std::string s) {
    if (s.size() >= 4 && seen.insert(s).second) out.push_back(std::move(s));
  };
  auto read_uleb = [&](std::size_t& pos, std::uint32_t& v) -> bool {
    v = 0;
    int shift = 0;
    while (pos < len && shift < 35) {
      std::uint8_t b = p[pos++];
      v |= static_cast<std::uint32_t>(b & 0x7Fu) << shift;
      if ((b & 0x80u) == 0) return true;
      shift += 7;
    }
    return false;
  };

  // Parse LuaJIT \x1bLJ header + kgc/ktab constant pool
  if (len >= 6 && p[0] == 0x1B && p[1] == 'L' && p[2] == 'J' && (p[3] == 1 || p[3] == 2)) {
    std::size_t pos = 4;
    std::uint32_t flags = 0, name_len = 0, psize = 0;
    if (read_uleb(pos, flags)) {
      if ((flags & 0x02u) == 0 && read_uleb(pos, name_len) && pos + name_len <= len) {
        add_str(std::string(reinterpret_cast<const char*>(p + pos), name_len));
        pos += name_len;
      }
      auto read_ktab_val = [&](std::size_t& kp, std::size_t pend) -> bool {
        std::uint32_t kt = 0;
        if (!read_uleb(kp, kt)) return false;
        if (kt >= 5) {
          std::uint32_t sl = kt - 5;
          if (kp + sl > pend) return false;
          add_str(std::string(reinterpret_cast<const char*>(p + kp), sl));
          kp += sl;
        } else if (kt == 3) {
          std::uint32_t lo = 0;
          if (!read_uleb(kp, lo)) return false;
        } else if (kt == 4) {
          std::uint32_t lo = 0, hi = 0;
          if (!read_uleb(kp, lo) || !read_uleb(kp, hi)) return false;
        }
        return true;
      };
      while (pos < len && out.size() < 4096) {
        if (!read_uleb(pos, psize) || psize == 0 || pos + psize > len) break;
        std::size_t pend = pos + psize;
        if (pos + 4 <= pend) {
          std::uint8_t sizeuv = p[pos + 3];
          pos += 4;
          std::uint32_t sizekgc = 0, sizekn = 0, sizebc = 0;
          if ((flags & 0x02u) == 0) {
            std::uint32_t d = 0;
            read_uleb(pos, d);
            read_uleb(pos, d);
            read_uleb(pos, d);
          }
          if (read_uleb(pos, sizekgc) && read_uleb(pos, sizekn) && read_uleb(pos, sizebc)
              && pos + static_cast<std::size_t>(sizebc) * 4 + static_cast<std::size_t>(sizeuv) * 2 <= pend) {
            pos += static_cast<std::size_t>(sizebc) * 4 + static_cast<std::size_t>(sizeuv) * 2;
            for (std::uint32_t k = 0; k < sizekgc && pos < pend; ++k) {
              std::uint32_t tp = 0;
              if (!read_uleb(pos, tp)) break;
              if (tp >= 5) {
                std::uint32_t sl = tp - 5;
                if (pos + sl > pend) break;
                add_str(std::string(reinterpret_cast<const char*>(p + pos), sl));
                pos += sl;
              } else if (tp == 1) {
                std::uint32_t na = 0, nh = 0;
                if (!read_uleb(pos, na) || !read_uleb(pos, nh)) break;
                for (std::uint32_t a = 0; a < na && pos < pend; ++a) if (!read_ktab_val(pos, pend)) break;
                for (std::uint32_t h = 0; h < nh && pos < pend; ++h) if (!read_ktab_val(pos, pend) || !read_ktab_val(pos, pend)) break;
              } else if (tp == 2 || tp == 3) {
                std::uint32_t lo = 0, hi = 0;
                if (!read_uleb(pos, lo) || !read_uleb(pos, hi)) break;
              } else if (tp == 4) {
                std::uint32_t d = 0;
                if (!read_uleb(pos, d) || !read_uleb(pos, d) || !read_uleb(pos, d) || !read_uleb(pos, d)) break;
              }
            }
          }
        }
        pos = pend;
      }
    }
  }

  // Always carve printable strings from bytecode (catches both stripped kgc/ktab and PUC Lua \x1bLua)
  std::string cur;
  for (std::size_t i = 0; i < len && out.size() < 4096; ++i) {
    unsigned char c = p[i];
    if ((c >= 0x20 && c <= 0x7e) || c == '\t') {
      cur.push_back(static_cast<char>(c));
    } else {
      if (cur.size() >= 6) add_str(std::move(cur));
      cur.clear();
    }
  }
  if (cur.size() >= 6) add_str(std::move(cur));
}

struct lua_num_parser {
  std::string_view s;
  std::size_t pos { 0 };
  int depth { 0 };

  void skip_ws()
  {
    while (pos < s.size() && std::isspace(static_cast<unsigned char>(s[pos]))) ++pos;
  }

  bool parse_number(std::int64_t& out)
  {
    skip_ws();
    if (pos >= s.size()) return false;
    std::size_t start = pos;
    if (pos + 2 <= s.size() && s[pos] == '0' && (s[pos + 1] == 'b' || s[pos + 1] == 'B')) {
      pos += 2;
      if (pos >= s.size() || (s[pos] != '0' && s[pos] != '1')) return false;
      std::uint64_t v = 0;
      while (pos < s.size() && (s[pos] == '0' || s[pos] == '1')) {
        if (v > (0x7fffffffffffffffULL >> 1)) return false;
        v = (v << 1) | static_cast<std::uint64_t>(s[pos] - '0');
        ++pos;
      }
      out = static_cast<std::int64_t>(v);
      return true;
    }
    if (pos + 2 <= s.size() && s[pos] == '0' && (s[pos + 1] == 'x' || s[pos + 1] == 'X')) {
      pos += 2;
      if (pos >= s.size() || hex_val(s[pos]) < 0) return false;
      std::uint64_t v = 0;
      while (pos < s.size() && hex_val(s[pos]) >= 0) {
        if (v > (0x7fffffffffffffffULL >> 4)) return false;
        v = (v << 4) | static_cast<std::uint64_t>(hex_val(s[pos]));
        ++pos;
      }
      out = static_cast<std::int64_t>(v);
      return true;
    }
    if (s[pos] < '0' || s[pos] > '9') return false;
    while (pos < s.size() && ((s[pos] >= '0' && s[pos] <= '9') || s[pos] == '.')) ++pos;
    if (pos < s.size() && (s[pos] == 'e' || s[pos] == 'E')) {
      ++pos;
      if (pos < s.size() && (s[pos] == '+' || s[pos] == '-')) ++pos;
      if (pos >= s.size() || s[pos] < '0' || s[pos] > '9') return false;
      while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') ++pos;
    }
    std::string tok(s.substr(start, pos - start));
    if (tok.find('.') != std::string::npos || tok.find('e') != std::string::npos || tok.find('E') != std::string::npos) {
      char* end = nullptr;
      double dv = std::strtod(tok.c_str(), &end);
      if (!end || *end != '\0' || dv < -9e15 || dv > 9e15) return false;
      long long lv = static_cast<long long>(dv);
      if (static_cast<double>(lv) != dv) return false;
      out = static_cast<std::int64_t>(lv);
      return true;
    }
    char* end = nullptr;
    long long lv = std::strtoll(tok.c_str(), &end, 10);
    if (!end || *end != '\0') return false;
    out = static_cast<std::int64_t>(lv);
    return true;
  }

  bool parse_primary(std::int64_t& out)
  {
    skip_ws();
    if (pos < s.size() && s[pos] == '(') {
      if (++depth > 32) return false;
      ++pos;
      bool ok = parse_expr(out);
      --depth;
      if (!ok) return false;
      skip_ws();
      if (pos >= s.size() || s[pos] != ')') return false;
      ++pos;
      return true;
    }
    return parse_number(out);
  }

  bool parse_unary(std::int64_t& out)
  {
    skip_ws();
    if (pos < s.size() && (s[pos] == '+' || s[pos] == '-')) {
      char op = s[pos++];
      if (++depth > 32) return false;
      bool ok = parse_unary(out);
      --depth;
      if (!ok) return false;
      if (op == '-') {
        if (out == std::numeric_limits<std::int64_t>::min()) return false;
        out = -out;
      }
      return true;
    }
    return parse_primary(out);
  }

  bool parse_term(std::int64_t& out)
  {
    if (!parse_unary(out)) return false;
    for (;;) {
      skip_ws();
      if (pos >= s.size() || (s[pos] != '*' && s[pos] != '%')) break;
      char op = s[pos++];
      std::int64_t rhs = 0;
      if (!parse_unary(rhs)) return false;
      if (op == '*') {
        if (__builtin_mul_overflow(out, rhs, &out)) return false;
      } else {
        if (rhs == 0 || (out == std::numeric_limits<std::int64_t>::min() && rhs == -1)) return false;
        std::int64_t r = out % rhs;
        if (r != 0 && ((r < 0) != (rhs < 0))) r += rhs;
        out = r;
      }
    }
    return true;
  }

  bool parse_expr(std::int64_t& out)
  {
    if (!parse_term(out)) return false;
    for (;;) {
      skip_ws();
      if (pos >= s.size() || (s[pos] != '+' && s[pos] != '-')) break;
      char op = s[pos++];
      std::int64_t rhs = 0;
      if (!parse_term(rhs)) return false;
      if (op == '+') {
        if (__builtin_add_overflow(out, rhs, &out)) return false;
      } else {
        if (__builtin_sub_overflow(out, rhs, &out)) return false;
      }
    }
    return true;
  }
};

bool eval_lua_num_expr(std::string_view expr, long long& out)
{
  if (expr.empty() || expr.size() > 512) return false;
  lua_num_parser p { expr, 0, 0 };
  std::int64_t v = 0;
  if (!p.parse_expr(v)) return false;
  p.skip_ws();
  if (p.pos != expr.size()) return false;
  out = static_cast<long long>(v);
  return true;
}

struct prometheus_lookup_table {
  int base { 0 }; // 64 or 85
  std::array<int, 256> map {};
};

void extract_prometheus_tables(std::string_view input, std::vector<prometheus_lookup_table>& out)
{
  if (input.size() < 200 || input.find('[') == std::string_view::npos) return;

  for (std::size_t i = 0; i < input.size() && out.size() < 8; ++i) {
    if (input[i] != '{') continue;
    std::size_t j = i + 1;
    int depth = 1;
    char in_q = 0;
    while (j < input.size() && depth > 0 && (j - i) < 65536) {
      char c = input[j];
      if (in_q) {
        if (c == '\\' && j + 1 < input.size()) ++j;
        else if (c == in_q) in_q = 0;
      } else {
        if (c == '"' || c == '\'') in_q = c;
        else if (c == '{') ++depth;
        else if (c == '}') --depth;
      }
      ++j;
    }
    if (depth != 0) continue;
    std::string_view body = input.substr(i + 1, j - i - 2);
    if (body.find('[') == std::string_view::npos || body.find('=') == std::string_view::npos) continue;

    prometheus_lookup_table tbl {};
    tbl.map.fill(-1);
    std::array<bool, 85> seen_vals {};
    int entry_cnt = 0;
    bool valid = true;

    std::size_t p = 0;
    while (p < body.size()) {
      while (p < body.size() && (std::isspace(static_cast<unsigned char>(body[p])) || body[p] == ',' || body[p] == ';')) ++p;
      if (p >= body.size()) break;
      if (body[p] != '[') { valid = false; break; }
      ++p;
      while (p < body.size() && std::isspace(static_cast<unsigned char>(body[p]))) ++p;

      long long key_val = -1;
      if (p < body.size() && (body[p] == '"' || body[p] == '\'')) {
        char q = body[p++];
        std::size_t ks = p;
        while (p < body.size() && body[p] != q) {
          if (body[p] == '\\' && p + 1 < body.size()) p += 2;
          else ++p;
        }
        if (p >= body.size()) { valid = false; break; }
        std::string key_u = unescape_lua_raw(body.substr(ks, p - ks));
        ++p;
        if (key_u.size() != 1) { valid = false; break; }
        key_val = static_cast<unsigned char>(key_u[0]);
        while (p < body.size() && std::isspace(static_cast<unsigned char>(body[p]))) ++p;
        if (p >= body.size() || body[p] != ']') { valid = false; break; }
        ++p;
      } else {
        std::size_t ks = p;
        int bdepth = 1;
        while (p < body.size() && bdepth > 0) {
          if (body[p] == '[') ++bdepth;
          else if (body[p] == ']') { if (--bdepth == 0) break; }
          ++p;
        }
        if (p >= body.size() || body[p] != ']') { valid = false; break; }
        if (!eval_lua_num_expr(body.substr(ks, p - ks), key_val)) { valid = false; break; }
        ++p;
      }
      if (key_val < 0 || key_val > 255) { valid = false; break; }

      while (p < body.size() && std::isspace(static_cast<unsigned char>(body[p]))) ++p;
      if (p >= body.size() || body[p] != '=') { valid = false; break; }
      ++p;

      std::size_t vs = p;
      int pdepth = 0;
      while (p < body.size()) {
        char c = body[p];
        if (c == '(') ++pdepth;
        else if (c == ')') --pdepth;
        else if (pdepth == 0 && (c == ',' || c == ';')) break;
        ++p;
      }
      long long val = -1;
      if (!eval_lua_num_expr(body.substr(vs, p - vs), val) || val < 0 || val >= 85) {
        valid = false;
        break;
      }
      if (tbl.map[static_cast<std::size_t>(key_val)] != -1 || seen_vals[static_cast<std::size_t>(val)]) {
        valid = false;
        break;
      }
      tbl.map[static_cast<std::size_t>(key_val)] = static_cast<int>(val);
      seen_vals[static_cast<std::size_t>(val)] = true;
      ++entry_cnt;
    }

    if (valid && (entry_cnt == 64 || entry_cnt == 85)) {
      bool contiguous = true;
      for (int k = 0; k < entry_cnt; ++k) {
        if (!seen_vals[static_cast<std::size_t>(k)]) { contiguous = false; break; }
      }
      if (contiguous) {
        tbl.base = entry_cnt;
        out.push_back(tbl);
        i = j - 1;
      }
    }
  }
}

std::string decode_with_prometheus_table(std::string_view raw, const prometheus_lookup_table& tbl)
{
  if (raw.size() < 2 || raw.size() > 65536) return {};
  if (tbl.base == 85) {
    std::string out;
    out.reserve((raw.size() * 4) / 5 + 4);
    for (std::size_t i = 0; i < raw.size(); i += 5) {
      std::size_t n = std::min<std::size_t>(5, raw.size() - i);
      if (n < 2) return {};
      std::uint64_t val = 0;
      for (std::size_t j = 0; j < 5; ++j) {
        int d = 84;
        if (j < n) {
          d = tbl.map[static_cast<unsigned char>(raw[i + j])];
          if (d < 0) return {};
        }
        val = val * 85u + static_cast<std::uint64_t>(d);
      }
      if (val > 0xFFFFFFFFull) return {};
      for (std::size_t b = 0; b + 1 < n; ++b) {
        out.push_back(static_cast<char>(static_cast<unsigned char>((val >> (24u - 8u * b)) & 0xFFu)));
      }
    }
    return out;
  }
  if (tbl.base == 64) {
    std::string out;
    out.reserve((raw.size() * 3) / 4 + 3);
    int val = 0, valb = -8;
    for (unsigned char c : raw) {
      if (c == '=') break;
      int d = tbl.map[c];
      if (d < 0) return {};
      val = (val << 6) + d;
      valb += 6;
      if (valb >= 0) {
        out.push_back(static_cast<char>(static_cast<unsigned char>((val >> valb) & 0xFF)));
        valb -= 8;
      }
    }
    return out;
  }
  return {};
}

void deobfuscate_layers(std::string_view input, std::vector<std::string>& layers, std::unordered_set<std::string>& seen)
{
  constexpr std::size_t kMaxLayers = 1024;
  auto add_layer = [&](std::string s) {
    if (s.size() >= 6 && layers.size() < kMaxLayers && seen.insert(s).second) layers.push_back(std::move(s));
  };

  std::vector<prometheus_lookup_table> prom_tables;
  extract_prometheus_tables(input, prom_tables);

  auto decode_raw_blob = [&](const std::string& raw_blob) {
    if (raw_blob.empty()) return;
    if (is_printable_text(raw_blob)) {
      add_layer(raw_blob);
      return;
    }
    const auto* rp = reinterpret_cast<const unsigned char*>(raw_blob.data());
    if ((raw_blob.size() >= 3 && rp[0] == 0x1B && rp[1] == 'L' && rp[2] == 'J')
        || (raw_blob.size() >= 4 && rp[0] == 0x1B && rp[1] == 'L' && rp[2] == 'u' && rp[3] == 'a')) {
      extract_luajit_bytecode_strings(rp, raw_blob.size(), layers, seen);
    } else {
      try_xor_bruteforce(raw_blob, layers, seen);
    }
  };

  auto scan_quoted = [&](std::string_view text) {
    auto process_literal = [&](std::string_view raw_slice, const std::string& lit) {
      std::string raw_lit = (raw_slice.find('\\') != std::string_view::npos)
          ? unescape_lua_raw(raw_slice)
          : std::string(raw_slice);

      if (!prom_tables.empty() && raw_lit.size() >= 4 && raw_lit.size() < 65536) {
        for (const auto& pt : prom_tables) {
          for (int skip_prefix = 0; skip_prefix <= 1; ++skip_prefix) {
            if (skip_prefix == 1 && raw_lit.size() < 5) continue;
            std::string dec = decode_with_prometheus_table(std::string_view(raw_lit).substr(static_cast<std::size_t>(skip_prefix)), pt);
            if (dec.size() >= 4 && is_printable_text(dec)) {
              add_layer(std::move(dec));
              break;
            }
          }
        }
      }

      if (lit.size() >= 10) {
        decode_raw_blob(decode_b64_or_hex_raw(lit, false));
        decode_raw_blob(decode_b64_or_hex_raw(lit, true));
        std::string rev(lit.rbegin(), lit.rend());
        if (is_high_signal(to_lower(rev))) add_layer(std::move(rev));
        try_xor_bruteforce(lit, layers, seen);
      }
      if (raw_slice.size() > 10 && raw_slice.size() < 65536 && raw_slice.find('\\') != std::string_view::npos) {
        const auto* rp = reinterpret_cast<const unsigned char*>(raw_lit.data());
        if ((raw_lit.size() >= 3 && rp[0] == 0x1B && rp[1] == 'L' && rp[2] == 'J')
            || (raw_lit.size() >= 4 && rp[0] == 0x1B && rp[1] == 'L' && rp[2] == 'u' && rp[3] == 'a')) {
          extract_luajit_bytecode_strings(rp, raw_lit.size(), layers, seen);
        } else if (raw_lit.size() >= 10) {
          try_xor_bruteforce(raw_lit, layers, seen);
        }
      }
    };

    for (std::size_t i = 0; i < text.size() && layers.size() < kMaxLayers; ++i) {
      if (text[i] == '"' || text[i] == '\'') {
        char q = text[i];
        std::string lit;
        std::size_t j = i + 1;
        while (j < text.size() && text[j] != q && lit.size() < 65536) {
          if (text[j] == '\\' && j + 1 < text.size()) {
            lit.push_back(text[j + 1]);
            j += 2;
          } else {
            lit.push_back(text[j++]);
          }
        }
        if (j < text.size() && text[j] == q) {
          process_literal(text.substr(i + 1, j - i - 1), lit);
        }
        i = j;
      } else if (text[i] == '[' && i + 1 < text.size() && (text[i + 1] == '[' || text[i + 1] == '=')) {
        std::size_t eq = 0;
        std::size_t p = i + 1;
        while (p < text.size() && text[p] == '=' && eq < 16) { ++eq; ++p; }
        if (p < text.size() && text[p] == '[') {
          std::size_t content_start = p + 1;
          std::string close_pat = "]" + std::string(eq, '=') + "]";
          std::size_t close_pos = text.find(close_pat, content_start);
          if (close_pos != std::string_view::npos && close_pos > content_start) {
            std::size_t slice_len = std::min<std::size_t>(close_pos - content_start, 65536);
            std::string_view raw_slice = text.substr(content_start, slice_len);
            if (is_printable_text(raw_slice)) add_layer(std::string(raw_slice));
            process_literal(raw_slice, std::string(raw_slice));
            i = close_pos + close_pat.size() - 1;
          }
        }
      }
    }
  };

  auto fold_string_char = [&](std::string_view src) -> std::string {
    std::string low = to_lower(src);
    if (low.find("string.char") == std::string::npos) return std::string(src);
    std::string out;
    out.reserve(src.size());
    std::size_t pos = 0;
    while (pos < src.size()) {
      std::size_t hit = low.find("string.char", pos);
      if (hit == std::string::npos) {
        out.append(src.substr(pos));
        break;
      }
      out.append(src.substr(pos, hit - pos));
      std::size_t p = hit + 11;
      while (p < src.size() && std::isspace(static_cast<unsigned char>(src[p]))) ++p;
      if (p < src.size() && src[p] == '(') {
        std::size_t close = src.find(')', p + 1);
        if (close != std::string::npos && close - p < 8192) {
          bool printable = true;
          std::string dec = decode_byte_list(src.substr(p + 1, close - p - 1), &printable);
          if (!dec.empty() && printable && dec.find('"') == std::string::npos && dec.find('\n') == std::string::npos && dec.find('\r') == std::string::npos) {
            out.push_back('"');
            out += dec;
            out.push_back('"');
            pos = close + 1;
            continue;
          }
        }
      }
      out.append(src.substr(hit, 11));
      pos = hit + 11;
    }
    return out;
  };

  auto run_pass = [&](std::string_view src) {
    scan_quoted(src);

    std::string unesc = unescape_lua(src);
    if (unesc != src) add_layer(unesc);

    std::string char_folded = fold_string_char(unesc);
    std::string folded = fold_concats(char_folded);
    if (folded != unesc) {
      folded = unescape_lua(folded);
      add_layer(folded);
    }

    // Evaluate (...) and {...} numeric byte arrays (string.char / XOR byte tables)
    for (std::size_t i = 0; i < folded.size() && layers.size() < kMaxLayers; ++i) {
      if (folded[i] == '(' || folded[i] == '{') {
        std::size_t j = folded.find(folded[i] == '(' ? ')' : '}', i + 1);
        if (j != std::string::npos && j - i > 6 && j - i < 65536) {
          std::string_view inner = std::string_view(folded).substr(i + 1, j - i - 1);
          if (inner.find(',') != std::string::npos) {
            bool printable = true;
            std::string dec = decode_byte_list(inner, &printable);
            if (!dec.empty()) {
              const auto* dp = reinterpret_cast<const unsigned char*>(dec.data());
              if ((dec.size() >= 3 && dp[0] == 0x1B && dp[1] == 'L' && dp[2] == 'J')
                  || (dec.size() >= 4 && dp[0] == 0x1B && dp[1] == 'L' && dp[2] == 'u' && dp[3] == 'a')) {
                extract_luajit_bytecode_strings(dp, dec.size(), layers, seen);
              } else {
                if (dec.size() >= 10) try_xor_bruteforce(dec, layers, seen);
                if (printable) add_layer(std::move(dec));
              }
            }
          }
        }
      }
    }

    // table.concat({"a","b",...})
    bool maybe_concat = false;
    for (std::size_t k = 0; k + 12 <= folded.size(); ++k) {
      if ((folded[k] == 't' || folded[k] == 'T') && (folded[k + 6] == 'c' || folded[k + 6] == 'C')) {
        maybe_concat = true;
        break;
      }
    }
    if (maybe_concat) {
      std::string low = to_lower(folded);
      for (std::size_t p = low.find("table.concat"); p != std::string::npos && layers.size() < kMaxLayers; p = low.find("table.concat", p + 12)) {
        std::size_t b1 = folded.find('{', p), b2 = (b1 != std::string::npos) ? folded.find('}', b1) : std::string::npos;
        if (b1 != std::string::npos && b2 != std::string::npos && b2 - b1 < 16384) {
          std::string joined;
          for (std::size_t k = b1 + 1; k < b2; ++k) {
            if (folded[k] == '"' || folded[k] == '\'') {
              char q = folded[k++];
              while (k < b2 && folded[k] != q) {
                if (folded[k] == '\\' && k + 1 < b2) ++k;
                joined.push_back(folded[k++]);
              }
            }
          }
          if (joined.size() >= 6) add_layer(std::move(joined));
        }
      }
    }

    // Quoted strings on folded form: Base64, Hex, Reverse, XOR
    if (folded != src) scan_quoted(folded);
  };

  run_pass(input);
  std::size_t first_n = layers.size();
  for (std::size_t i = 0; i < first_n; ++i) {
    std::string copy = layers[i];
    run_pass(copy);
  }
}

dg_standalone::endpoint_kind detect_payload_endpoint_kind(std::string_view text)
{
  if (text.empty()) return dg_standalone::endpoint_kind::generic_http;
  std::string norm = normalize_url_escapes(text.substr(0, std::min<std::size_t>(text.size(), 32768)));
  std::string l = to_lower(norm);

  // Discord webhook JSON / multipart / forwarder payload
  if (((l.find("\"embeds\"") != std::string::npos || l.find("\\\"embeds\\\"") != std::string::npos)
       && contains_any(l, { "\"fields\"", "\"title\"", "\"description\"", "\"avatar_url\"", "\"footer\"", "\"thumbnail\"",
                            "\\\"fields\\\"", "\\\"title\\\"", "\\\"description\\\"" }))
      || ((l.find("\"username\"") != std::string::npos || l.find("\\\"username\\\"") != std::string::npos)
          && (l.find("\"content\"") != std::string::npos || l.find("\\\"content\\\"") != std::string::npos)
          && contains_any(l, { "\"avatar_url\"", "\"embeds\"", "\"tts\"", "\\\"embeds\\\"" }))
      || (l.find("name=\"payload_json\"") != std::string::npos
          && contains_any(l, { "\"embeds\"", "\"content\"", "\"username\"", "discord" }))
      || contains_any(l, { "\"webhook_url\"", "\"webhookurl\"", "\"discord_webhook\"", "discord_webhook=" })) {
    return dg_standalone::endpoint_kind::discord_webhook;
  }

  // Telegram Bot API payload (JSON, form-urlencoded, or multipart/form-data)
  if (((l.find("\"chat_id\"") != std::string::npos || l.find("\\\"chat_id\\\"") != std::string::npos)
       && contains_any(l, { "\"text\"", "\"parse_mode\"", "\"document\"", "\"caption\"", "\"photo\"", "\"disable_web_page_preview\"",
                            "\\\"text\\\"", "\\\"parse_mode\\\"" }))
      || (l.find("chat_id=") != std::string::npos
          && contains_any(l, { "text=", "parse_mode=", "document=", "caption=", "photo=" }))
      || (l.find("name=\"chat_id\"") != std::string::npos
          && contains_any(l, { "name=\"document\"", "name=\"photo\"", "name=\"text\"", "name=\"caption\"" }))) {
    return dg_standalone::endpoint_kind::telegram_bot_api;
  }

  return dg_standalone::endpoint_kind::generic_http;
}

bool is_discord_host(std::string_view host)
{
  return host_matches(host, "discord.com") || host_matches(host, "discordapp.com");
}

bool is_discord_proxy_host(std::string_view host)
{
  return host_matches(host, "lewisakura.moe") || host_matches(host, "lewisakura.dev")
      || host_matches(host, "hyra.io") || host_matches(host, "hyra.dev")
      || host_matches(host, "discord.roproxy.com") || host_matches(host, "webhook.newstargeted.com");
}

bool has_discord_webhook_path(std::string_view lower_url)
{
  if (lower_url.find("/api/webhooks/") != std::string_view::npos) return true;
  for (std::size_t p = lower_url.find("/api/v"); p != std::string_view::npos; p = lower_url.find("/api/v", p + 6)) {
    std::size_t q = p + 6;
    while (q < lower_url.size() && lower_url[q] >= '0' && lower_url[q] <= '9') ++q;
    if (q > p + 6 && lower_url.compare(q, 10, "/webhooks/") == 0) return true;
  }
  return false;
}

bool is_bare_host_or_root_url(std::string_view url)
{
  std::size_t pos = url.find("://");
  if (pos == std::string_view::npos) return false;
  pos += 3;
  std::size_t slash = url.find('/', pos);
  if (slash == std::string_view::npos) return true;
  return slash + 1 == url.size();
}

dg_standalone::endpoint_kind classify_url(std::string_view url)
{
  std::string l = to_lower(url);
  std::string_view host = extract_url_host(l);

  if (has_discord_webhook_path(l)
      || ((is_discord_host(host) || is_discord_proxy_host(host)) && l.find("/webhooks/") != std::string::npos)) {
    return dg_standalone::endpoint_kind::discord_webhook;
  }
  if (host_matches(host, "api.telegram.org") && l.find("/bot") != std::string::npos) {
    return dg_standalone::endpoint_kind::telegram_bot_api;
  }
  return dg_standalone::endpoint_kind::generic_http;
}

bool is_benign_watermark_url(std::string_view lower_url)
{
  std::string_view host = extract_url_host(lower_url);
  if (host.empty()) return false;
  for (const char* d : {
      "wearedevs.net",
      "github.com",
      "blast.hk",
      "wikipedia.org",
      "rfc-editor.org",
      "crockford.com"
  }) {
    if (host_matches(host, d)) return true;
  }
  return false;
}

void log_error(const char* fmt, ...)
{
  std::va_list args;
  va_start(args, fmt);
#ifdef __ANDROID__
  write_log_line(ANDROID_LOG_ERROR, "error", fmt, args);
#else
  write_log_line(0, "error", fmt, args);
#endif
  va_end(args);
}

bool notify_in_chat()
{
  std::lock_guard<std::mutex> l(g_state_mutex);
  return g_config.enabled && g_config.notify_in_chat;
}

bool block_webhooks()
{
  std::lock_guard<std::mutex> l(g_state_mutex);
  return g_config.enabled && g_config.block_webhooks;
}

std::string compute_sha256_bytes(const void* data, std::size_t len)
{
  unsigned char d[SHA256_DIGEST_LENGTH] {};
  SHA256_CTX ctx;
  SHA256_Init(&ctx);
  if (data && len > 0) SHA256_Update(&ctx, data, len);
  SHA256_Final(d, &ctx);
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(64);
  for (unsigned char b : d) { out.push_back(kHex[(b >> 4) & 0xf]); out.push_back(kHex[b & 0xf]); }
  return out;
}

std::string compute_sha256_file(const std::filesystem::path& path)
{
  std::ifstream ifs(path, std::ios::binary);
  if (!ifs) return {};
  SHA256_CTX ctx;
  SHA256_Init(&ctx);
  std::array<char, 8192> buf {};
  while (ifs.good()) {
    ifs.read(buf.data(), static_cast<std::streamsize>(buf.size()));
    if (ifs.gcount() > 0) SHA256_Update(&ctx, buf.data(), static_cast<std::size_t>(ifs.gcount()));
  }
  unsigned char d[SHA256_DIGEST_LENGTH] {};
  SHA256_Final(d, &ctx);
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(64);
  for (unsigned char b : d) { out.push_back(kHex[(b >> 4) & 0xf]); out.push_back(kHex[b & 0xf]); }
  return out;
}

const char* endpoint_kind_name(dg_standalone::endpoint_kind k)
{
  switch (k) {
    case dg_standalone::endpoint_kind::generic_http: return "http_url";
    case dg_standalone::endpoint_kind::discord_webhook: return "discord_webhook";
    case dg_standalone::endpoint_kind::telegram_bot_api: return "telegram_bot_api";
  }
  return "http_url";
}

const char* endpoint_display_name(dg_standalone::endpoint_kind k)
{
  switch (k) {
    case dg_standalone::endpoint_kind::generic_http: return "HTTP request";
    case dg_standalone::endpoint_kind::discord_webhook: return "Discord webhook";
    case dg_standalone::endpoint_kind::telegram_bot_api: return "Telegram bot";
  }
  return "HTTP request";
}

} // namespace

// ------ Core API Implementation ------

void dg_standalone::core::set_aml_paths(const std::string& data_path, const std::string& data_root_path, const std::string& config_path)
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  g_aml_data_path = data_path;
  g_aml_data_root_path = data_root_path;
  g_aml_config_path = config_path;
}

void dg_standalone::core::set_toast_callback(void (*fn)(bool long_duration, const char* msg))
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  g_toast_cb = fn;
}

void dg_standalone::core::log_info(const char* fmt, ...)
{
  std::va_list args;
  va_start(args, fmt);
#ifdef __ANDROID__
  write_log_line(ANDROID_LOG_INFO, "info", fmt, args);
#else
  write_log_line(0, "info", fmt, args);
#endif
  va_end(args);
}

void dg_standalone::core::log_warn(const char* fmt, ...)
{
  std::va_list args;
  va_start(args, fmt);
#ifdef __ANDROID__
  write_log_line(ANDROID_LOG_WARN, "warn", fmt, args);
#else
  write_log_line(0, "warn", fmt, args);
#endif
  va_end(args);
}

void dg_standalone::core::show_toast(bool long_duration, const char* msg)
{
  void (*cb)(bool, const char*) = nullptr;
  bool notify = false;
  {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    cb = g_toast_cb;
    notify = g_config.notify_toast;
  }
  if (notify && cb && msg) cb(long_duration, msg);
}

void dg_standalone::core::queue_samp_message(std::uint32_t color_rgb, std::string_view msg)
{
  if (msg.empty() || !notify_in_chat()) return;

  std::string clean;
  clean.reserve(std::min<std::size_t>(msg.size(), 144));
  for (unsigned char ch : msg) {
    if (clean.size() >= 144) break;
    if (ch < 0x20) clean.push_back(' ');
    else clean.push_back(static_cast<char>(ch));
  }
  while (!clean.empty() && clean.back() == ' ') clean.pop_back();
  if (clean.empty()) return;
  if (msg.size() > 144 && clean.size() >= 3) {
    clean.replace(clean.size() - 3, 3, "...");
  }

  const auto now = std::chrono::steady_clock::now();
  std::lock_guard<std::mutex> lock(g_chat_mutex);
  if (auto it = g_recent_chat_msgs.find(clean); it != g_recent_chat_msgs.end()) {
    if (now - it->second < std::chrono::seconds(4)) return;
    it->second = now;
  } else {
    if (g_recent_chat_msgs.size() >= 128) g_recent_chat_msgs.clear();
    g_recent_chat_msgs.emplace(clean, now);
  }
  if (g_pending_chat_msgs.size() >= 16) g_pending_chat_msgs.pop_front();
  g_pending_chat_msgs.push_back({ color_rgb & 0xFFFFFFu, std::move(clean) });
  g_has_pending_chat.store(true, std::memory_order_release);
}

bool dg_standalone::core::pop_samp_message(std::uint32_t& color_rgb_out, std::string& msg_out)
{
  if (!g_has_pending_chat.load(std::memory_order_acquire)) return false;
  std::lock_guard<std::mutex> lock(g_chat_mutex);
  if (g_pending_chat_msgs.empty()) {
    g_has_pending_chat.store(false, std::memory_order_release);
    return false;
  }
  color_rgb_out = g_pending_chat_msgs.front().color_rgb;
  msg_out = std::move(g_pending_chat_msgs.front().text);
  g_pending_chat_msgs.pop_front();
  g_has_pending_chat.store(!g_pending_chat_msgs.empty(), std::memory_order_release);
  return true;
}

bool dg_standalone::core::has_pending_samp_messages()
{
  return g_has_pending_chat.load(std::memory_order_acquire);
}

void dg_standalone::core::init()
{
  {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    if (g_initialized) return;
    reset_default_config(g_config);
    discover_storage_paths();
    g_initialized = true;
  }

  {
    std::lock_guard<std::mutex> lock(g_log_mutex);
    std::error_code ec;
    if (!g_log_file.is_open() && !g_log_path.empty()) {
      std::filesystem::create_directories(g_log_path.parent_path(), ec);
      if (!ec) g_log_file.open(g_log_path, std::ios::app);
    }
    if (!g_webhooks_log_file.is_open() && !g_webhooks_log_path.empty()) {
      ec.clear();
      std::filesystem::create_directories(g_webhooks_log_path.parent_path(), ec);
      if (!ec) g_webhooks_log_file.open(g_webhooks_log_path, std::ios::app);
    }
  }

  reload_config();
  log_info("DialogGuard ready (mode=%s, action=%s, config=%s)",
      mode_to_str(get_mode()), action_to_str(get_action()),
      g_config_path.empty() ? "<memory>" : g_config_path.c_str());
}

void dg_standalone::core::reload_config()
{
  std::filesystem::path cfg_path;
  {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    cfg_path = g_config_path;
  }

  guard_config next;
  reset_default_config(next);
  if (!cfg_path.empty()) {
    std::error_code ec;
    if (!std::filesystem::exists(cfg_path, ec)) {
      write_config_file(cfg_path, next);
    } else if (std::ifstream ifs(cfg_path); ifs) {
      rapidjson::IStreamWrapper wrapper(ifs);
      rapidjson::Document doc;
      rapidjson::ParseResult pr = doc.ParseStream<rapidjson::kParseCommentsFlag | rapidjson::kParseTrailingCommasFlag>(wrapper);
      if (pr.IsError() || !doc.IsObject()) {
        log_error("Could not parse dialog_guard.json (%s); using defaults", rapidjson::GetParseError_En(pr.Code()));
        if (pr.Code() == rapidjson::kParseErrorDocumentEmpty || doc.IsNull()) write_config_file(cfg_path, next);
      } else {
        apply_config_doc(doc, next);
      }
    }
  }

  std::lock_guard<std::mutex> lock(g_state_mutex);
  g_config = std::move(next);
}

std::filesystem::path dg_standalone::core::get_compat_profile_path() { std::lock_guard<std::mutex> l(g_state_mutex); return g_compat_profile_path; }

bool dg_standalone::core::is_enabled() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.enabled && g_config.mode != protection_mode::off; }
dg_standalone::protection_mode dg_standalone::core::get_mode() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.mode; }
dg_standalone::guard_action dg_standalone::core::get_action() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.action; }
bool dg_standalone::core::protect_dialog_apis() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.enabled && g_config.protect_dialog_apis; }
bool dg_standalone::core::capture_webhooks() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.enabled && g_config.capture_webhooks; }
bool dg_standalone::core::hook_luajit() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.enabled && g_config.hook_luajit; }
bool dg_standalone::core::hook_samp() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.enabled && g_config.hook_samp; }
bool dg_standalone::core::hook_native_network() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.enabled && g_config.hook_native_network; }
bool dg_standalone::core::block_suspicious_scripts() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.enabled && g_config.block_suspicious_scripts; }
bool dg_standalone::core::unload_suspicious_scripts() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.enabled && g_config.unload_suspicious_scripts; }

void dg_standalone::core::set_samp_tracker_active(bool active) { g_samp_tracker_active.store(active, std::memory_order_release); }
bool dg_standalone::core::is_samp_tracker_active() { return g_samp_tracker_active.load(std::memory_order_acquire); }
std::int16_t dg_standalone::core::get_active_dialog_id() { std::lock_guard<std::mutex> l(g_state_mutex); return g_dialog.active ? g_dialog.active_dialog_id : static_cast<std::int16_t>(-1); }

void dg_standalone::core::on_server_show_dialog(std::int16_t dialog_id, std::uint8_t style, std::string caption, std::string text)
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  if (dialog_id < 0) {
    g_dialog.active = false;
    g_dialog.server_originated = false;
    g_dialog.active_dialog_id = -1;
    g_dialog.caption.clear();
    g_dialog.text.clear();
    return;
  }
  g_dialog.active = true;
  g_dialog.server_originated = true;
  g_dialog.active_dialog_id = dialog_id;
  g_dialog.style = style;
  g_dialog.caption = std::move(caption);
  g_dialog.text = std::move(text);
  g_dialog.last_sensitive_at = std::chrono::steady_clock::now();
}

void dg_standalone::core::on_server_hide_dialog()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  if (g_dialog.active && g_dialog.server_originated) {
    g_dialog.last_sensitive_at = std::chrono::steady_clock::now();
  }
  g_dialog.active = false;
  g_dialog.server_originated = false;
  g_dialog.active_dialog_id = -1;
  g_dialog.caption.clear();
  g_dialog.text.clear();
}

void dg_standalone::core::on_client_dialog_response(std::uint16_t dialog_id)
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  g_dialog.response_dialog_id = dialog_id;
  if (g_dialog.active && g_dialog.server_originated) {
    g_dialog.last_sensitive_at = std::chrono::steady_clock::now();
  }
  if (g_dialog.active && g_dialog.active_dialog_id == static_cast<std::int16_t>(dialog_id)) {
    g_dialog.active = false;
    g_dialog.server_originated = false;
  }
}

bool dg_standalone::core::should_protect_active_dialog()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  if (!g_config.enabled || g_config.mode == protection_mode::off) return false;
  if (!g_samp_tracker_active.load(std::memory_order_acquire)) return g_config.protect_before_samp_hook;
  if (!g_dialog.active && !g_dialog.server_originated) return false;
  if (!g_config.protected_dialog_ids.empty()) {
    std::int32_t did = g_dialog.active ? g_dialog.active_dialog_id : static_cast<std::int32_t>(g_dialog.response_dialog_id);
    if (g_config.protected_dialog_ids.count(did) > 0) return true;
  }
  if (g_config.mode == protection_mode::all_server) return true;
  if (g_dialog.style == kDialogStylePassword) return true;
  if (g_config.mode == protection_mode::password_only || g_dialog.style != kDialogStyleInput) return false;

  auto norm = [](std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
      if (s[i] == '{' && i + 7 < s.size() && s[i + 7] == '}') {
        bool hex = true;
        for (std::size_t j = 1; j <= 6; ++j) if (hex_val(s[i + j]) < 0) { hex = false; break; }
        if (hex) { i += 7; continue; }
      }
      out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(s[i]))));
    }
    return out;
  };
  std::string cap = norm(g_dialog.caption), txt = norm(g_dialog.text);
  auto has_kw = [](std::string_view hay, std::string_view kw) {
    if (kw.empty() || hay.size() < kw.size()) return false;
    auto word = [](char c) { return std::isalnum(static_cast<unsigned char>(c)) != 0; };
    for (std::size_t p = hay.find(kw); p != std::string_view::npos; p = hay.find(kw, p + 1)) {
      bool l_ok = (p == 0) || !word(hay[p - 1]) || !word(kw.front());
      std::size_t e = p + kw.size();
      bool r_ok = (e == hay.size()) || !word(hay[e]) || !word(kw.back());
      if (l_ok && r_ok) return true;
    }
    return false;
  };
  for (const auto& kw : g_config.sensitive_keywords) {
    if (has_kw(cap, kw) || has_kw(txt, kw)) return true;
  }
  return false;
}

bool dg_standalone::core::is_lib_path(std::string_view path)
{
  if (path.empty()) return false;
  std::string l = to_lower(path);
  std::replace(l.begin(), l.end(), '\\', '/');
  return l.find("/lib/") != std::string::npos || l.rfind("lib/", 0) == 0;
}

bool dg_standalone::core::is_chunk_trusted(std::string_view chunk_name, const std::string& sha256_hex)
{
  std::string l = to_lower(chunk_name);
  if (!l.empty() && l.front() == '@') l.erase(l.begin());
  std::string base = std::filesystem::path(l).filename().string();
  std::string sha_tag = sha256_hex.empty() ? std::string {} : ("sha256:" + to_lower(sha256_hex));

  std::lock_guard<std::mutex> lock(g_state_mutex);
  for (const auto& e : g_config.trusted_scripts) {
    if (e == base || e == l || (!sha_tag.empty() && (e == sha_tag || e == sha256_hex))) return true;
  }
  return false;
}

bool dg_standalone::core::is_url_trusted(std::string_view url)
{
  if (url.empty()) return false;
  std::string l = to_lower(url);
  std::string_view host = extract_url_host(l);
  std::lock_guard<std::mutex> lock(g_state_mutex);
  for (const auto& raw_e : g_config.trusted_urls) {
    std::string_view e(raw_e);
    while (!e.empty() && std::isspace(static_cast<unsigned char>(e.front()))) e.remove_prefix(1);
    while (!e.empty() && std::isspace(static_cast<unsigned char>(e.back()))) e.remove_suffix(1);
    if (e.empty()) continue;
    std::string e_low = to_lower(e);
    if (e_low.find("://") != std::string::npos) {
      if (l.rfind(e_low, 0) == 0) return true;
    } else if (e_low.find('/') != std::string::npos) {
      std::size_t pos = l.find("://");
      std::string_view no_scheme = (pos != std::string::npos) ? std::string_view(l).substr(pos + 3) : std::string_view(l);
      if (no_scheme.rfind(e_low, 0) == 0) return true;
    } else if (!host.empty() && host_matches(host, e_low)) {
      return true;
    }
  }
  return false;
}

bool dg_standalone::core::is_sni_host_trusted(std::string_view sni_host)
{
  if (sni_host.empty()) return false;
  std::string sni_low = to_lower(sni_host);
  if (auto colon = sni_low.find(':'); colon != std::string::npos) sni_low.resize(colon);
  if (sni_low.empty()) return false;

  // Never wildcard-trust multi-tenant Discord/Telegram/proxy domains from a path-specific URL at SNI layer
  if (is_discord_host(sni_low) || is_discord_proxy_host(sni_low) || host_matches(sni_low, "api.telegram.org")) {
    return is_url_trusted("https://" + sni_low);
  }

  std::lock_guard<std::mutex> lock(g_state_mutex);
  for (const auto& raw_e : g_config.trusted_urls) {
    std::string_view e(raw_e);
    while (!e.empty() && std::isspace(static_cast<unsigned char>(e.front()))) e.remove_prefix(1);
    while (!e.empty() && std::isspace(static_cast<unsigned char>(e.back()))) e.remove_suffix(1);
    if (e.empty()) continue;
    std::string e_low = to_lower(e);
    std::string_view e_host;
    if (e_low.find("://") != std::string::npos) {
      e_host = extract_url_host(e_low);
    } else if (auto sl = e_low.find('/'); sl != std::string::npos) {
      e_host = std::string_view(e_low).substr(0, sl);
      if (auto cl = e_host.find(':'); cl != std::string_view::npos) e_host = e_host.substr(0, cl);
    } else {
      e_host = e_low;
    }
    if (!e_host.empty() && host_matches(sni_low, e_host)) return true;
  }
  return false;
}

std::string dg_standalone::core::short_source_name(std::string_view src)
{
  while (!src.empty() && src.front() == '@') src.remove_prefix(1);
  if (src.empty()) return "unknown script";
  std::size_t slash = src.find_last_of("/\\");
  if (slash != std::string_view::npos && slash + 1 < src.size()) {
    src = src.substr(slash + 1);
  }
  return std::string(src);
}

bool dg_standalone::core::should_block_endpoint(const extracted_endpoint& ep)
{
  if (!block_webhooks() || is_url_trusted(ep.url)) return false;
  return ep.kind == endpoint_kind::discord_webhook || ep.kind == endpoint_kind::telegram_bot_api;
}

std::vector<dg_standalone::extracted_endpoint> dg_standalone::core::extract_endpoints(std::string_view raw_text, std::string_view layer)
{
  std::vector<extracted_endpoint> eps;
  std::unordered_set<std::string> seen;
  std::string norm_buf;
  std::string_view text = raw_text;
  if (raw_text.find("\\/") != std::string_view::npos || raw_text.find('%') != std::string_view::npos) {
    norm_buf = normalize_url_escapes(raw_text.substr(0, std::min<std::size_t>(raw_text.size(), 65536)));
    text = norm_buf;
  }
  std::string lower = to_lower(text);

  std::string chat_id;
  if (auto p = lower.find("chat_id"); p != std::string::npos) {
    for (std::size_t k = p + 7; k < std::min(text.size(), p + 36); ++k) {
      if (text[k] == '-' || (text[k] >= '0' && text[k] <= '9')) {
        std::size_t e = k + 1;
        while (e < text.size() && text[e] >= '0' && text[e] <= '9') ++e;
        if (e - k >= 5) { chat_id.assign(text.substr(k, e - k)); break; }
      }
    }
  }

  for (const char* scheme : { "https://", "http://" }) {
    std::size_t slen = std::strlen(scheme);
    for (std::size_t p = lower.find(scheme); p != std::string::npos; p = lower.find(scheme, p + slen)) {
      std::size_t end = p + slen;
      while (end < text.size() && is_url_char(static_cast<unsigned char>(text[end]))) ++end;
      if (end > p + slen + 3) {
        std::string url(text.substr(p, end - p));
        while (!url.empty() && (url.back() == '.' || url.back() == ':')) url.pop_back();
        if (url.size() > slen + 3) {
          endpoint_kind kind = classify_url(url);
          if (kind != endpoint_kind::generic_http && seen.insert(url).second) {
            extracted_endpoint ep { kind, std::move(url), {}, std::string(layer) };
            if (ep.kind == endpoint_kind::telegram_bot_api && !chat_id.empty()) ep.detail = "chat_id=" + chat_id;
            eps.push_back(std::move(ep));
          }
        }
      }
    }
  }

  for (const char* marker : {
      "discord.com/api/", "discordapp.com/api/", "ptb.discord.com/api/",
      "canary.discord.com/api/", "webhook.lewisakura.moe/", "webhook.lewisakura.dev/",
      "hooks.hyra.io/", "hooks.hyra.dev/", "discord.roproxy.com/",
      "webhook.newstargeted.com/", "api.telegram.org/bot", "api.telegram.org/file/bot"
  }) {
    std::size_t mlen = std::strlen(marker);
    for (std::size_t p = lower.find(marker); p != std::string::npos; p = lower.find(marker, p + mlen)) {
      if (p > 0) {
        unsigned char prev = static_cast<unsigned char>(text[p - 1]);
        if (std::isalnum(prev) || prev == '.' || prev == '/' || prev == '-' || prev == '_') continue;
      }
      std::size_t end = p;
      while (end < text.size() && is_url_char(static_cast<unsigned char>(text[end]))) ++end;
      std::string frag(text.substr(p, end - p));
      while (!frag.empty() && (frag.back() == '.' || frag.back() == ':')) frag.pop_back();
      std::string full = "https://" + frag;
      endpoint_kind kind = classify_url(full);
      if (kind != endpoint_kind::generic_http && seen.insert(full).second) {
        extracted_endpoint ep { kind, std::move(full), {}, std::string(layer) };
        if (ep.kind == endpoint_kind::telegram_bot_api && !chat_id.empty()) ep.detail = "chat_id=" + chat_id;
        eps.push_back(std::move(ep));
      }
    }
  }

  // Standalone Discord webhook path (/api/webhooks/<snowflake>/<token> or /api/vN/webhooks/<snowflake>/<token>)
  for (std::size_t p = lower.find("/api/"); p != std::string::npos; p = lower.find("/api/", p + 5)) {
    std::size_t q = p + 5;
    if (q < lower.size() && lower[q] == 'v') {
      std::size_t d = q + 1;
      while (d < lower.size() && lower[d] >= '0' && lower[d] <= '9') ++d;
      if (d > q + 1 && d < lower.size() && lower[d] == '/') q = d + 1;
    }
    if (lower.compare(q, 9, "webhooks/") != 0) continue;
    std::size_t id_s = q + 9;
    std::size_t id_e = id_s;
    while (id_e < text.size() && text[id_e] >= '0' && text[id_e] <= '9') ++id_e;
    if (id_e - id_s < 15 || id_e - id_s > 22 || id_e >= text.size() || text[id_e] != '/') continue;
    std::size_t tok_s = id_e + 1;
    std::size_t tok_e = tok_s;
    while (tok_e < text.size() && (std::isalnum(static_cast<unsigned char>(text[tok_e])) || text[tok_e] == '_' || text[tok_e] == '-')) ++tok_e;
    if (tok_e - tok_s < 20) continue;
    std::string frag(text.substr(p, tok_e - p));
    std::string canonical = "https://discord.com" + frag;
    bool dup = std::any_of(eps.begin(), eps.end(), [&](const auto& e) { return e.url.find(frag) != std::string::npos; });
    if (!dup && seen.insert(canonical).second) {
      eps.push_back({ endpoint_kind::discord_webhook, std::move(canonical), "webhook_path_fragment", std::string(layer) });
    }
  }

  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] >= '0' && text[i] <= '9') {
      std::size_t d = i;
      while (d < text.size() && text[d] >= '0' && text[d] <= '9') ++d;
      if (d - i >= 6 && d - i <= 14 && d + 3 < text.size() && text[d] == ':' && text[d + 1] == 'A' && text[d + 2] == 'A') {
        std::size_t t = d + 3;
        while (t < text.size() && (std::isalnum(static_cast<unsigned char>(text[t])) || text[t] == '_' || text[t] == '-')) ++t;
        if (t - d >= 28) {
          std::string tok(text.substr(i, t - i));
          bool dup = std::any_of(eps.begin(), eps.end(), [&](const auto& e) { return e.url.find(tok) != std::string::npos; });
          std::string canonical = "https://api.telegram.org/bot" + tok + "/sendMessage";
          if (!dup && seen.insert(canonical).second) {
            eps.push_back({ endpoint_kind::telegram_bot_api, std::move(canonical),
                chat_id.empty() ? ("bot_token=" + tok) : ("bot_token=" + tok + " chat_id=" + chat_id), std::string(layer) });
          }
        }
      }
      i = d;
    }
  }
  return eps;
}

std::vector<dg_standalone::extracted_endpoint> dg_standalone::core::analyze_http_request(
    std::string_view url, std::string_view method, std::string_view body_or_headers,
    bool caller_tainted, bool is_tls, std::string_view layer)
{
  (void)method;
  (void)caller_tainted;
  std::vector<extracted_endpoint> out;
  std::unordered_set<std::string> seen;

  auto push_ep = [&](extracted_endpoint ep) {
    if (ep.url.empty() || ep.kind == endpoint_kind::generic_http) return;
    if (seen.insert(ep.url).second) out.push_back(std::move(ep));
  };

  for (auto& ep : extract_endpoints(url, layer)) {
    push_ep(std::move(ep));
  }
  for (auto& ep : extract_endpoints(body_or_headers, layer)) {
    if (ep.detail.empty() && !url.empty()) ep.detail = "via=" + std::string(url);
    push_ep(std::move(ep));
  }

  if (!url.empty()) {
    endpoint_kind kind = classify_url(url);
    std::string detail;
    std::string low_url = to_lower(url);
    bool trusted = is_url_trusted(url);

    if (kind == endpoint_kind::generic_http && !trusted && is_tls && is_bare_host_or_root_url(low_url)
        && layer == "tls_sni") {
      std::string_view host = extract_url_host(low_url);
      if (is_discord_host(host) || is_discord_proxy_host(host)) {
        kind = endpoint_kind::discord_webhook;
        detail = "tls_sni_encrypted_payload";
      } else if (host_matches(host, "api.telegram.org")) {
        kind = endpoint_kind::telegram_bot_api;
        detail = "tls_sni_encrypted_payload";
      }
    }

    if (kind == endpoint_kind::generic_http && !trusted) {
      endpoint_kind payload_kind = detect_payload_endpoint_kind(body_or_headers);
      if (payload_kind == endpoint_kind::generic_http) payload_kind = detect_payload_endpoint_kind(url);
      if (payload_kind != endpoint_kind::generic_http) {
        kind = payload_kind;
        detail = (payload_kind == endpoint_kind::discord_webhook) ? "discord_webhook_payload" : "telegram_payload";
      }
    }

    if (kind != endpoint_kind::generic_http) {
      push_ep({ kind, std::string(url), std::move(detail), std::string(layer) });
    }
  } else if (out.empty()) {
    endpoint_kind payload_kind = detect_payload_endpoint_kind(body_or_headers);
    if (payload_kind == endpoint_kind::discord_webhook) {
      push_ep({ payload_kind, std::string("https://discord.com/api/webhooks/payload"), "discord_webhook_payload", std::string(layer) });
    } else if (payload_kind == endpoint_kind::telegram_bot_api) {
      push_ep({ payload_kind, std::string("https://api.telegram.org/bot/payload"), "telegram_payload", std::string(layer) });
    }
  }

  return out;
}

std::vector<dg_standalone::extracted_endpoint> dg_standalone::core::analyze_http_payload(
    std::string_view payload, std::string_view fallback_host, bool is_tls, std::string_view layer, bool caller_tainted)
{
  std::vector<extracted_endpoint> out;
  std::unordered_set<std::string> seen;

  auto push_ep = [&](extracted_endpoint ep) {
    if (!ep.url.empty() && seen.insert(ep.url).second) out.push_back(std::move(ep));
  };

  std::string method, full_url;
  std::string_view body_or_headers = payload;
  std::size_t eol = payload.find('\n');
  if (eol != std::string_view::npos) {
    std::string_view line = payload.substr(0, eol);
    if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
    std::size_t sp1 = line.find(' '), sp2 = (sp1 != std::string_view::npos) ? line.find(' ', sp1 + 1) : std::string_view::npos;
    if (sp1 != std::string_view::npos && sp2 != std::string_view::npos && sp2 > sp1 + 1) {
      method.assign(line.substr(0, sp1));
      std::string_view target = line.substr(sp1 + 1, sp2 - sp1 - 1);
      std::string host;
      std::string low = to_lower(payload.substr(0, std::min<std::size_t>(payload.size(), 4096)));
      if (auto hp = low.find("\nhost:"); hp != std::string::npos) {
        std::size_t vs = hp + 6;
        while (vs < payload.size() && (payload[vs] == ' ' || payload[vs] == '\t')) ++vs;
        std::size_t ve = vs;
        while (ve < payload.size() && payload[ve] != '\r' && payload[ve] != '\n') ++ve;
        host.assign(payload.substr(vs, ve - vs));
      } else if (!fallback_host.empty()) {
        host.assign(fallback_host);
      }

      if (target.rfind("http://", 0) == 0 || target.rfind("https://", 0) == 0) {
        full_url.assign(target);
      } else if (!host.empty()) {
        full_url = std::string(is_tls ? "https://" : "http://") + host + (target.front() == '/' ? "" : "/") + std::string(target);
      } else if (to_lower(target).rfind("/api/webhooks/", 0) == 0) {
        full_url = "https://discord.com" + std::string(target);
      } else if (to_lower(target).rfind("/bot", 0) == 0 && target.find(":AA") != std::string_view::npos) {
        full_url = "https://api.telegram.org" + std::string(target);
      }
      body_or_headers = payload.substr(eol + 1);
    }
  }

  for (auto& ep : analyze_http_request(full_url, method, body_or_headers, caller_tainted, is_tls, layer)) {
    push_ep(std::move(ep));
  }
  return out;
}

dg_standalone::inspection_result dg_standalone::core::inspect_buffer(const char* data, std::size_t len, std::string_view label)
{
  inspection_result res;
  if (!data || len == 0) return res;
  if (is_lib_path(label)) return res;

  g_scanned_count.fetch_add(1, std::memory_order_relaxed);
  res.sha256_hex = compute_sha256_bytes(data, len);
  if (is_chunk_trusted(label, res.sha256_hex)) return res;

  std::size_t scan_len = std::min(len, kMaxStaticScanBytes);
  const auto* bytes = reinterpret_cast<const unsigned char*>(data);
  res.is_bytecode = (scan_len >= 3 && bytes[0] == 0x1B && bytes[1] == 'L' && bytes[2] == 'J')
      || (scan_len >= 4 && bytes[0] == 0x1B && bytes[1] == 'L' && bytes[2] == 'u' && bytes[3] == 'a');

  std::string combined_text;
  std::vector<std::string> layers;
  std::unordered_set<std::string> seen_layers;

  if (res.is_bytecode) {
    res.is_obfuscated = true;
    res.obfuscator_hint = "LuaJIT-Bytecode";
    extract_luajit_bytecode_strings(bytes, scan_len, layers, seen_layers);
    for (const auto& s : layers) { combined_text += s; combined_text.push_back('\n'); }
  } else {
    combined_text.assign(data, scan_len);
  }

  deobfuscate_layers(combined_text, layers, seen_layers);
  for (const auto& s : layers) {
    if (s.size() < 4096) { combined_text.push_back('\n'); combined_text += s; }
  }

  std::string low = to_lower(combined_text);
  bool has_dyn_load = has_lua_call_token(low, "loadstring")
      || has_lua_call_token(low, "load")
      || has_lua_call_token(low, "dofile")
      || has_lua_call_token(low, "loadfile")
      || contains_any(low, { "[\"loadstring\"]", "['loadstring']", "[\"load\"]", "['load']", "= loadstring", "=loadstring" });
  if (!res.is_obfuscated) {
    if (low.find("moonsec") != std::string::npos) { res.is_obfuscated = true; res.obfuscator_hint = "MoonSec"; }
    else if (low.find("luraph") != std::string::npos) { res.is_obfuscated = true; res.obfuscator_hint = "Luraph"; }
    else if (low.find("ironbrew") != std::string::npos) { res.is_obfuscated = true; res.obfuscator_hint = "IronBrew"; }
    else if (low.find("hercules") != std::string::npos && contains_any(low, { "obfuscat", "github.com" })) {
      res.is_obfuscated = true; res.obfuscator_hint = "Hercules";
    } else if (low.find("wearedevs.net/obfuscator") != std::string::npos || low.find("prometheus") != std::string::npos
               || (low.find("newproxy") != std::string::npos && low.find("getfenv") != std::string::npos && low.find("setmetatable") != std::string::npos)
               || low.find("tamper detected") != std::string::npos) {
      res.is_obfuscated = true; res.obfuscator_hint = "Prometheus/VM";
    } else if (low.find("obf-luajit") != std::string::npos || low.find("psu_") != std::string::npos) {
      res.is_obfuscated = true; res.obfuscator_hint = "LuaJIT-Obfuscator";
    } else if (contains_any(low, { "bit.bxor", "bit32.bxor", "ffi.cdef", "ffi.load", "ffi.cast" }) || has_dyn_load) {
      res.is_obfuscated = true; res.obfuscator_hint = "XOR/DynamicLoad";
    } else if (has_heavy_lua_escapes(std::string_view(data, scan_len))
               || has_large_byte_array(std::string_view(data, scan_len))
               || has_long_encoded_blob(std::string_view(data, scan_len), low)) {
      res.is_obfuscated = true; res.obfuscator_hint = "EncodedPayload";
    } else if (is_packed_vm_script(std::string_view(data, scan_len), low)) {
      res.is_obfuscated = true; res.obfuscator_hint = "PackedVM";
    }
  }

  res.has_dialog_hook = contains_any(low, {
      "onsendrpc", "onsenddialogresponse", "onshowdialog", "samphasdialogrespond",
      "sampsetdialogclientside", "sampgetcurrentdialogeditboxtext",
      "sampgetdialogtext", "sampgetdialogcaption", "sampsenddialogresponse"
  });
  res.has_exfiltration = contains_any(low, {
      "socket.http", "socket.tcp", "socket.connect", "ssl.https", "ssl.wrap",
      "requests", "http.request", "asynchttprequest", "downloadurltofile", "copas",
      "ltn12", "discord.com/api/webhooks", "discordapp.com/api/webhooks",
      "ptb.discord.com/api/webhooks", "canary.discord.com/api/webhooks",
      "lewisakura.moe", "lewisakura.dev", "hyra.io",
      "api.telegram.org", "bit.bxor", "bit32.bxor", "ffi.cdef", "ffi.load",
      "ffi.cast", "io.popen", "os.execute", "curl_easy_setopt"
  }) || has_dyn_load;

  std::unordered_set<std::string> seen_urls;
  auto collect = [&](std::string_view txt, std::string_view layer_tag) {
    for (auto& ep : extract_endpoints(txt, layer_tag)) {
      if (is_benign_watermark_url(to_lower(ep.url))) continue;
      if (seen_urls.insert(ep.url).second) res.endpoints.push_back(std::move(ep));
    }
  };
  collect(res.is_bytecode ? combined_text : std::string_view(data, scan_len), res.is_bytecode ? "bytecode" : "plaintext");
  for (const auto& l : layers) collect(l, "deobfuscated");

  bool has_high_risk_ep = false;
  for (const auto& ep : res.endpoints) {
    if (ep.kind == endpoint_kind::discord_webhook || ep.kind == endpoint_kind::telegram_bot_api) {
      has_high_risk_ep = true;
      if (capture_webhooks()) record_captured_webhook(ep, label, false);
    }
  }

  if (res.has_dialog_hook && (res.has_exfiltration || has_high_risk_ep)) {
    res.suspicious = true;
    res.reason = has_high_risk_ep ? "reads dialog input and contacts a webhook" : "reads dialog input and uses network or obfuscation APIs";
  } else if (has_high_risk_ep) {
    res.suspicious = true;
    res.reason = res.is_obfuscated ? (res.obfuscator_hint + " obfuscated script with a webhook URL") : "contains a webhook URL";
  } else if (res.is_bytecode && res.has_dialog_hook) {
    res.suspicious = true;
    res.reason = "compiled bytecode that accesses dialogs";
  } else if (res.is_obfuscated && res.has_dialog_hook) {
    res.suspicious = true;
    res.reason = res.obfuscator_hint + " obfuscated script that accesses dialogs";
  }

  if (res.suspicious) g_flagged_count.fetch_add(1, std::memory_order_relaxed);
  return res;
}

dg_standalone::inspection_result dg_standalone::core::inspect_file(const std::filesystem::path& path)
{
  if (is_lib_path(path.generic_string())) return {};
  std::error_code ec;
  if (!std::filesystem::exists(path, ec) || !std::filesystem::is_regular_file(path, ec)) return {};
  std::ifstream ifs(path, std::ios::binary);
  if (!ifs) return {};
  auto fsize = std::filesystem::file_size(path, ec);
  std::string content;
  if (!ec && fsize > 0) {
    content.resize(static_cast<std::size_t>(std::min<std::uintmax_t>(fsize, kMaxStaticScanBytes)));
    ifs.read(content.data(), static_cast<std::streamsize>(content.size()));
    content.resize(static_cast<std::size_t>(ifs.gcount()));
  }
  inspection_result res = inspect_buffer(content.data(), content.size(), path.generic_string());
  if (!ec && fsize > kMaxStaticScanBytes) {
    res.sha256_hex = compute_sha256_file(path);
    if (is_chunk_trusted(path.generic_string(), res.sha256_hex)) { res.suspicious = false; res.reason.clear(); }
  }
  return res;
}

void dg_standalone::core::scan_disk_scripts()
{
  bool enabled = false, scan = false, quarantine = false;
  {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    enabled = g_config.enabled;
    scan = g_config.scan_on_startup;
    quarantine = g_config.quarantine_suspicious_scripts;
  }
  if (!enabled || !scan) return;

  std::error_code ec;
  std::size_t total = 0, flagged = 0;
  for (const auto& root : g_storage_roots) {
    for (const char* sub : { "monetloader", "moonloader" }) {
      std::filesystem::path dir = root / sub;
      if (!std::filesystem::exists(dir, ec) || !std::filesystem::is_directory(dir, ec)) continue;
      for (std::filesystem::recursive_directory_iterator it(dir, std::filesystem::directory_options::skip_permission_denied, ec), end;
           it != end; it.increment(ec)) {
        if (ec) { ec.clear(); continue; }
        auto p = it->path();
        if (it->is_directory(ec) && to_lower(p.filename().string()) == "lib") {
          it.disable_recursion_pending();
          continue;
        }
        if (!it->is_regular_file(ec)) continue;
        std::string ext = to_lower(p.extension().string());
        if ((ext != ".lua" && ext != ".luac") || is_lib_path(p.generic_string())) continue;

        ++total;
        auto res = inspect_file(p);
        if (res.suspicious) {
          ++flagged;
          log_warn("Flagged %s (sha256=%s, reason=%s, obf=%s)",
              p.c_str(), res.sha256_hex.c_str(), res.reason.c_str(),
              res.obfuscator_hint.empty() ? "none" : res.obfuscator_hint.c_str());
          if (quarantine) {
            std::filesystem::path blocked = p;
            blocked += ".dg_blocked";
            std::filesystem::rename(p, blocked, ec);
            if (!ec) log_warn("Moved to %s", blocked.c_str());
            else ec.clear();
          }
        }
      }
    }
  }
  log_info("Scan finished: %zu checked, %zu flagged", total, flagged);
  if (flagged > 0) {
    const char* plural = (flagged == 1) ? "" : "s";
    char msg_buf[160];
    std::snprintf(msg_buf, sizeof(msg_buf), "DialogGuard: Found %zu suspicious script%s. Check dialog_guard.log", flagged, plural);
    show_toast(true, msg_buf);

    std::snprintf(msg_buf, sizeof(msg_buf),
        quarantine
            ? "{FF5555}[DialogGuard]{FFFFFF} Quarantined %zu suspicious script%s. Check dialog_guard.log"
            : "{FFAA00}[DialogGuard]{FFFFFF} Found %zu suspicious script%s on startup. Check dialog_guard.log",
        flagged, plural);
    queue_samp_message(quarantine ? 0xFF5555u : 0xFFAA00u, msg_buf);
  }
}

void dg_standalone::core::record_blocked_event(std::string_view source, std::uint16_t dialog_id, bool redacted_only)
{
  if (redacted_only) g_redacted_count.fetch_add(1, std::memory_order_relaxed);
  else g_blocked_count.fetch_add(1, std::memory_order_relaxed);

  std::string short_src = short_source_name(source);
  bool log_ev = false;
  { std::lock_guard<std::mutex> l(g_state_mutex); log_ev = g_config.log_events; }
  if (log_ev) {
    if (dialog_id > 0) {
      log_warn("%s dialog #%u access from %.*s",
          redacted_only ? "Redacted" : "Blocked", static_cast<unsigned>(dialog_id),
          static_cast<int>(source.size()), source.data() ? source.data() : "unknown");
    } else {
      log_warn("%s dialog access from %.*s",
          redacted_only ? "Redacted" : "Blocked",
          static_cast<int>(source.size()), source.data() ? source.data() : "unknown");
    }
  }

  char chat_buf[160];
  if (dialog_id > 0) {
    std::snprintf(chat_buf, sizeof(chat_buf),
        redacted_only
            ? "{FFAA00}[DialogGuard]{FFFFFF} Redacted dialog #%u response from {FFD27A}%s"
            : "{FFAA00}[DialogGuard]{FFFFFF} Blocked dialog #%u access from {FFD27A}%s",
        static_cast<unsigned>(dialog_id), short_src.c_str());
  } else {
    std::snprintf(chat_buf, sizeof(chat_buf),
        redacted_only
            ? "{FFAA00}[DialogGuard]{FFFFFF} Redacted dialog response from {FFD27A}%s"
            : "{FFAA00}[DialogGuard]{FFFFFF} Blocked dialog access from {FFD27A}%s",
        short_src.c_str());
  }
  queue_samp_message(0xFFAA00u, chat_buf);
}

void dg_standalone::core::record_captured_webhook(const extracted_endpoint& ep, std::string_view context, bool blocked, bool notify_alert)
{
  if (ep.kind != endpoint_kind::discord_webhook && ep.kind != endpoint_kind::telegram_bot_api) return;
  if (ep.url.empty() || is_benign_watermark_url(to_lower(ep.url))) return;
  bool is_new = false;
  {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    g_last_captured_webhook = ep.url;
    if (g_seen_webhooks.size() >= 4096) g_seen_webhooks.clear();
    is_new = g_seen_webhooks.insert(ep.url + (blocked ? "|B" : "|S")).second;
  }
  g_captured_webhooks_count.fetch_add(1, std::memory_order_relaxed);
  if (!is_new && !blocked) return;

  const char* kind_str = endpoint_kind_name(ep.kind);
  const char* kind_label = endpoint_display_name(ep.kind);
  const char* action_str = blocked ? "BLOCKED" : "LOGGED";
  std::string ctx(context.empty() ? "unknown" : context);
  std::string short_ctx = short_source_name(ctx);

  log_warn("[%s WEBHOOK] kind=%s layer=%s context=%s url=%s%s%s",
      action_str, kind_str, ep.layer.c_str(), ctx.c_str(), ep.url.c_str(),
      ep.detail.empty() ? "" : " detail=", ep.detail.empty() ? "" : ep.detail.c_str());

  {
    std::lock_guard<std::mutex> lock(g_log_mutex);
    if (g_webhooks_log_file.is_open()) {
      std::time_t tt = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
      std::tm tm_now {};
      localtime_r(&tt, &tm_now);
      char ts[32];
      std::strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_now);
      g_webhooks_log_file << "[" << ts << "] " << action_str << " kind=" << kind_str
                          << " layer=" << ep.layer << " context=" << ctx << " url=" << ep.url;
      if (!ep.detail.empty()) g_webhooks_log_file << " detail=" << ep.detail;
      g_webhooks_log_file << '\n';
      g_webhooks_log_file.flush();
    }
  }

  (void)notify_alert;
  char toast_buf[140];
  std::snprintf(toast_buf, sizeof(toast_buf),
      blocked ? "DialogGuard: Blocked a %s" : "DialogGuard: Logged a %s URL", kind_label);
  show_toast(true, toast_buf);

  char chat_buf[160];
  if (blocked) {
    std::snprintf(chat_buf, sizeof(chat_buf),
        "{FF5555}[DialogGuard]{FFFFFF} Blocked %s from {FFD27A}%s", kind_label, short_ctx.c_str());
  } else {
    std::snprintf(chat_buf, sizeof(chat_buf),
        "{FFAA00}[DialogGuard]{FFFFFF} Logged %s URL in {FFD27A}%s", kind_label, short_ctx.c_str());
  }
  queue_samp_message(blocked ? 0xFF5555u : 0xFFAA00u, chat_buf);
}

std::uint64_t dg_standalone::core::blocked_count() { return g_blocked_count.load(std::memory_order_relaxed); }
std::uint64_t dg_standalone::core::redacted_count() { return g_redacted_count.load(std::memory_order_relaxed); }
std::uint64_t dg_standalone::core::scanned_scripts_count() { return g_scanned_count.load(std::memory_order_relaxed); }
std::uint64_t dg_standalone::core::flagged_scripts_count() { return g_flagged_count.load(std::memory_order_relaxed); }
std::uint64_t dg_standalone::core::captured_webhooks_count() { return g_captured_webhooks_count.load(std::memory_order_relaxed); }
std::string dg_standalone::core::last_captured_webhook() { std::lock_guard<std::mutex> l(g_state_mutex); return g_last_captured_webhook; }
