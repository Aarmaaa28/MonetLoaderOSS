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
  for (char raw : s) {
    out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(raw))));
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
    g_webhooks_log_path = (!loader_subdir.empty()) ? (base / "logs" / "captured_webhooks.log") : (base / "captured_webhooks.log");
  } else if (!g_aml_config_path.empty()) {
    g_config_path = std::filesystem::path(g_aml_config_path) / "dialog_guard.json";
    g_log_path = std::filesystem::path(g_aml_config_path) / "dialog_guard.log";
    g_webhooks_log_path = std::filesystem::path(g_aml_config_path) / "captured_webhooks.log";
  }

  for (const auto& root : g_storage_roots) {
    auto cand = root / "monetloader" / "compat" / "profile.json";
    if (std::filesystem::exists(cand, ec) && std::filesystem::is_regular_file(cand, ec)) {
      g_compat_profile_path = cand;
      break;
    }
  }
}

__attribute__((format(printf, 3, 0))) void write_log_line(int prio, const char* level, const char* fmt, std::va_list args)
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

// ------ URL & HTTP Payload Classification ------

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

dg_standalone::endpoint_kind detect_payload_endpoint_kind(std::string_view text)
{
  if (text.empty()) return dg_standalone::endpoint_kind::generic_http;
  std::string norm = normalize_url_escapes(text.substr(0, std::min<std::size_t>(text.size(), 32768)));
  std::string l = to_lower(norm);

  if (((l.find("\"embeds\"") != std::string::npos || l.find("\\\"embeds\\\"") != std::string::npos)
       && contains_any(l, { "\"fields\"", "\"title\"", "\"description\"", "\"avatar_url\"", "\"footer\"", "\"thumbnail\"",
                            "\"color\"", "\"author\"", "\"timestamp\"", "\"image\"",
                            "\\\"fields\\\"", "\\\"title\\\"", "\\\"description\\\"", "\\\"color\\\"", "\\\"author\\\"" }))
      || ((l.find("\"username\"") != std::string::npos || l.find("\\\"username\\\"") != std::string::npos)
          && (l.find("\"content\"") != std::string::npos || l.find("\\\"content\\\"") != std::string::npos)
          && contains_any(l, { "\"avatar_url\"", "\"embeds\"", "\"tts\"", "\\\"embeds\\\"" }))
      || (l.find("name=\"payload_json\"") != std::string::npos
          && contains_any(l, { "\"embeds\"", "\"content\"", "\"username\"", "discord" }))
      || contains_any(l, { "\"webhook_url\"", "\"webhookurl\"", "\"discord_webhook\"", "discord_webhook=" })) {
    return dg_standalone::endpoint_kind::discord_webhook;
  }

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

__attribute__((format(printf, 1, 2))) void log_error(const char* fmt, ...)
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
  for (char raw : msg) {
    unsigned char ch = static_cast<unsigned char>(raw);
    if (clean.size() >= 144) break;
    if (ch < 0x20) clean.push_back(' ');
    else clean.push_back(raw);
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
}

void dg_standalone::core::on_server_hide_dialog()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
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

namespace {

bool fast_ci_contains(std::string_view hay, std::string_view needle)
{
  if (needle.empty() || hay.size() < needle.size()) return false;
  const char f0 = needle[0];
  const char F0 = (f0 >= 'a' && f0 <= 'z') ? static_cast<char>(f0 - 32) : f0;
  for (std::size_t i = 0; i + needle.size() <= hay.size(); ++i) {
    char c = hay[i];
    if (c != f0 && c != F0) continue;
    bool ok = true;
    for (std::size_t j = 1; j < needle.size(); ++j) {
      if (static_cast<char>(std::tolower(static_cast<unsigned char>(hay[i + j]))) != needle[j]) {
        ok = false;
        break;
      }
    }
    if (ok) return true;
  }
  return false;
}

bool fast_has_endpoint_hint(std::string_view sv)
{
  if (sv.size() < 10) return false;
  return fast_ci_contains(sv, "http")
      || fast_ci_contains(sv, "discord")
      || fast_ci_contains(sv, "telegram")
      || fast_ci_contains(sv, "/api/")
      || fast_ci_contains(sv, "/webhooks/")
      || fast_ci_contains(sv, "lewisakura")
      || fast_ci_contains(sv, "hyra.")
      || fast_ci_contains(sv, "roproxy")
      || fast_ci_contains(sv, "newstargeted")
      || sv.find(":AA") != std::string_view::npos;
}

} // namespace

std::vector<dg_standalone::extracted_endpoint> dg_standalone::core::extract_endpoints(
    std::string_view raw_text, std::string_view layer)
{
  using dg_standalone::endpoint_kind;
  using dg_standalone::extracted_endpoint;
  std::vector<extracted_endpoint> eps;
  if (!fast_has_endpoint_hint(raw_text)) return eps;

  std::unordered_set<std::string> seen;
  std::string norm_buf;
  std::string_view text = raw_text.substr(0, std::min<std::size_t>(raw_text.size(), kMaxStaticScanBytes));
  if (text.find("\\/") != std::string_view::npos || text.find('%') != std::string_view::npos
      || text.find("\\u00") != std::string_view::npos || text.find("\\U00") != std::string_view::npos) {
    norm_buf = normalize_url_escapes(text);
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
    bool is_tls, std::string_view layer)
{
  (void)method;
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
    std::string_view payload, std::string_view fallback_host, bool is_tls, std::string_view layer)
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
      } else {
        std::string low_target = to_lower(target);
        if (low_target.rfind("/api/webhooks/", 0) == 0) {
          full_url = "https://discord.com" + std::string(target);
        } else if (low_target.rfind("/api/v", 0) == 0 && low_target.find("/webhooks/") != std::string::npos) {
          full_url = "https://discord.com" + std::string(target);
        } else if (low_target.rfind("/bot", 0) == 0 && target.find(":AA") != std::string_view::npos) {
          full_url = "https://api.telegram.org" + std::string(target);
        }
      }
      if (!full_url.empty()) body_or_headers = payload.substr(eol + 1);
    }
  }

  for (auto& ep : analyze_http_request(full_url, method, body_or_headers, is_tls, layer)) {
    push_ep(std::move(ep));
  }
  return out;
}

namespace {

bool is_high_signal_deobf(std::string_view lower)
{
  return contains_any(lower, {
      "http://", "https://", "discord.com", "discordapp.com", "api.telegram.org",
      "/api/webhooks", "/webhooks/", "lewisakura", "hyra.io", "roproxy", "newstargeted"
  });
}

bool is_benign_watermark_url(std::string_view lower_url)
{
  return contains_any(lower_url, {
      "wearedevs.net/obfuscator",
      "github.com/",
      "blast.hk/",
      "wikipedia.org/",
      "rfc-editor.org/",
      "crockford.com/"
  });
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

std::string decode_b64_or_hex(std::string_view tok, bool is_hex)
{
  if (is_hex) {
    if (tok.size() < 16 || (tok.size() % 2) != 0 || tok.size() > 4096) return {};
    std::string out;
    out.reserve(tok.size() / 2);
    for (std::size_t i = 0; i < tok.size(); i += 2) {
      int a = hex_val(tok[i]), b = hex_val(tok[i + 1]);
      if (a < 0 || b < 0) return {};
      unsigned char ch = static_cast<unsigned char>((a << 4) | b);
      if ((ch < 0x20 || ch > 0x7e) && ch != '\n' && ch != '\r' && ch != '\t') return {};
      out.push_back(static_cast<char>(ch));
    }
    return out;
  }

  if (tok.size() < 12 || tok.size() > 8192) return {};
  static const std::array<int, 256> kDec = []() {
    std::array<int, 256> t {};
    t.fill(-1);
    for (int c = 'A'; c <= 'Z'; ++c) t[static_cast<std::size_t>(c)] = c - 'A';
    for (int c = 'a'; c <= 'z'; ++c) t[static_cast<std::size_t>(c)] = 26 + (c - 'a');
    for (int c = '0'; c <= '9'; ++c) t[static_cast<std::size_t>(c)] = 52 + (c - '0');
    t['+'] = t['-'] = 62;
    t['/'] = t['_'] = 63;
    return t;
  }();
  std::string out;
  int val = 0, valb = -8;
  for (char raw_c : tok) {
    unsigned char c = static_cast<unsigned char>(raw_c);
    if (c == '=') break;
    int d = kDec[c];
    if (d == -1) return {};
    val = (val << 6) + d;
    valb += 6;
    if (valb >= 0) {
      unsigned char ch = static_cast<unsigned char>((val >> valb) & 0xff);
      if ((ch < 0x20 || ch > 0x7e) && ch != '\n' && ch != '\r' && ch != '\t') return {};
      out.push_back(static_cast<char>(ch));
      valb -= 8;
    }
  }
  return out.size() >= 6 ? out : std::string {};
}

std::string decode_byte_list(std::string_view body, bool* all_printable_out)
{
  std::string out;
  bool printable = true;
  std::size_t pos = 0;
  while (pos < body.size()) {
    std::size_t comma = body.find(',', pos);
    std::string_view item = (comma == std::string_view::npos) ? body.substr(pos) : body.substr(pos, comma - pos);
    while (!item.empty() && std::isspace(static_cast<unsigned char>(item.front()))) item.remove_prefix(1);
    if (item.empty() || item.size() > 24) return {};
    char buf[25] {};
    std::memcpy(buf, item.data(), item.size());
    char* end = nullptr;
    long long v = std::strtoll(buf, &end, 0);
    if (end == buf || v < 0 || v > 255) return {};
    while (*end && std::isspace(static_cast<unsigned char>(*end))) ++end;
    if (*end != '\0') return {};
    if ((v < 0x20 || v > 0x7e) && v != '\n' && v != '\r' && v != '\t') printable = false;
    out.push_back(static_cast<char>(static_cast<unsigned char>(v)));
    if (comma == std::string_view::npos) break;
    pos = comma + 1;
  }
  if (all_printable_out) *all_printable_out = printable;
  if (out.size() < 4 || (!printable && out.size() < 16)) return {};
  return out;
}

void try_xor_bruteforce(std::string_view blob, std::vector<std::string>& out, std::unordered_set<std::string>& seen)
{
  if (blob.size() < 16 || blob.size() > 2048) return;
  for (int key = 1; key <= 255; ++key) {
    std::string cand;
    cand.reserve(blob.size());
    bool ok = true;
    for (char raw_c : blob) {
      unsigned char d = static_cast<unsigned char>(static_cast<unsigned char>(raw_c) ^ key);
      if ((d < 0x20 || d > 0x7e) && d != '\n' && d != '\r' && d != '\t') {
        ok = false;
        break;
      }
      cand.push_back(static_cast<char>(d));
    }
    if (ok && is_high_signal_deobf(to_lower(cand)) && seen.insert(cand).second) {
      out.push_back(std::move(cand));
    }
  }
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
            std::uint32_t skip = 0;
            read_uleb(pos, skip);
            read_uleb(pos, skip);
            read_uleb(pos, skip);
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
                std::uint32_t skip = 0;
                if (!read_uleb(pos, skip) || !read_uleb(pos, skip) || !read_uleb(pos, skip) || !read_uleb(pos, skip)) break;
              }
            }
          }
        }
        pos = pend;
      }
    }
  }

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

void deobfuscate_layers(std::string_view input, std::vector<std::string>& layers, std::unordered_set<std::string>& seen)
{
  auto add_layer = [&](std::string s) {
    if (s.size() >= 6 && seen.insert(s).second) layers.push_back(std::move(s));
  };

  auto run_pass = [&](std::string_view src) {
    std::string unesc = unescape_lua(src);
    if (unesc != src) add_layer(unesc);

    std::string folded = fold_concats(unesc);
    if (folded != unesc) {
      folded = unescape_lua(folded);
      add_layer(folded);
    }

    for (std::size_t i = 0; i < folded.size() && layers.size() < 256; ++i) {
      if (folded[i] == '(' || folded[i] == '{') {
        std::size_t j = folded.find(folded[i] == '(' ? ')' : '}', i + 1);
        if (j != std::string::npos && j - i > 6 && j - i < 16384) {
          std::string_view inner = std::string_view(folded).substr(i + 1, j - i - 1);
          if (inner.find(',') != std::string_view::npos) {
            bool printable = true;
            std::string dec = decode_byte_list(inner, &printable);
            if (!dec.empty()) {
              if (dec.size() >= 16) try_xor_bruteforce(dec, layers, seen);
              if (printable) add_layer(std::move(dec));
            }
          }
        }
      }
    }

    std::string low = to_lower(folded);
    for (std::size_t p = low.find("table.concat"); p != std::string::npos && layers.size() < 256; p = low.find("table.concat", p + 12)) {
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

    for (std::size_t i = 0; i < folded.size() && layers.size() < 256; ++i) {
      if (folded[i] == '"' || folded[i] == '\'') {
        char q = folded[i];
        std::string lit;
        std::size_t j = i + 1;
        while (j < folded.size() && folded[j] != q && lit.size() < 8192) {
          if (folded[j] == '\\' && j + 1 < folded.size()) {
            lit.push_back(folded[j + 1]);
            j += 2;
          } else {
            lit.push_back(folded[j++]);
          }
        }
        if (j < folded.size() && folded[j] == q && lit.size() >= 12) {
          if (auto b64 = decode_b64_or_hex(lit, false); !b64.empty()) add_layer(std::move(b64));
          if (auto hx = decode_b64_or_hex(lit, true); !hx.empty()) add_layer(std::move(hx));
          std::string rev(lit.rbegin(), lit.rend());
          if (is_high_signal_deobf(to_lower(rev))) add_layer(std::move(rev));
          try_xor_bruteforce(lit, layers, seen);
        }
        i = j;
      }
    }
  };

  run_pass(input);
  std::size_t first_n = layers.size();
  for (std::size_t i = 0; i < first_n; ++i) {
    std::string copy = layers[i];
    run_pass(copy);
  }
}

} // namespace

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
    extract_luajit_bytecode_strings(bytes, scan_len, layers, seen_layers);
    for (const auto& s : layers) {
      combined_text += s;
      combined_text.push_back('\n');
    }
  } else {
    combined_text.assign(data, scan_len);
  }
  deobfuscate_layers(combined_text, layers, seen_layers);

  std::unordered_set<std::string> seen_urls;
  auto collect_ep = [&](std::string_view txt, std::string_view layer_tag) {
    for (auto& ep : extract_endpoints(txt, layer_tag)) {
      if (is_benign_watermark_url(to_lower(ep.url))) continue;
      if (seen_urls.insert(ep.url).second) res.endpoints.push_back(std::move(ep));
    }
  };
  collect_ep(res.is_bytecode ? combined_text : std::string_view(data, scan_len), res.is_bytecode ? "bytecode" : "plaintext");
  for (const auto& l : layers) collect_ep(l, "deobfuscated");

  bool has_untrusted_webhook = false;
  for (const auto& ep : res.endpoints) {
    if (ep.kind == endpoint_kind::discord_webhook || ep.kind == endpoint_kind::telegram_bot_api) {
      if (is_url_trusted(ep.url)) continue;
      has_untrusted_webhook = true;
      if (capture_webhooks()) record_captured_webhook(ep, label, false);
    }
  }

  if (has_untrusted_webhook) {
    res.suspicious = true;
    res.reason = "contains a webhook URL";
    g_flagged_count.fetch_add(1, std::memory_order_relaxed);
  }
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
          log_warn("Flagged %s (sha256=%s, reason=%s)",
              p.c_str(), res.sha256_hex.c_str(), res.reason.c_str());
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

void dg_standalone::core::record_captured_webhook(const extracted_endpoint& ep, std::string_view context, bool blocked)
{
  if (ep.kind != endpoint_kind::discord_webhook && ep.kind != endpoint_kind::telegram_bot_api) return;
  if (ep.url.empty()) return;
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
  const char* action_str = blocked ? "BLOCKED" : "CAPTURED";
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

  show_toast(true, blocked ? "DialogGuard: Blocked webhook upload!" : "DialogGuard: Webhook URL captured!");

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
