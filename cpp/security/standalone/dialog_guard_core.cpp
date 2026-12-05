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
                            "\\\"fields\\\"", "\\\"title\\\"", "\\\"description\\\"" }))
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
  if (sv.size() < 12) return false;
  return fast_ci_contains(sv, "http")
      || fast_ci_contains(sv, "discord")
      || fast_ci_contains(sv, "telegram")
      || fast_ci_contains(sv, "/api/")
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

// ------ RFC 7541 HPACK & HTTP/2 Frame Decoder ------

namespace {

struct hpack_huff_sym {
  std::uint32_t code;
  std::uint8_t bits;
};

constexpr hpack_huff_sym kHpackHuffSyms[257] = {
    {0x1ff8, 13},     {0x7fffd8, 23},   {0xfffffe2, 28},  {0xfffffe3, 28},
    {0xfffffe4, 28},  {0xfffffe5, 28},  {0xfffffe6, 28},  {0xfffffe7, 28},
    {0xfffffe8, 28},  {0xffffea, 24},   {0x3ffffffc, 30}, {0xfffffe9, 28},
    {0xfffffea, 28},  {0x3ffffffd, 30}, {0xfffffeb, 28},  {0xfffffec, 28},
    {0xfffffed, 28},  {0xfffffee, 28},  {0xfffffef, 28},  {0xffffff0, 28},
    {0xffffff1, 28},  {0xffffff2, 28},  {0x3ffffffe, 30}, {0xffffff3, 28},
    {0xffffff4, 28},  {0xffffff5, 28},  {0xffffff6, 28},  {0xffffff7, 28},
    {0xffffff8, 28},  {0xffffff9, 28},  {0xffffffa, 28},  {0xffffffb, 28},
    {0x14, 6},        {0x3f8, 10},      {0x3f9, 10},      {0xffa, 12},
    {0x1ff9, 13},     {0x15, 6},        {0xf8, 8},        {0x7fa, 11},
    {0x3fa, 10},      {0x3fb, 10},      {0xf9, 8},        {0x7fb, 11},
    {0xfa, 8},        {0x16, 6},        {0x17, 6},        {0x18, 6},
    {0x0, 5},         {0x1, 5},         {0x2, 5},         {0x19, 6},
    {0x1a, 6},        {0x1b, 6},        {0x1c, 6},        {0x1d, 6},
    {0x1e, 6},        {0x1f, 6},        {0x5c, 7},        {0xfb, 8},
    {0x7ffc, 15},     {0x20, 6},        {0xffb, 12},      {0x3fc, 10},
    {0x1ffa, 13},     {0x21, 6},        {0x5d, 7},        {0x5e, 7},
    {0x5f, 7},        {0x60, 7},        {0x61, 7},        {0x62, 7},
    {0x63, 7},        {0x64, 7},        {0x65, 7},        {0x66, 7},
    {0x67, 7},        {0x68, 7},        {0x69, 7},        {0x6a, 7},
    {0x6b, 7},        {0x6c, 7},        {0x6d, 7},        {0x6e, 7},
    {0x6f, 7},        {0x70, 7},        {0x71, 7},        {0x72, 7},
    {0xfc, 8},        {0x73, 7},        {0xfd, 8},        {0x1ffb, 13},
    {0x7fff0, 19},    {0x1ffc, 13},     {0x3ffc, 14},     {0x22, 6},
    {0x7ffd, 15},     {0x3, 5},         {0x23, 6},        {0x4, 5},
    {0x24, 6},        {0x5, 5},         {0x25, 6},        {0x26, 6},
    {0x27, 6},        {0x6, 5},         {0x74, 7},        {0x75, 7},
    {0x28, 6},        {0x29, 6},        {0x2a, 6},        {0x7, 5},
    {0x2b, 6},        {0x76, 7},        {0x2c, 6},        {0x8, 5},
    {0x9, 5},         {0x2d, 6},        {0x77, 7},        {0x78, 7},
    {0x79, 7},        {0x7a, 7},        {0x7b, 7},        {0x7ffe, 15},
    {0x7fc, 11},      {0x3ffd, 14},     {0x1ffd, 13},     {0xffffffc, 28},
    {0xfffe6, 20},    {0x3fffd2, 22},   {0xfffe7, 20},    {0xfffe8, 20},
    {0x3fffd3, 22},   {0x3fffd4, 22},   {0x3fffd5, 22},   {0x7fffd9, 23},
    {0x3fffd6, 22},   {0x7fffda, 23},   {0x7fffdb, 23},   {0x7fffdc, 23},
    {0x7fffdd, 23},   {0x7fffde, 23},   {0xffffeb, 24},   {0x7fffdf, 23},
    {0xffffec, 24},   {0xffffed, 24},   {0x3fffd7, 22},   {0x7fffe0, 23},
    {0xffffee, 24},   {0x7fffe1, 23},   {0x7fffe2, 23},   {0x7fffe3, 23},
    {0x7fffe4, 23},   {0x1fffdc, 21},   {0x3fffd8, 22},   {0x7fffe5, 23},
    {0x3fffd9, 22},   {0x7fffe6, 23},   {0x7fffe7, 23},   {0xffffef, 24},
    {0x3fffda, 22},   {0x1fffdd, 21},   {0xfffe9, 20},    {0x3fffdb, 22},
    {0x3fffdc, 22},   {0x7fffe8, 23},   {0x7fffe9, 23},   {0x1fffde, 21},
    {0x7fffea, 23},   {0x3fffdd, 22},   {0x3fffde, 22},   {0xfffff0, 24},
    {0x1fffdf, 21},   {0x3fffdf, 22},   {0x7fffeb, 23},   {0x7fffec, 23},
    {0x1fffe0, 21},   {0x1fffe1, 21},   {0x3fffe0, 22},   {0x1fffe2, 21},
    {0x7fffed, 23},   {0x3fffe1, 22},   {0x7fffee, 23},   {0x7fffef, 23},
    {0xfffea, 20},    {0x3fffe2, 22},   {0x3fffe3, 22},   {0x3fffe4, 22},
    {0x7ffff0, 23},   {0x3fffe5, 22},   {0x3fffe6, 22},   {0x7ffff1, 23},
    {0x3ffffe0, 26},  {0x3ffffe1, 26},  {0xfffeb, 20},    {0x7fff1, 19},
    {0x3fffe7, 22},   {0x7ffff2, 23},   {0x3fffe8, 22},   {0x1ffffec, 25},
    {0x3ffffe2, 26},  {0x3ffffe3, 26},  {0x3ffffe4, 26},  {0x7ffffde, 27},
    {0x7ffffdf, 27},  {0x3ffffe5, 26},  {0xfffff1, 24},   {0x1ffffed, 25},
    {0x7fff2, 19},    {0x1fffe3, 21},   {0x3ffffe6, 26},  {0x7ffffe0, 27},
    {0x7ffffe1, 27},  {0x3ffffe7, 26},  {0x7ffffe2, 27},  {0xfffff2, 24},
    {0x1fffe4, 21},   {0x1fffe5, 21},   {0x3ffffe8, 26},  {0x3ffffe9, 26},
    {0xffffffd, 28},  {0x7ffffe3, 27},  {0x7ffffe4, 27},  {0x7ffffe5, 27},
    {0xfffec, 20},    {0xfffff3, 24},   {0xfffed, 20},    {0x1fffe6, 21},
    {0x3fffe9, 22},   {0x1fffe7, 21},   {0x1fffe8, 21},   {0x7ffff3, 23},
    {0x3fffea, 22},   {0x3fffeb, 22},   {0x1ffffee, 25},  {0x1ffffef, 25},
    {0xfffff4, 24},   {0xfffff5, 24},   {0x3ffffea, 26},  {0x7ffff4, 23},
    {0x3ffffeb, 26},  {0x7ffffe6, 27},  {0x3ffffec, 26},  {0x3ffffed, 26},
    {0x7ffffe7, 27},  {0x7ffffe8, 27},  {0x7ffffe9, 27},  {0x7ffffea, 27},
    {0x7ffffeb, 27},  {0xffffffe, 28},  {0x7ffffec, 27},  {0x7ffffed, 27},
    {0x7ffffee, 27},  {0x7ffffef, 27},  {0x7fffff0, 27},  {0x3ffffee, 26},
    {0x3fffffff, 30},
};

struct hpack_huff_node {
  std::int16_t child[2] { -1, -1 };
  std::int16_t sym { -1 };
};

const std::array<hpack_huff_node, 520>& get_hpack_huff_trie()
{
  static std::array<hpack_huff_node, 520> trie {};
  static std::once_flag once;
  std::call_once(once, [&]() {
    int next_free = 1;
    for (int s = 0; s < 257; ++s) {
      std::uint32_t code = kHpackHuffSyms[s].code;
      int bits = kHpackHuffSyms[s].bits;
      int cur = 0;
      for (int b = bits - 1; b >= 0; --b) {
        int bit = static_cast<int>((code >> b) & 1u);
        if (trie[cur].child[bit] < 0 && next_free < 520) {
          trie[cur].child[bit] = static_cast<std::int16_t>(next_free++);
        }
        cur = trie[cur].child[bit];
        if (cur < 0) break;
      }
      if (cur >= 0) trie[cur].sym = static_cast<std::int16_t>(s);
    }
  });
  return trie;
}

bool decode_hpack_huffman(const std::uint8_t* src, std::size_t len, std::string& out)
{
  out.clear();
  if (!src || len == 0) return true;
  if (len > 32768) return false;
  const auto& trie = get_hpack_huff_trie();
  int cur = 0;
  int depth_since_emit = 0;
  bool all_ones_since_emit = true;
  for (std::size_t i = 0; i < len; ++i) {
    std::uint8_t byte = src[i];
    for (int bit_pos = 7; bit_pos >= 0; --bit_pos) {
      int bit = (byte >> bit_pos) & 1;
      if (bit == 0) all_ones_since_emit = false;
      ++depth_since_emit;
      cur = trie[cur].child[bit];
      if (cur < 0) return false;
      if (trie[cur].sym >= 0) {
        if (trie[cur].sym == 256) return false; // EOS cannot appear inside stream
        out.push_back(static_cast<char>(trie[cur].sym));
        cur = 0;
        depth_since_emit = 0;
        all_ones_since_emit = true;
      }
    }
  }
  return cur == 0 || (depth_since_emit <= 7 && all_ones_since_emit);
}

std::pair<std::string_view, std::string_view> hpack_static_entry(std::size_t idx)
{
  static constexpr std::pair<std::string_view, std::string_view> kTable[61] = {
    { ":authority", "" }, { ":method", "GET" }, { ":method", "POST" },
    { ":path", "/" }, { ":path", "/index.html" }, { ":scheme", "http" },
    { ":scheme", "https" }, { ":status", "200" }, { ":status", "204" },
    { ":status", "206" }, { ":status", "304" }, { ":status", "400" },
    { ":status", "404" }, { ":status", "500" }, { "accept-charset", "" },
    { "accept-encoding", "gzip, deflate" }, { "accept-language", "" },
    { "accept-ranges", "" }, { "accept", "" }, { "access-control-allow-origin", "" },
    { "age", "" }, { "allow", "" }, { "authorization", "" },
    { "cache-control", "" }, { "content-disposition", "" }, { "content-encoding", "" },
    { "content-language", "" }, { "content-length", "" }, { "content-location", "" },
    { "content-range", "" }, { "content-type", "" }, { "cookie", "" },
    { "date", "" }, { "etag", "" }, { "expect", "" },
    { "expires", "" }, { "from", "" }, { "host", "" },
    { "if-match", "" }, { "if-modified-since", "" }, { "if-none-match", "" },
    { "if-range", "" }, { "if-unmodified-since", "" }, { "last-modified", "" },
    { "link", "" }, { "location", "" }, { "max-forwards", "" },
    { "proxy-authenticate", "" }, { "proxy-authorization", "" }, { "range", "" },
    { "referer", "" }, { "refresh", "" }, { "retry-after", "" },
    { "server", "" }, { "set-cookie", "" }, { "strict-transport-security", "" },
    { "transfer-encoding", "" }, { "user-agent", "" }, { "vary", "" },
    { "via", "" }, { "www-authenticate", "" }
  };
  if (idx >= 1 && idx <= 61) return kTable[idx - 1];
  return { {}, {} };
}

bool decode_hpack_int(const std::uint8_t*& p, const std::uint8_t* end, int prefix_bits, std::size_t& val)
{
  if (p >= end) return false;
  std::uint8_t mask = static_cast<std::uint8_t>((1u << prefix_bits) - 1u);
  val = static_cast<std::size_t>(*p++ & mask);
  if (val < mask) return true;
  std::size_t m = 0;
  while (p < end && m < 28) {
    std::uint8_t b = *p++;
    val += static_cast<std::size_t>(b & 0x7Fu) << m;
    if ((b & 0x80u) == 0) return true;
    m += 7;
  }
  return false;
}

bool decode_hpack_str(const std::uint8_t*& p, const std::uint8_t* end, std::string& out)
{
  if (p >= end) return false;
  bool huffman = (*p & 0x80u) != 0;
  std::size_t slen = 0;
  if (!decode_hpack_int(p, end, 7, slen)) return false;
  if (slen > static_cast<std::size_t>(end - p) || slen > 32768) return false;
  if (huffman) {
    if (!decode_hpack_huffman(p, slen, out)) return false;
  } else {
    out.assign(reinterpret_cast<const char*>(p), slen);
  }
  p += slen;
  return true;
}

bool decode_hpack_block(
    const std::uint8_t* p,
    const std::uint8_t* end,
    std::deque<std::pair<std::string, std::string>>& dyn_table,
    std::string& method_out,
    std::string& scheme_out,
    std::string& authority_out,
    std::string& path_out,
    std::string& headers_out)
{
  auto lookup_entry = [&](std::size_t idx, std::string& name, std::string& val) -> bool {
    if (idx == 0) return false;
    if (idx <= 61) {
      auto st = hpack_static_entry(idx);
      name.assign(st.first);
      val.assign(st.second);
      return true;
    }
    std::size_t dyn_idx = idx - 62;
    if (dyn_idx < dyn_table.size()) {
      name = dyn_table[dyn_idx].first;
      val = dyn_table[dyn_idx].second;
      return true;
    }
    return false;
  };
  auto record_hdr = [&](std::string_view name, std::string_view val) {
    if (name == ":method") {
      if (method_out.empty()) method_out.assign(val);
    } else if (name == ":scheme") {
      if (scheme_out.empty()) scheme_out.assign(val);
    } else if (name == ":authority") {
      if (authority_out.empty()) authority_out.assign(val);
    } else if (name == ":path") {
      if (path_out.empty()) path_out.assign(val);
    } else if (!name.empty()) {
      if (name == "host" && authority_out.empty()) authority_out.assign(val);
      if (headers_out.size() < 16384) {
        headers_out.append(name);
        headers_out.append(": ");
        headers_out.append(val);
        headers_out.push_back('\n');
      }
    }
  };

  while (p < end) {
    std::uint8_t b = *p;
    if ((b & 0x80u) != 0) {
      // Indexed Header Field
      std::size_t idx = 0;
      if (!decode_hpack_int(p, end, 7, idx)) return false;
      std::string n, v;
      if (lookup_entry(idx, n, v)) record_hdr(n, v);
    } else if ((b & 0xC0u) == 0x40u) {
      // Literal Header Field with Incremental Indexing
      std::size_t idx = 0;
      if (!decode_hpack_int(p, end, 6, idx)) return false;
      std::string n, v, dummy;
      if (idx > 0) {
        if (!lookup_entry(idx, n, dummy)) return false;
      } else {
        if (!decode_hpack_str(p, end, n)) return false;
      }
      if (!decode_hpack_str(p, end, v)) return false;
      record_hdr(n, v);
      if (dyn_table.size() >= 128) dyn_table.pop_back();
      dyn_table.emplace_front(std::move(n), std::move(v));
    } else if ((b & 0xE0u) == 0x20u) {
      // Dynamic Table Size Update
      std::size_t max_sz = 0;
      if (!decode_hpack_int(p, end, 5, max_sz)) return false;
      if (max_sz == 0) dyn_table.clear();
    } else {
      // Literal Header Field without Indexing (0000xxxx) or Never Indexed (0001xxxx)
      std::size_t idx = 0;
      if (!decode_hpack_int(p, end, 4, idx)) return false;
      std::string n, v, dummy;
      if (idx > 0) {
        if (!lookup_entry(idx, n, dummy)) return false;
      } else {
        if (!decode_hpack_str(p, end, n)) return false;
      }
      if (!decode_hpack_str(p, end, v)) return false;
      record_hdr(n, v);
    }
  }
  return true;
}

bool try_analyze_http2_payload(
    std::string_view payload,
    std::string_view fallback_host,
    bool is_tls,
    std::string_view layer,
    std::vector<dg_standalone::extracted_endpoint>& out)
{
  static constexpr std::string_view kH2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
  bool has_preface = (payload.size() >= kH2Preface.size()
      && payload.compare(0, kH2Preface.size(), kH2Preface) == 0);
  std::size_t pos = has_preface ? kH2Preface.size() : 0;
  if (pos + 9 > payload.size()) return has_preface;

  const auto* bytes = reinterpret_cast<const std::uint8_t*>(payload.data());
  if (!has_preface) {
    // Reject obvious ASCII HTTP/1.x / JSON before checking binary frame header
    unsigned char f0 = bytes[0];
    if (f0 != 0x00u) return false; // Frames > 65535 bytes are invalid with default max_frame_size=16384
    std::uint8_t ftype = bytes[3];
    if (ftype > 0x09u) return false;
    std::uint32_t flen = (static_cast<std::uint32_t>(bytes[0]) << 16)
        | (static_cast<std::uint32_t>(bytes[1]) << 8)
        | static_cast<std::uint32_t>(bytes[2]);
    if (flen > 32768u || pos + 9u + flen > payload.size()) return false;
  }

  std::deque<std::pair<std::string, std::string>> dyn_table;
  std::string method, scheme, authority, path, headers, body;
  std::string header_block;
  bool parsed_any_h2 = has_preface;

  while (pos + 9 <= payload.size()) {
    std::uint32_t flen = (static_cast<std::uint32_t>(bytes[pos]) << 16)
        | (static_cast<std::uint32_t>(bytes[pos + 1]) << 8)
        | static_cast<std::uint32_t>(bytes[pos + 2]);
    std::uint8_t ftype = bytes[pos + 3];
    std::uint8_t fflags = bytes[pos + 4];
    pos += 9;
    if (flen > 65536u || pos + flen > payload.size()) break;
    parsed_any_h2 = true;

    const std::uint8_t* fdata = bytes + pos;
    const std::uint8_t* fend = fdata + flen;
    pos += flen;

    if (ftype == 0x01u || ftype == 0x09u) {
      // HEADERS or CONTINUATION
      std::size_t pad_len = 0;
      if (ftype == 0x01u && (fflags & 0x08u) != 0) {
        if (fdata >= fend) continue;
        pad_len = *fdata++;
      }
      if (ftype == 0x01u && (fflags & 0x20u) != 0) {
        if (fend - fdata < 5) continue;
        fdata += 5; // skip exclusive + stream dependency + weight
      }
      if (pad_len > static_cast<std::size_t>(fend - fdata)) continue;
      fend -= pad_len;
      header_block.append(reinterpret_cast<const char*>(fdata), static_cast<std::size_t>(fend - fdata));
      if ((fflags & 0x04u) != 0) { // END_HEADERS
        decode_hpack_block(
            reinterpret_cast<const std::uint8_t*>(header_block.data()),
            reinterpret_cast<const std::uint8_t*>(header_block.data() + header_block.size()),
            dyn_table, method, scheme, authority, path, headers);
        header_block.clear();
      }
    } else if (ftype == 0x00u) {
      // DATA
      std::size_t pad_len = 0;
      if ((fflags & 0x08u) != 0) {
        if (fdata >= fend) continue;
        pad_len = *fdata++;
      }
      if (pad_len > static_cast<std::size_t>(fend - fdata)) continue;
      fend -= pad_len;
      if (body.size() < 32768) {
        std::size_t take = std::min<std::size_t>(static_cast<std::size_t>(fend - fdata), 32768 - body.size());
        body.append(reinterpret_cast<const char*>(fdata), take);
      }
    }
  }

  if (!header_block.empty()) {
    decode_hpack_block(
        reinterpret_cast<const std::uint8_t*>(header_block.data()),
        reinterpret_cast<const std::uint8_t*>(header_block.data() + header_block.size()),
        dyn_table, method, scheme, authority, path, headers);
  }
  if (!parsed_any_h2) return false;

  std::string full_url;
  std::string_view auth_sv = !authority.empty() ? std::string_view(authority) : fallback_host;
  std::string_view sch_sv = !scheme.empty() ? std::string_view(scheme) : std::string_view(is_tls ? "https" : "http");
  if (!auth_sv.empty()) {
    full_url = std::string(sch_sv) + "://" + std::string(auth_sv);
    if (!path.empty()) {
      if (path.front() != '/') full_url.push_back('/');
      full_url += path;
    }
  } else if (!path.empty()) {
    std::string low_p = to_lower(path);
    if (low_p.rfind("/api/webhooks/", 0) == 0) full_url = "https://discord.com" + path;
    else if (low_p.rfind("/bot", 0) == 0 && path.find(":AA") != std::string::npos) full_url = "https://api.telegram.org" + path;
  }

  std::string combined = headers;
  if (!body.empty()) {
    if (!combined.empty()) combined.push_back('\n');
    combined += body;
  }
  if (!full_url.empty() || !combined.empty()) {
    out = dg_standalone::core::analyze_http_request(full_url, method, combined, is_tls, layer);
  }
  return true;
}

} // namespace

std::vector<dg_standalone::extracted_endpoint> dg_standalone::core::analyze_http_payload(
    std::string_view payload, std::string_view fallback_host, bool is_tls, std::string_view layer)
{
  std::vector<extracted_endpoint> out;
  if (try_analyze_http2_payload(payload, fallback_host, is_tls, layer, out)) {
    return out;
  }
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

  for (auto& ep : analyze_http_request(full_url, method, body_or_headers, is_tls, layer)) {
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

  std::unordered_set<std::string> seen_urls;
  for (auto& ep : extract_endpoints(std::string_view(data, scan_len), res.is_bytecode ? "bytecode" : "plaintext")) {
    if (seen_urls.insert(ep.url).second) res.endpoints.push_back(std::move(ep));
  }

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
