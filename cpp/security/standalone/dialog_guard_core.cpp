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

std::vector<dg_standalone::extracted_endpoint> extract_endpoints_impl(
    std::string_view raw_text, std::string_view layer, int depth);

bool decode_base64_token(std::string_view tok, std::string& out)
{
  auto b64_val = [](unsigned char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
  };
  out.clear();
  if (tok.size() < 24) return false;
  out.reserve((tok.size() * 3) / 4);
  std::uint32_t acc = 0;
  int bits = 0;
  for (unsigned char ch : tok) {
    if (ch == '=') break;
    int v = b64_val(ch);
    if (v < 0) return false;
    acc = (acc << 6) | static_cast<std::uint32_t>(v);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<char>((acc >> bits) & 0xFFu));
    }
  }
  return out.size() >= 18;
}

bool mostly_printable_ascii(std::string_view s)
{
  if (s.empty()) return false;
  std::size_t ok = 0;
  for (unsigned char c : s) {
    if ((c >= 0x20 && c <= 0x7e) || c == '\t' || c == '\r' || c == '\n') ++ok;
  }
  return ok * 10 >= s.size() * 8;
}

void push_endpoints_unique(
    std::vector<dg_standalone::extracted_endpoint>& dst,
    std::unordered_set<std::string>& seen,
    std::vector<dg_standalone::extracted_endpoint>&& found)
{
  for (auto& ep : found) {
    if (ep.kind != dg_standalone::endpoint_kind::generic_http && seen.insert(ep.url).second) {
      dst.push_back(std::move(ep));
    }
  }
}

void crack_byte_blob_endpoints(
    const std::vector<std::uint8_t>& blob,
    std::string_view layer,
    int depth,
    std::vector<dg_standalone::extracted_endpoint>& eps,
    std::unordered_set<std::string>& seen,
    bool skip_direct = false)
{
  if (blob.size() < 16 || depth >= 2) return;
  const std::size_t initial_count = eps.size();

  // Direct printable pass
  if (!skip_direct) {
    std::string direct;
    direct.reserve(blob.size());
    std::size_t printable = 0;
    for (std::uint8_t b : blob) {
      if ((b >= 0x20 && b <= 0x7e) || b == '\t' || b == '\r' || b == '\n') {
        direct.push_back(static_cast<char>(b));
        ++printable;
      } else {
        direct.push_back(' ');
      }
    }
    if (printable * 10 >= blob.size() * 7) {
      push_endpoints_unique(eps, seen, extract_endpoints_impl(direct, layer, depth + 1));
      if (eps.size() > initial_count) return;
    }
  }

  auto try_decoded_window = [&](std::size_t hit_pos, const auto& decode_byte_fn) {
    std::size_t win_start = (blob.size() <= 16384 || hit_pos < 128) ? 0 : (hit_pos - 128);
    std::size_t win_end = (blob.size() <= 16384) ? blob.size() : std::min(blob.size(), hit_pos + 640);
    std::string decoded;
    decoded.reserve(win_end - win_start);
    for (std::size_t idx = win_start; idx < win_end; ++idx) {
      std::uint8_t ch = decode_byte_fn(idx);
      decoded.push_back((ch >= 0x20 && ch <= 0x7e) ? static_cast<char>(ch) : ' ');
    }
    push_endpoints_unique(eps, seen, extract_endpoints_impl(decoded, layer, depth + 1));
  };

  // Single-byte XOR, additive Caesar, and rolling XOR (+/- idx)
  static constexpr const char* kSingleCribs[] = {
    "https://", "http://", "discord.com", "discordapp.com",
    "/api/webhooks/", "/webhooks/", "api.telegram.org", "lewisakura"
  };
  for (const char* crib : kSingleCribs) {
    std::size_t clen = std::strlen(crib);
    if (blob.size() < clen) continue;
    for (std::size_t i = 0; i + clen <= blob.size(); ++i) {
      // 1) Constant XOR key
      std::uint8_t xk = static_cast<std::uint8_t>(blob[i] ^ static_cast<std::uint8_t>(crib[0]));
      bool xor_ok = true;
      for (std::size_t j = 1; j < clen; ++j) {
        std::uint8_t dec = static_cast<std::uint8_t>(blob[i + j] ^ xk);
        if (static_cast<char>(std::tolower(dec)) != crib[j]) { xor_ok = false; break; }
      }
      if (xor_ok) {
        try_decoded_window(i, [&](std::size_t idx) -> std::uint8_t {
          return static_cast<std::uint8_t>(blob[idx] ^ xk);
        });
        if (eps.size() > initial_count) return;
      }

      // 2) Constant Caesar offset
      std::uint8_t ck = static_cast<std::uint8_t>(blob[i] - static_cast<std::uint8_t>(crib[0]));
      if (ck != 0) {
        bool cae_ok = true;
        for (std::size_t j = 1; j < clen; ++j) {
          std::uint8_t dec = static_cast<std::uint8_t>(blob[i + j] - ck);
          if (static_cast<char>(std::tolower(dec)) != crib[j]) { cae_ok = false; break; }
        }
        if (cae_ok) {
          try_decoded_window(i, [&](std::size_t idx) -> std::uint8_t {
            return static_cast<std::uint8_t>(blob[idx] - ck);
          });
          if (eps.size() > initial_count) return;
        }
      }

      // 3) Rolling XOR (+idx / -idx)
      bool rplus_ok = true, rminus_ok = true;
      for (std::size_t j = 1; j < clen; ++j) {
        std::uint8_t dec_p = static_cast<std::uint8_t>(blob[i + j] ^ static_cast<std::uint8_t>((xk + j) & 0xFFu));
        std::uint8_t dec_m = static_cast<std::uint8_t>(blob[i + j] ^ static_cast<std::uint8_t>((xk - j) & 0xFFu));
        if (static_cast<char>(std::tolower(dec_p)) != crib[j]) rplus_ok = false;
        if (static_cast<char>(std::tolower(dec_m)) != crib[j]) rminus_ok = false;
        if (!rplus_ok && !rminus_ok) break;
      }
      if (rplus_ok) {
        try_decoded_window(i, [&](std::size_t idx) -> std::uint8_t {
          std::ptrdiff_t rel = static_cast<std::ptrdiff_t>(idx) - static_cast<std::ptrdiff_t>(i);
          std::uint8_t key = static_cast<std::uint8_t>((static_cast<std::ptrdiff_t>(xk) + rel) & 0xFF);
          return static_cast<std::uint8_t>(blob[idx] ^ key);
        });
        if (eps.size() > initial_count) return;
      }
      if (rminus_ok) {
        try_decoded_window(i, [&](std::size_t idx) -> std::uint8_t {
          std::ptrdiff_t rel = static_cast<std::ptrdiff_t>(idx) - static_cast<std::ptrdiff_t>(i);
          std::uint8_t key = static_cast<std::uint8_t>((static_cast<std::ptrdiff_t>(xk) - rel) & 0xFF);
          return static_cast<std::uint8_t>(blob[idx] ^ key);
        });
        if (eps.size() > initial_count) return;
      }
    }
  }

  // Repeating multi-byte XOR key (period 2..32)
  static constexpr const char* kMultiCribs[] = {
    "discord.com/api/webhooks",
    "discordapp.com/api/webhooks",
    "api.telegram.org/bot",
    "https://discord.com/",
    "https://discordapp.com/"
  };
  for (const char* crib : kMultiCribs) {
    std::size_t clen = std::strlen(crib);
    if (blob.size() < clen) continue;
    std::array<std::uint8_t, 32> ks {};
    for (std::size_t i = 0; i + clen <= blob.size(); ++i) {
      for (std::size_t j = 0; j < clen; ++j) {
        ks[j] = static_cast<std::uint8_t>(blob[i + j] ^ static_cast<std::uint8_t>(crib[j]));
      }
      std::size_t max_p = std::min<std::size_t>(20, clen - 4);
      for (std::size_t p = 2; p <= max_p; ++p) {
        bool periodic = true;
        for (std::size_t j = p; j < clen; ++j) {
          if (ks[j] != ks[j % p]) { periodic = false; break; }
        }
        if (periodic) {
          try_decoded_window(i, [&](std::size_t idx) -> std::uint8_t {
            std::ptrdiff_t rel = static_cast<std::ptrdiff_t>(idx) - static_cast<std::ptrdiff_t>(i);
            std::ptrdiff_t ip = static_cast<std::ptrdiff_t>(p);
            std::size_t kidx = static_cast<std::size_t>(((rel % ip) + ip) % ip);
            return static_cast<std::uint8_t>(blob[idx] ^ ks[kidx]);
          });
          if (eps.size() > initial_count) return;
        }
      }
    }
  }
}

void deobfuscate_and_scan_endpoints(
    std::string_view raw_text,
    std::string_view base_layer,
    std::vector<dg_standalone::extracted_endpoint>& eps,
    std::unordered_set<std::string>& seen)
{
  std::string deobf_layer = std::string(base_layer) + "_deobf";
  std::size_t scan_len = std::min<std::size_t>(raw_text.size(), kMaxStaticScanBytes);
  std::string_view text = raw_text.substr(0, scan_len);

  std::vector<std::vector<std::uint8_t>> byte_blobs;
  auto push_blob = [&](std::vector<std::uint8_t>&& b) {
    if (b.size() >= 16 && byte_blobs.size() < 256) {
      byte_blobs.push_back(std::move(b));
    }
  };

  // Pass A: Unescape Lua \ddd, \xHH, \/, \u00XX, %XX and collect raw escaped byte blobs
  bool has_escapes = (text.find("\\x") != std::string_view::npos || text.find("\\X") != std::string_view::npos);
  if (!has_escapes) {
    for (std::size_t p = text.find('\\'); p != std::string_view::npos; p = text.find('\\', p + 1)) {
      if (p + 1 < text.size() && text[p + 1] >= '0' && text[p + 1] <= '9') { has_escapes = true; break; }
    }
  }

  std::string unescaped;
  if (has_escapes || text.find("\\/") != std::string_view::npos || text.find("\\u00") != std::string_view::npos) {
    unescaped.reserve(text.size());
    std::vector<std::uint8_t> cur_run;
    std::size_t esc_in_run = 0;
    auto flush_run = [&]() {
      if (esc_in_run >= 8 && cur_run.size() >= 16) {
        push_blob(std::move(cur_run));
      }
      cur_run.clear();
      esc_in_run = 0;
    };

    for (std::size_t i = 0; i < text.size(); ++i) {
      char c = text[i];
      if (c == '\\' && i + 1 < text.size()) {
        char nx = text[i + 1];
        if ((nx == 'x' || nx == 'X') && i + 3 < text.size()) {
          int h1 = hex_val(text[i + 2]), h2 = hex_val(text[i + 3]);
          if (h1 >= 0 && h2 >= 0) {
            std::uint8_t val = static_cast<std::uint8_t>((h1 << 4) | h2);
            cur_run.push_back(val);
            ++esc_in_run;
            unescaped.push_back((val >= 0x20 && val <= 0x7e) ? static_cast<char>(val) : ' ');
            i += 3;
            continue;
          }
        } else if (nx >= '0' && nx <= '9') {
          unsigned int val = 0;
          std::size_t d = 0;
          while (d < 3 && i + 1 + d < text.size() && text[i + 1 + d] >= '0' && text[i + 1 + d] <= '9') {
            unsigned int next_val = val * 10u + static_cast<unsigned int>(text[i + 1 + d] - '0');
            if (next_val > 255u) break;
            val = next_val;
            ++d;
          }
          if (d > 0) {
            std::uint8_t b = static_cast<std::uint8_t>(val);
            cur_run.push_back(b);
            ++esc_in_run;
            unescaped.push_back((b >= 0x20 && b <= 0x7e) ? static_cast<char>(b) : ' ');
            i += d;
            continue;
          }
        } else if (nx == '/') {
          cur_run.push_back('/');
          unescaped.push_back('/');
          ++i;
          continue;
        } else if ((nx == 'u' || nx == 'U') && i + 5 < text.size() && text[i + 2] == '0' && text[i + 3] == '0') {
          int h1 = hex_val(text[i + 4]), h2 = hex_val(text[i + 5]);
          if (h1 >= 0 && h2 >= 0) {
            std::uint8_t val = static_cast<std::uint8_t>((h1 << 4) | h2);
            cur_run.push_back(val);
            ++esc_in_run;
            unescaped.push_back((val >= 0x20 && val <= 0x7e) ? static_cast<char>(val) : ' ');
            i += 5;
            continue;
          }
        } else if (nx == '"' || nx == '\'' || nx == '\\') {
          flush_run();
          unescaped.push_back(nx);
          ++i;
          continue;
        }
      }
      if (c == '"' || c == '\'' || c == '\n' || c == '\r') {
        flush_run();
      } else if (esc_in_run > 0 || (static_cast<unsigned char>(c) >= 0x20 && static_cast<unsigned char>(c) <= 0x7e)) {
        if (cur_run.size() < 65536) cur_run.push_back(static_cast<std::uint8_t>(c));
      }
      unescaped.push_back(c);
    }
    flush_run();

    if (!unescaped.empty()) {
      push_endpoints_unique(eps, seen, extract_endpoints_impl(unescaped, deobf_layer, 1));
    }
  }

  std::string_view active_text = unescaped.empty() ? text : std::string_view(unescaped);

  // Pass B: Collapse split string literals ("https://" .. "discord.com" or {"https://", "discord.com"})
  if (active_text.find("..") != std::string_view::npos || active_text.find("\",") != std::string_view::npos
      || active_text.find("',") != std::string_view::npos) {
    std::string collapsed;
    collapsed.reserve(active_text.size());
    for (std::size_t i = 0; i < active_text.size(); ++i) {
      char c = active_text[i];
      if (c == '"' || c == '\'') {
        std::size_t j = i + 1;
        while (j < active_text.size() && std::isspace(static_cast<unsigned char>(active_text[j]))) ++j;
        if (j + 1 < active_text.size() && active_text[j] == '.' && active_text[j + 1] == '.') {
          j += 2;
        } else if (j < active_text.size() && active_text[j] == ',') {
          ++j;
        } else {
          collapsed.push_back(c);
          continue;
        }
        while (j < active_text.size() && std::isspace(static_cast<unsigned char>(active_text[j]))) ++j;
        if (j < active_text.size() && (active_text[j] == '"' || active_text[j] == '\'')) {
          i = j;
          continue;
        }
      }
      collapsed.push_back(c);
    }
    if (collapsed.size() != active_text.size()) {
      push_endpoints_unique(eps, seen, extract_endpoints_impl(collapsed, deobf_layer, 1));
    }
  }

  // Pass C: Numeric byte arrays ({104,116,...} / string.char(104, 116, ...))
  {
    std::vector<std::uint8_t> nums;
    std::size_t i = 0;
    while (i < text.size()) {
      unsigned char uc = static_cast<unsigned char>(text[i]);
      if (std::isdigit(uc)) {
        std::size_t start = i;
        std::uint64_t val = 0;
        bool is_hex = false;
        if (text[i] == '0' && i + 2 < text.size() && (text[i + 1] == 'x' || text[i + 1] == 'X')
            && hex_val(text[i + 2]) >= 0) {
          is_hex = true;
          i += 2;
          while (i < text.size() && hex_val(text[i]) >= 0) {
            val = (val << 4) | static_cast<unsigned int>(hex_val(text[i]));
            if (val > 0xFFFFu) break;
            ++i;
          }
        } else {
          while (i < text.size() && std::isdigit(static_cast<unsigned char>(text[i]))) {
            val = val * 10u + static_cast<unsigned int>(text[i] - '0');
            if (val > 0xFFFFu) break;
            ++i;
          }
        }
        // Must look like an integer list element (comma/whitespace/brace/paren around)
        bool left_ok = (start == 0) || !std::isalnum(static_cast<unsigned char>(text[start - 1]));
        bool right_ok = (i == text.size()) || (!std::isalnum(static_cast<unsigned char>(text[i])) && text[i] != '.');
        (void)is_hex;
        if (left_ok && right_ok && val <= 255u) {
          std::size_t sep = i;
          while (sep < text.size() && std::isspace(static_cast<unsigned char>(text[sep]))) ++sep;
          if (sep < text.size() && text[sep] == ',') {
            if (nums.size() < 65536) nums.push_back(static_cast<std::uint8_t>(val));
            i = sep + 1;
            continue;
          }
          if (!nums.empty()) {
            if (nums.size() < 65536) nums.push_back(static_cast<std::uint8_t>(val));
            if (nums.size() >= 16) push_blob(std::move(nums));
            nums.clear();
            continue;
          }
        }
        if (nums.size() >= 16) push_blob(std::move(nums));
        nums.clear();
      } else {
        if (!std::isspace(uc) && !nums.empty()) {
          if (nums.size() >= 16) push_blob(std::move(nums));
          nums.clear();
        }
        ++i;
      }
    }
    if (nums.size() >= 16) push_blob(std::move(nums));
  }

  // Pass D: Run crib-based XOR / Caesar / Rolling-XOR cracker across all candidate byte blobs
  for (const auto& blob : byte_blobs) {
    crack_byte_blob_endpoints(blob, deobf_layer, 1, eps, seen);
  }

  // Pass E: Reversed URL / domain check (string.reverse obfuscation)
  {
    std::string lower_act = to_lower(active_text);
    for (const char* rev_marker : { "drocsid", "skewhbow", "margelet", "//:sptth", "//:ptth", "arukasiwel" }) {
      std::size_t mlen = std::strlen(rev_marker);
      for (std::size_t p = lower_act.find(rev_marker); p != std::string::npos; p = lower_act.find(rev_marker, p + mlen)) {
        std::size_t ws = (p > 256) ? (p - 256) : 0;
        std::size_t we = std::min(active_text.size(), p + 256);
        std::string rev(active_text.substr(ws, we - ws));
        std::reverse(rev.begin(), rev.end());
        push_endpoints_unique(eps, seen, extract_endpoints_impl(rev, deobf_layer, 1));
      }
    }
  }

  // Pass F: Base64 payload tokens (e.g. aHR0cHM6Ly9kaXNjb3Jk...)
  {
    auto is_b64_ch = [](unsigned char c) {
      return std::isalnum(c) || c == '+' || c == '/' || c == '=' || c == '_' || c == '-';
    };
    std::size_t decoded_budget = 128;
    std::string b64_out;
    for (std::size_t i = 0; i < active_text.size() && decoded_budget > 0; ) {
      if (!is_b64_ch(static_cast<unsigned char>(active_text[i]))) { ++i; continue; }
      std::size_t j = i;
      while (j < active_text.size() && is_b64_ch(static_cast<unsigned char>(active_text[j]))) ++j;
      std::size_t tlen = j - i;
      if (tlen >= 28 && tlen <= 32768) {
        std::string_view tok = active_text.substr(i, tlen);
        bool has_prefix_hint = contains_any(tok, {
            "aHR0c", "ZGlzY29y", "RGlzY29y", "YXBpLnRlb", "L2FwaS93", "d2ViaG9v", "bGV3aXNha3Vy"
        });
        if (has_prefix_hint || tlen >= 40) {
          --decoded_budget;
          if (decode_base64_token(tok, b64_out) && (mostly_printable_ascii(b64_out)
              || (b64_out.size() >= 3 && b64_out[0] == 0x1B && b64_out[1] == 'L' && b64_out[2] == 'J'))) {
            push_endpoints_unique(eps, seen, extract_endpoints_impl(b64_out, deobf_layer, 1));
          }
        }
      }
      i = j;
    }
  }

  // Pass G: Raw binary / compiled LuaJIT bytecode XOR/Caesar fallback (catches XOR-encrypted strings inside .luac)
  if (eps.empty() && text.size() >= 16) {
    std::size_t raw_cap = std::min<std::size_t>(text.size(), 262144);
    std::vector<std::uint8_t> raw_blob(
        reinterpret_cast<const std::uint8_t*>(text.data()),
        reinterpret_cast<const std::uint8_t*>(text.data()) + raw_cap);
    crack_byte_blob_endpoints(raw_blob, deobf_layer, 1, eps, seen, true);
  }
}

std::vector<dg_standalone::extracted_endpoint> extract_endpoints_impl(
    std::string_view raw_text, std::string_view layer, int depth)
{
  using dg_standalone::endpoint_kind;
  using dg_standalone::extracted_endpoint;
  std::vector<extracted_endpoint> eps;
  std::unordered_set<std::string> seen;
  std::string norm_buf;
  std::string_view text = raw_text;
  if (raw_text.find("\\/") != std::string_view::npos || raw_text.find('%') != std::string_view::npos
      || raw_text.find("\\u00") != std::string_view::npos || raw_text.find("\\U00") != std::string_view::npos) {
    norm_buf = normalize_url_escapes(raw_text.substr(0, std::min<std::size_t>(raw_text.size(), kMaxStaticScanBytes)));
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

  if (depth == 0 && eps.empty() && raw_text.size() >= 20) {
    deobfuscate_and_scan_endpoints(raw_text, layer, eps, seen);
  }
  return eps;
}

std::vector<dg_standalone::extracted_endpoint> dg_standalone::core::extract_endpoints(std::string_view raw_text, std::string_view layer)
{
  return extract_endpoints_impl(raw_text, layer, 0);
}

std::vector<dg_standalone::extracted_endpoint> dg_standalone::core::extract_endpoints_from_bytes(
    const std::uint8_t* data, std::size_t len, std::string_view layer)
{
  std::vector<extracted_endpoint> eps;
  if (!data || len < 16) return eps;
  std::size_t cap = std::min<std::size_t>(len, 65536);
  std::vector<std::uint8_t> blob(data, data + cap);
  std::unordered_set<std::string> seen;
  crack_byte_blob_endpoints(blob, layer, 0, eps, seen);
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
