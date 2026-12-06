#include "DialogGuard.h"

#include "rapidjson/document.h"
#include "rapidjson/error/en.h"
#include "rapidjson/istreamwrapper.h"
#include "rapidjson/ostreamwrapper.h"
#include "rapidjson/prettywriter.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <cctype>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <ctime>
#include <deque>
#include <fstream>
#include <mutex>
#include <openssl/sha.h>
#include <system_error>
#include <sys/stat.h>
#include <unordered_set>

#ifdef __ANDROID__
#include <android/log.h>
#include <jni.h>
#endif

namespace {

constexpr std::uint8_t kDialogStyleInput = 1;
constexpr std::uint8_t kDialogStylePassword = 3;
constexpr std::size_t kMaxStaticScanBytes = 1024 * 1024;

std::mutex g_state_mutex;
std::mutex g_config_io_mutex;
std::mutex g_init_mutex;
std::mutex g_log_mutex;

dg_standalone::guard_config g_config {};
struct {
  bool active { false };
  std::int16_t active_dialog_id { -1 };
  std::uint8_t style { 0 };
  std::string caption {};
  std::string text {};
} g_dialog {};

std::atomic<bool> g_samp_tracker_active { false };
std::atomic<bool> g_paused_after_startup_scan { false };
std::atomic<std::uint64_t> g_blocked_count { 0 };
std::atomic<std::uint64_t> g_redacted_count { 0 };
std::atomic<std::uint64_t> g_scanned_count { 0 };
std::atomic<std::uint64_t> g_flagged_count { 0 };
std::atomic<std::uint64_t> g_script_url_count { 0 };

std::string g_aml_data_path, g_aml_data_root_path, g_aml_config_path;
void (*g_alert_callback)(bool, const char*) = nullptr;
void (*g_samp_chat_message_cb)(std::string_view, std::uint32_t) = nullptr;

std::vector<std::filesystem::path> g_storage_roots;
std::filesystem::path g_config_path, g_log_path, g_compat_profile_path;
std::ofstream g_log_file;
std::string g_last_script_url;
std::unordered_set<std::string> g_seen_script_urls;
std::deque<std::string> g_pending_unloads;
std::unordered_set<std::string> g_queued_unloads;
std::size_t g_unloads_in_flight { 0 };
bool g_initialized = false;

constexpr unsigned char lowercase_ascii(unsigned char value) noexcept
{
  return value >= 'A' && value <= 'Z' ? static_cast<unsigned char>(value + ('a' - 'A')) : value;
}

bool ascii_case_insensitive_equal(std::string_view left, std::string_view right) noexcept
{
  if (left.size() != right.size()) return false;
  for (std::size_t i = 0; i < left.size(); ++i) {
    if (lowercase_ascii(static_cast<unsigned char>(left[i]))
        != lowercase_ascii(static_cast<unsigned char>(right[i]))) return false;
  }
  return true;
}

bool starts_with_ascii_case_insensitive(std::string_view text, std::string_view prefix) noexcept
{
  return text.size() >= prefix.size() && ascii_case_insensitive_equal(text.substr(0, prefix.size()), prefix);
}

bool matches_ascii_case_insensitive_at(std::string_view text, std::size_t pos, std::string_view pattern) noexcept
{
  if (pos > text.size() || pattern.size() > text.size() - pos) return false;
  for (std::size_t i = 0; i < pattern.size(); ++i) {
    if (lowercase_ascii(static_cast<unsigned char>(text[pos + i]))
        != lowercase_ascii(static_cast<unsigned char>(pattern[i]))) return false;
  }
  return true;
}

std::size_t find_url_scheme(std::string_view text, std::size_t start, std::size_t& scheme_length)
{
  static constexpr std::string_view https_scheme = "https://";
  static constexpr std::string_view http_scheme = "http://";
  for (std::size_t pos = start; pos < text.size(); ++pos) {
    if (lowercase_ascii(static_cast<unsigned char>(text[pos])) != 'h') continue;
    const std::string_view candidate = text.substr(pos);
    if (starts_with_ascii_case_insensitive(candidate, https_scheme)) {
      scheme_length = https_scheme.size();
      return pos;
    }
    if (starts_with_ascii_case_insensitive(candidate, http_scheme)) {
      scheme_length = http_scheme.size();
      return pos;
    }
  }
  scheme_length = 0;
  return std::string_view::npos;
}

std::string to_lower(std::string_view text)
{
  std::string result;
  result.reserve(text.size());
  for (unsigned char value : text) result.push_back(static_cast<char>(lowercase_ascii(value)));
  return result;
}

struct script_api_tokens {
  bool has_dialog_hook { false };
  bool uses_network_api { false };
};

script_api_tokens find_script_api_tokens(std::string_view source) noexcept
{
  script_api_tokens found;
  for (std::size_t pos = 0; pos < source.size(); ++pos) {
    switch (lowercase_ascii(static_cast<unsigned char>(source[pos]))) {
      case 'o':
        if (!found.has_dialog_hook
            && (matches_ascii_case_insensitive_at(source, pos, "onsendrpc")
                || matches_ascii_case_insensitive_at(source, pos, "onsenddialogresponse"))) {
          found.has_dialog_hook = true;
        }
        break;
      case 's':
        if (!found.has_dialog_hook
            && (matches_ascii_case_insensitive_at(source, pos, "samphasdialogrespond")
                || matches_ascii_case_insensitive_at(source, pos, "sampsetdialogclientside")
                || matches_ascii_case_insensitive_at(source, pos, "sampgetcurrentdialogeditboxtext"))) {
          found.has_dialog_hook = true;
        }
        if (!found.uses_network_api
            && (matches_ascii_case_insensitive_at(source, pos, "socket.http")
                || matches_ascii_case_insensitive_at(source, pos, "ssl.https")
                || matches_ascii_case_insensitive_at(source, pos, "socket:send"))) {
          found.uses_network_api = true;
        }
        break;
      case 'a':
        if (!found.uses_network_api && matches_ascii_case_insensitive_at(source, pos, "asynchttprequest"))
          found.uses_network_api = true;
        break;
      case 'h':
        if (!found.uses_network_api && matches_ascii_case_insensitive_at(source, pos, "http.request"))
          found.uses_network_api = true;
        break;
      case 'r':
        if (!found.uses_network_api
            && (matches_ascii_case_insensitive_at(source, pos, "requests.get")
                || matches_ascii_case_insensitive_at(source, pos, "requests.post"))) {
          found.uses_network_api = true;
        }
        break;
      case 'f':
        if (!found.uses_network_api && matches_ascii_case_insensitive_at(source, pos, "ffi.c.send"))
          found.uses_network_api = true;
        break;
      default:
        break;
    }
    if (found.has_dialog_hook && found.uses_network_api) break;
  }
  return found;
}

int hex_digit_value(char c)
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
      && c != '{' && c != '}' && c != '('
      && c != ')' && c != ',' && c != ';' && c != '\\';
}

std::string_view url_host(std::string_view url) noexcept
{
  const std::size_t scheme_end = url.find("://");
  if (scheme_end == std::string_view::npos) return {};

  const std::size_t authority_begin = scheme_end + 3;
  const std::size_t authority_end = url.find_first_of("/?#", authority_begin);
  std::string_view authority = url.substr(authority_begin,
      authority_end == std::string_view::npos ? std::string_view::npos : authority_end - authority_begin);
  if (const std::size_t userinfo_end = authority.rfind('@'); userinfo_end != std::string_view::npos)
    authority.remove_prefix(userinfo_end + 1);
  if (authority.empty()) return {};

  if (authority.front() == '[') {
    const std::size_t bracket_end = authority.find(']');
    return bracket_end == std::string_view::npos ? std::string_view {} : authority.substr(0, bracket_end + 1);
  }
  return authority.substr(0, authority.find(':'));
}

// Match exact domains and subdomains only.
bool is_exempt_host(std::string_view host) noexcept
{
  while (!host.empty() && host.back() == '.') host.remove_suffix(1);
  for (const std::string_view domain : { "wearedevs.net", "luaobfuscator.com" }) {
    if (ascii_case_insensitive_equal(host, domain)) return true;
    if (host.size() > domain.size()) {
      const std::size_t domain_start = host.size() - domain.size();
      if (host[domain_start - 1] == '.' && ascii_case_insensitive_equal(host.substr(domain_start), domain)) return true;
    }
  }
  return false;
}

bool is_url_exempt_from_detection(std::string_view url) noexcept
{
  return is_exempt_host(url_host(url));
}

constexpr std::size_t kSampChatMessageLimit = 144;
constexpr std::size_t kSampChatBodyColorTagLength = 8;
constexpr std::string_view kSampChatPrefix = "{FFFFFF}[DialogGuard] ";
constexpr std::size_t kSampChatBodyLimit = kSampChatMessageLimit
    - kSampChatPrefix.size() - kSampChatBodyColorTagLength;
constexpr std::uint32_t kSampChatWarningColor = 0xF1C40F;

std::string samp_chat_color_tag(std::uint32_t color)
{
  static constexpr char hex[] = "0123456789ABCDEF";
  std::string tag(kSampChatBodyColorTagLength, '0');
  tag.front() = '{';
  tag.back() = '}';
  for (std::size_t i = 0; i < 6; ++i) {
    const unsigned shift = static_cast<unsigned>((5 - i) * 4);
    tag[i + 1] = hex[(color >> shift) & 0xF];
  }
  return tag;
}

std::string filesystem_object_identity(const std::filesystem::path& path)
{
  struct stat info {};
  if (::stat(path.c_str(), &info) == 0 && info.st_ino != 0) {
    return "inode:" + std::to_string(static_cast<unsigned long long>(info.st_dev)) + ":"
        + std::to_string(static_cast<unsigned long long>(info.st_ino));
  }

  std::error_code ec;
  const std::filesystem::path canonical = std::filesystem::weakly_canonical(path, ec);
  return "path:" + (ec ? path.lexically_normal() : canonical).generic_string();
}

std::string script_name_from_context(std::string_view context)
{
  std::string path(context);
  while (!path.empty() && (path.front() == '@' || path.front() == '=')) path.erase(path.begin());
  std::replace(path.begin(), path.end(), '\\', '/');
  const std::string name = std::filesystem::path(path).filename().string();
  if (name.empty() || name.front() == '<' || (name.find('/') == std::string::npos && name.find('.') == std::string::npos))
    return "unknown script";
  return name;
}

void send_script_url_notice(std::string_view script_name, std::string_view url)
{
  const std::string lead = "Found a web address in ";
  constexpr std::uint32_t color = kSampChatWarningColor;
  std::string message = lead + std::string(script_name) + ": ";
  if (message.size() + url.size() <= kSampChatBodyLimit) {
    message.append(url);
    dg_standalone::core::samp_add_chat_message(message, color);
    return;
  }

  if (message.size() > kSampChatBodyLimit) message.resize(kSampChatBodyLimit);
  dg_standalone::core::samp_add_chat_message(message, color);
  const std::string url_lead = "URL: ";
  const std::size_t chunk_size = kSampChatBodyLimit - url_lead.size();
  for (std::size_t offset = 0; offset < url.size(); offset += chunk_size) {
    std::string part = url_lead;
    part.append(url.substr(offset, chunk_size));
    dg_standalone::core::samp_add_chat_message(part, color);
  }
}

// ------ Config & Storage Discovery ------

std::vector<std::string> default_sensitive_keywords()
{
  return {
    "password", "pass", "passwd", "pwd", "sandi", "kata sandi", "pin",
    "kode", "code", "otp", "secret", "rahasia", "token", "auth", "login",
    "register", "daftar", "verifikasi", "verify", "2fa", "bank", "rekening",
    "email", "gmail", "parol", "vhod", "parol'"
  };
}

std::vector<std::string> parse_config_list(std::string_view text)
{
  std::vector<std::string> values;
  for (std::size_t start = 0; start <= text.size() && values.size() < 256;) {
    const std::size_t end = text.find(',', start);
    std::string_view item = text.substr(start, end == std::string_view::npos ? end : end - start);
    while (!item.empty() && std::isspace(static_cast<unsigned char>(item.front()))) item.remove_prefix(1);
    while (!item.empty() && std::isspace(static_cast<unsigned char>(item.back()))) item.remove_suffix(1);
    if (!item.empty() && item.size() <= 512) values.emplace_back(item);
    if (end == std::string_view::npos) break;
    start = end + 1;
  }
  return values;
}

std::string join_config_list(const std::vector<std::string>& values)
{
  std::string text;
  for (const auto& value : values) {
    if (!text.empty()) text.append(", ");
    text.append(value);
  }
  return text;
}

void reset_to_default_config(dg_standalone::guard_config& cfg)
{
  cfg = dg_standalone::guard_config {};
  cfg.sensitive_keywords = default_sensitive_keywords();
}

const char* protection_mode_name(dg_standalone::protection_mode m)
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

const char* guard_action_name(dg_standalone::guard_action a)
{
  return a == dg_standalone::guard_action::redact ? "redact" : "block";
}

dg_standalone::guard_action parse_action(std::string_view s)
{
  return to_lower(s) == "redact" ? dg_standalone::guard_action::redact : dg_standalone::guard_action::block;
}

bool save_config_file(const std::filesystem::path& path, const dg_standalone::guard_config& cfg)
{
  std::error_code ec;
  if (!path.parent_path().empty()) std::filesystem::create_directories(path.parent_path(), ec);
  if (ec) return false;

  rapidjson::Document doc(rapidjson::kObjectType);
  auto& alloc = doc.GetAllocator();
  doc.AddMember("enabled", cfg.enabled, alloc);
  doc.AddMember("dialog_protection_mode", rapidjson::Value(protection_mode_name(cfg.mode), alloc), alloc);
  doc.AddMember("dialog_action", rapidjson::Value(guard_action_name(cfg.action), alloc), alloc);
  doc.AddMember("protect_client_dialog_api", cfg.protect_client_dialog_api, alloc);
  doc.AddMember("show_alerts", cfg.show_alerts, alloc);
  doc.AddMember("log_blocked_actions", cfg.log_blocked_actions, alloc);
  doc.AddMember("scan_scripts_at_startup", cfg.scan_scripts_at_startup, alloc);
  doc.AddMember("continue_monitoring", cfg.continue_monitoring, alloc);
  doc.AddMember("auto_unload_flagged_scripts", cfg.auto_unload_flagged_scripts, alloc);

  auto add_str_array = [&](const char* key, const std::vector<std::string>& items) {
    rapidjson::Value array(rapidjson::kArrayType);
    for (const auto& item : items) array.PushBack(rapidjson::Value(item.c_str(), alloc), alloc);
    doc.AddMember(rapidjson::Value(key, alloc), array, alloc);
  };
  add_str_array("trusted_scripts", cfg.trusted_scripts);
  add_str_array("sensitive_keywords", cfg.sensitive_keywords);

  rapidjson::Value dialog_ids(rapidjson::kArrayType);
  for (std::int32_t id : cfg.protected_dialog_ids) dialog_ids.PushBack(id, alloc);
  doc.AddMember("protected_dialog_ids", dialog_ids, alloc);

  // This storage backend doesn't reliably replace files by renaming, so write in place.
  std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
  if (!ofs) return false;
  rapidjson::OStreamWrapper wrapper(ofs);
  rapidjson::PrettyWriter<rapidjson::OStreamWrapper> writer(wrapper);
  const bool serialized = doc.Accept(writer);
  ofs.flush();
  return serialized && ofs.good();
}

void apply_config_document(const rapidjson::Document& doc, dg_standalone::guard_config& cfg)
{
  if (!doc.IsObject()) return;
  auto read_bool = [&](const char* key, bool& value) {
    if (doc.HasMember(key) && doc[key].IsBool()) value = doc[key].GetBool();
  };
  auto read_bool_legacy = [&](const char* key, const char* legacy_key, bool& value) {
    if (doc.HasMember(key) && doc[key].IsBool()) value = doc[key].GetBool();
    else if (doc.HasMember(legacy_key) && doc[legacy_key].IsBool()) value = doc[legacy_key].GetBool();
  };
  auto read_str_array = [&](const char* key, std::vector<std::string>& values) {
    if (!doc.HasMember(key) || !doc[key].IsArray()) return;
    values.clear();
    for (const auto& entry : doc[key].GetArray()) {
      if (entry.IsString() && entry.GetStringLength() > 0) values.emplace_back(entry.GetString(), entry.GetStringLength());
    }
  };

  read_bool("enabled", cfg.enabled);
  read_bool_legacy("protect_client_dialog_api", "protect_clientside_api", cfg.protect_client_dialog_api);
  read_bool_legacy("show_alerts", "notify_toast", cfg.show_alerts);
  read_bool_legacy("log_blocked_actions", "log_blocked_events", cfg.log_blocked_actions);
  read_bool_legacy("scan_scripts_at_startup", "scan_suspicious_scripts", cfg.scan_scripts_at_startup);
  read_bool_legacy("continue_monitoring", "keep_monitoring_after_scan", cfg.continue_monitoring);
  if ((!doc.HasMember("continue_monitoring") || !doc["continue_monitoring"].IsBool())
      && (!doc.HasMember("keep_monitoring_after_scan") || !doc["keep_monitoring_after_scan"].IsBool())
      && doc.HasMember("stop_after_scan") && doc["stop_after_scan"].IsBool()) {
    cfg.continue_monitoring = !doc["stop_after_scan"].GetBool();
  }
  read_bool_legacy("auto_unload_flagged_scripts", "automatically_unload_detected_scripts", cfg.auto_unload_flagged_scripts);

  const char* mode_key = doc.HasMember("dialog_protection_mode") ? "dialog_protection_mode" : "mode";
  const char* action_key = doc.HasMember("dialog_action") ? "dialog_action" : "action";
  if (doc.HasMember(mode_key) && doc[mode_key].IsString()) cfg.mode = parse_mode(doc[mode_key].GetString());
  if (doc.HasMember(action_key) && doc[action_key].IsString()) cfg.action = parse_action(doc[action_key].GetString());

  read_str_array("trusted_scripts", cfg.trusted_scripts);
  read_str_array("sensitive_keywords", cfg.sensitive_keywords);
  if (doc.HasMember("protected_dialog_ids") && doc["protected_dialog_ids"].IsArray()) {
    cfg.protected_dialog_ids.clear();
    for (const auto& entry : doc["protected_dialog_ids"].GetArray()) {
      if (entry.IsInt()) cfg.protected_dialog_ids.insert(entry.GetInt());
    }
  }
}

template <typename Change>
void update_config_and_save(Change&& change, bool clear_pending_unloads = false)
{
  std::lock_guard<std::mutex> io_lock(g_config_io_mutex);
  dg_standalone::guard_config next;
  std::filesystem::path path;
  {
    std::lock_guard<std::mutex> state_lock(g_state_mutex);
    change(g_config);
    if (clear_pending_unloads) {
      g_pending_unloads.clear();
      g_queued_unloads.clear();
      g_unloads_in_flight = 0;
    }
    next = g_config;
    path = g_config_path;
  }
  if (!path.empty() && !save_config_file(path, next)) {
    dg_standalone::core::log_error("Could not save DialogGuard settings to '%s'.", path.c_str());
  }
}

void add_unique_path(std::vector<std::filesystem::path>& out, const std::filesystem::path& p)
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
    if (p.filename() == "files" && p.has_parent_path()) add_unique_path(g_storage_roots, p.parent_path());
    add_unique_path(g_storage_roots, p);
  };

  add_root(g_aml_data_root_path);
  add_root(g_aml_data_path);
  if (!pkg.empty()) {
    add_unique_path(g_storage_roots, std::filesystem::path("/storage/emulated/0/Android/media") / pkg);
    add_unique_path(g_storage_roots, std::filesystem::path("/storage/emulated/0/Android/data") / pkg / "files");
    add_unique_path(g_storage_roots, std::filesystem::path("/storage/emulated/0/Android/data") / pkg);
    add_unique_path(g_storage_roots, std::filesystem::path("/sdcard/Android/media") / pkg);
    add_unique_path(g_storage_roots, std::filesystem::path("/sdcard/Android/data") / pkg / "files");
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
    std::filesystem::path base = !loader_subdir.empty() ? (chosen_root / loader_subdir) : (chosen_root / "dialog_guard");
    g_config_path = !loader_subdir.empty() ? (base / "security" / "DialogGuard.json")
        : (!g_aml_config_path.empty() ? (std::filesystem::path(g_aml_config_path) / "DialogGuard.json") : (base / "DialogGuard.json"));
    g_log_path = !loader_subdir.empty() ? (base / "logs" / "DialogGuard.log") : (base / "DialogGuard.log");
  } else if (!g_aml_config_path.empty()) {
    g_config_path = std::filesystem::path(g_aml_config_path) / "DialogGuard.json";
    g_log_path = std::filesystem::path(g_aml_config_path) / "DialogGuard.log";
  }

  if (!g_log_path.empty()) {
    const std::filesystem::path legacy_log_path = g_log_path.parent_path() / "DialogGuard.logs";
    if (!std::filesystem::exists(g_log_path, ec) && std::filesystem::exists(legacy_log_path, ec)) {
      std::filesystem::rename(legacy_log_path, g_log_path, ec);
      if (ec) {
        ec.clear();
        std::filesystem::copy_file(legacy_log_path, g_log_path, std::filesystem::copy_options::skip_existing, ec);
      }
    }
  }

  if (!g_config_path.empty()) {
    const std::filesystem::path legacy_path = g_config_path.parent_path() / "dialog_guard.json";
    if (!std::filesystem::exists(g_config_path, ec) && std::filesystem::exists(legacy_path, ec)) {
      std::filesystem::rename(legacy_path, g_config_path, ec);
      if (ec) {
        ec.clear();
        std::filesystem::copy_file(legacy_path, g_config_path, std::filesystem::copy_options::skip_existing, ec);
      }
    }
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

} // namespace

// ------ Core API Implementation ------

void dg_standalone::core::set_aml_paths(const std::string& data_path, const std::string& data_root_path, const std::string& config_path)
{
  std::lock_guard<std::mutex> init_lock(g_init_mutex);
  std::lock_guard<std::mutex> state_lock(g_state_mutex);
  g_aml_data_path = data_path;
  g_aml_data_root_path = data_root_path;
  g_aml_config_path = config_path;
}

void dg_standalone::core::set_alert_callback(void (*fn)(bool long_duration, const char* msg))
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  g_alert_callback = fn;
}

void dg_standalone::core::set_samp_chat_message_callback(void (*fn)(std::string_view text, std::uint32_t color))
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  g_samp_chat_message_cb = fn;
}

void dg_standalone::core::samp_add_chat_message(std::string_view text, std::uint32_t color)
{
  void (*cb)(std::string_view, std::uint32_t) = nullptr;
  {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    cb = g_samp_chat_message_cb;
  }
  if (!cb || text.empty()) return;

  std::string message(kSampChatPrefix);
  message.append(samp_chat_color_tag(color));
  message.append(text.substr(0, kSampChatBodyLimit));
  cb(message, color);
}

void dg_standalone::core::report_suspicious_script(std::string_view context)
{
  const std::string message = "Found a suspicious script: " + script_name_from_context(context) + ".";
  samp_add_chat_message(message, kSampChatWarningColor);
  show_alert(true, message.c_str());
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

void dg_standalone::core::log_error(const char* fmt, ...)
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

void dg_standalone::core::show_alert(bool long_duration, const char* msg)
{
  void (*cb)(bool, const char*) = nullptr;
  bool notify = false;
  {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    cb = g_alert_callback;
    notify = g_config.show_alerts;
  }
  if (notify && cb && msg) cb(long_duration, msg);
}

void dg_standalone::core::init()
{
  std::lock_guard<std::mutex> init_lock(g_init_mutex);
  {
    std::lock_guard<std::mutex> state_lock(g_state_mutex);
    if (g_initialized) return;
    reset_to_default_config(g_config);
    discover_storage_paths();
  }

  {
    std::lock_guard<std::mutex> log_lock(g_log_mutex);
    std::error_code ec;
    if (!g_log_file.is_open() && !g_log_path.empty()) {
      if (!g_log_path.parent_path().empty()) std::filesystem::create_directories(g_log_path.parent_path(), ec);
      if (!ec) g_log_file.open(g_log_path, std::ios::app);
    }
  }

  reload_config();
  {
    std::lock_guard<std::mutex> state_lock(g_state_mutex);
    g_initialized = true;
  }
  log_info("DialogGuard started (mode=%s, action=%s, config=%s)",
      protection_mode_name(get_mode()), guard_action_name(get_action()),
      g_config_path.empty() ? "<memory>" : g_config_path.c_str());
}

void dg_standalone::core::reload_config()
{
  std::lock_guard<std::mutex> io_lock(g_config_io_mutex);
  std::filesystem::path cfg_path;
  {
    std::lock_guard<std::mutex> state_lock(g_state_mutex);
    cfg_path = g_config_path;
  }

  guard_config next;
  reset_to_default_config(next);
  if (!cfg_path.empty()) {
    std::error_code ec;
    const bool exists = std::filesystem::exists(cfg_path, ec);
    if (!exists && !ec) {
      if (!save_config_file(cfg_path, next)) {
        log_error("Could not create DialogGuard settings at '%s'.", cfg_path.c_str());
      }
    } else if (std::ifstream ifs(cfg_path); ifs) {
      rapidjson::IStreamWrapper wrapper(ifs);
      rapidjson::Document doc;
      rapidjson::ParseResult pr = doc.ParseStream<rapidjson::kParseCommentsFlag | rapidjson::kParseTrailingCommasFlag>(wrapper);
      if (pr.IsError() || !doc.IsObject()) {
        if (pr.IsError()) {
          log_error("Could not parse DialogGuard.json: %s. Using default settings.", rapidjson::GetParseError_En(pr.Code()));
        } else {
          log_error("DialogGuard.json must contain a JSON object. Using default settings.");
        }
        if (pr.Code() == rapidjson::kParseErrorDocumentEmpty || doc.IsNull()) {
          if (!save_config_file(cfg_path, next)) log_error("Could not rewrite default DialogGuard settings.");
        }
      } else {
        const auto has_bool = [&](const char* key) {
          return doc.HasMember(key) && doc[key].IsBool();
        };
        const bool has_current_settings = has_bool("protect_client_dialog_api")
            && has_bool("show_alerts") && has_bool("log_blocked_actions")
            && has_bool("scan_scripts_at_startup") && has_bool("continue_monitoring")
            && has_bool("auto_unload_flagged_scripts");
        constexpr std::array<std::string_view, 12> legacy_keys {
          "protect_clientside_api", "notify_toast", "log_blocked_events",
          "scan_suspicious_scripts", "keep_monitoring_after_scan",
          "automatically_unload_detected_scripts", "stop_after_scan",
          "block_detected_urls", "capture_webhooks", "block_webhook_exfil",
          "trusted_urls", "auto_block_suspicious"
        };
        const bool has_legacy_settings = std::any_of(legacy_keys.begin(), legacy_keys.end(),
            [&](std::string_view key) { return doc.HasMember(key.data()); })
            || doc.HasMember("quarantine_suspicious_scripts")
            || doc.HasMember("hook_luajit_runtime") || doc.HasMember("hook_samp_runtime")
            || doc.HasMember("hook_native_net") || doc.HasMember("fail_closed_when_samp_unhooked");
        const bool migrate = !has_current_settings || has_legacy_settings;
        apply_config_document(doc, next);
        if (migrate && !save_config_file(cfg_path, next)) {
          log_error("Could not update DialogGuard.json.");
        }
      }
    } else {
      log_error("Could not open DialogGuard settings at '%s'. Using default settings.", cfg_path.c_str());
    }
  }

  std::lock_guard<std::mutex> state_lock(g_state_mutex);
  g_config = std::move(next);
  if (!g_config.enabled || g_config.mode == protection_mode::off
      || !g_config.auto_unload_flagged_scripts) {
    g_pending_unloads.clear();
    g_queued_unloads.clear();
    g_unloads_in_flight = 0;
  }
}

std::filesystem::path dg_standalone::core::get_compat_profile_path() { std::lock_guard<std::mutex> l(g_state_mutex); return g_compat_profile_path; }

bool dg_standalone::core::is_enabled()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return g_config.enabled && g_config.mode != protection_mode::off
      && !g_paused_after_startup_scan.load(std::memory_order_acquire);
}

bool dg_standalone::core::is_paused_after_startup_scan() { return g_paused_after_startup_scan.load(std::memory_order_acquire); }

dg_standalone::protection_mode dg_standalone::core::get_mode() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.mode; }
dg_standalone::guard_action dg_standalone::core::get_action() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.action; }
bool dg_standalone::core::protect_client_dialog_api() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.protect_client_dialog_api; }
bool dg_standalone::core::show_alerts() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.show_alerts; }
bool dg_standalone::core::log_blocked_actions() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.log_blocked_actions; }
bool dg_standalone::core::scan_scripts_at_startup() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.scan_scripts_at_startup; }
bool dg_standalone::core::continue_monitoring() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.continue_monitoring; }
bool dg_standalone::core::auto_unload_flagged_scripts() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.auto_unload_flagged_scripts; }

void dg_standalone::core::set_enabled(bool enabled)
{
  init();
  g_paused_after_startup_scan.store(false, std::memory_order_release);
  update_config_and_save([&](guard_config& cfg) {
    cfg.enabled = enabled;
    if (enabled && cfg.mode == protection_mode::off) cfg.mode = protection_mode::all_server;
    if (!enabled) {
      g_dialog.active = false;
      g_dialog.active_dialog_id = -1;
      g_dialog.caption.clear();
      g_dialog.text.clear();
    }
  }, !enabled);
}

void dg_standalone::core::set_client_dialog_api_protection(bool enabled)
{
  init();
  update_config_and_save([&](guard_config& cfg) { cfg.protect_client_dialog_api = enabled; });
}

void dg_standalone::core::set_show_alerts(bool enabled)
{
  init();
  update_config_and_save([&](guard_config& cfg) { cfg.show_alerts = enabled; });
}

void dg_standalone::core::set_log_blocked_actions(bool enabled)
{
  init();
  update_config_and_save([&](guard_config& cfg) { cfg.log_blocked_actions = enabled; });
}

void dg_standalone::core::set_scan_scripts_at_startup(bool enabled)
{
  init();
  update_config_and_save([&](guard_config& cfg) { cfg.scan_scripts_at_startup = enabled; });
}

void dg_standalone::core::set_continue_monitoring(bool enabled)
{
  init();
  update_config_and_save([&](guard_config& cfg) { cfg.continue_monitoring = enabled; });
}

void dg_standalone::core::set_auto_unload_flagged_scripts(bool enabled)
{
  init();
  update_config_and_save([&](guard_config& cfg) { cfg.auto_unload_flagged_scripts = enabled; }, !enabled);
}

void dg_standalone::core::set_mode(protection_mode mode)
{
  init();
  g_paused_after_startup_scan.store(false, std::memory_order_release);
  update_config_and_save([&](guard_config& cfg) {
    cfg.mode = mode;
    if (mode == protection_mode::off) {
      cfg.enabled = false;
      g_dialog.active = false;
      g_dialog.active_dialog_id = -1;
      g_dialog.caption.clear();
      g_dialog.text.clear();
    }
  }, mode == protection_mode::off);
}

void dg_standalone::core::set_action(guard_action action)
{
  init();
  update_config_and_save([&](guard_config& cfg) { cfg.action = action; });
}

std::string dg_standalone::core::trusted_scripts_text()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return join_config_list(g_config.trusted_scripts);
}

void dg_standalone::core::set_trusted_scripts_text(std::string_view text)
{
  init();
  auto values = parse_config_list(text);
  update_config_and_save([&](guard_config& cfg) { cfg.trusted_scripts = std::move(values); });
}

std::string dg_standalone::core::sensitive_keywords_text()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return join_config_list(g_config.sensitive_keywords);
}

void dg_standalone::core::set_sensitive_keywords_text(std::string_view text)
{
  init();
  auto values = parse_config_list(text);
  update_config_and_save([&](guard_config& cfg) { cfg.sensitive_keywords = std::move(values); });
}

std::string dg_standalone::core::protected_dialog_ids_text()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  std::vector<std::int32_t> ids(g_config.protected_dialog_ids.begin(), g_config.protected_dialog_ids.end());
  std::sort(ids.begin(), ids.end());
  std::string text;
  for (std::int32_t id : ids) {
    if (!text.empty()) text.append(", ");
    text.append(std::to_string(id));
  }
  return text;
}

void dg_standalone::core::set_protected_dialog_ids_text(std::string_view text)
{
  init();
  std::unordered_set<std::int32_t> ids;
  for (std::size_t start = 0; start <= text.size() && ids.size() < 256;) {
    const std::size_t end = text.find(',', start);
    std::string_view item = text.substr(start, end == std::string_view::npos ? end : end - start);
    while (!item.empty() && std::isspace(static_cast<unsigned char>(item.front()))) item.remove_prefix(1);
    while (!item.empty() && std::isspace(static_cast<unsigned char>(item.back()))) item.remove_suffix(1);
    if (!item.empty()) {
      std::int32_t id = -1;
      const auto parsed = std::from_chars(item.data(), item.data() + item.size(), id);
      if (parsed.ec == std::errc {} && parsed.ptr == item.data() + item.size() && id >= 0 && id <= 32767) {
        ids.insert(id);
      }
    }
    if (end == std::string_view::npos) break;
    start = end + 1;
  }
  update_config_and_save([&](guard_config& cfg) { cfg.protected_dialog_ids = std::move(ids); });
}

void dg_standalone::core::queue_script_unload(std::string_view script_path)
{
  if (script_path.empty()) return;
  std::string path(script_path);
  while (!path.empty() && (path.front() == '@' || path.front() == '=')) path.erase(path.begin());
  std::replace(path.begin(), path.end(), '\\', '/');
  path = std::filesystem::path(path).lexically_normal().generic_string();
  const std::string extension = to_lower(std::filesystem::path(path).extension().string());
  if (path.find('/') == std::string::npos || is_lib_path(path) || (extension != ".lua" && extension != ".luac")) return;

  std::lock_guard<std::mutex> lock(g_state_mutex);
  if (!g_config.enabled || g_config.mode == protection_mode::off
      || g_paused_after_startup_scan.load(std::memory_order_acquire)
      || !g_config.auto_unload_flagged_scripts) return;
  if (g_queued_unloads.size() >= 128 || !g_queued_unloads.insert(path).second) return;
  g_pending_unloads.push_back(std::move(path));
}

std::string dg_standalone::core::take_script_unload()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  if (g_pending_unloads.empty()) return {};
  std::string path = std::move(g_pending_unloads.front());
  g_pending_unloads.pop_front();
  g_queued_unloads.erase(path);
  ++g_unloads_in_flight;
  return path;
}

void dg_standalone::core::finish_script_unload()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  if (g_unloads_in_flight > 0) --g_unloads_in_flight;
}

bool dg_standalone::core::has_pending_script_unloads()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return !g_pending_unloads.empty() || g_unloads_in_flight > 0;
}

void dg_standalone::core::pause_after_startup_scan()
{
  // Keep hooks installed; paused handlers pass through to the game.
  g_paused_after_startup_scan.store(true, std::memory_order_release);
  {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    g_dialog.active = false;
    g_dialog.active_dialog_id = -1;
    g_dialog.caption.clear();
    g_dialog.text.clear();
  }
  log_info("DialogGuard paused after the startup scan.");
}

void dg_standalone::core::set_samp_tracker_active(bool active) { g_samp_tracker_active.store(active, std::memory_order_release); }

void dg_standalone::core::on_server_show_dialog(std::int16_t dialog_id, std::uint8_t style, std::string caption, std::string text)
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  if (dialog_id < 0) {
    g_dialog.active = false;
    g_dialog.active_dialog_id = -1;
    g_dialog.caption.clear();
    g_dialog.text.clear();
    return;
  }
  g_dialog.active = true;
  g_dialog.active_dialog_id = dialog_id;
  g_dialog.style = style;
  g_dialog.caption = std::move(caption);
  g_dialog.text = std::move(text);
}

void dg_standalone::core::on_server_hide_dialog()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  g_dialog.active = false;
  g_dialog.active_dialog_id = -1;
  g_dialog.caption.clear();
  g_dialog.text.clear();
}

void dg_standalone::core::on_client_dialog_response(std::uint16_t dialog_id)
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  if (g_dialog.active && g_dialog.active_dialog_id == static_cast<std::int16_t>(dialog_id)) {
    g_dialog.active = false;
  }
}

namespace {

bool active_dialog_is_protected_locked()
{
  if (!g_config.enabled || g_config.mode == dg_standalone::protection_mode::off
      || g_paused_after_startup_scan.load(std::memory_order_acquire)) return false;
  // Without a decoded RPC tracker, protect responses rather than assume no dialog is open.
  if (!g_samp_tracker_active.load(std::memory_order_acquire)) return true;
  if (!g_dialog.active) return false;
  if (!g_config.protected_dialog_ids.empty()
      && g_config.protected_dialog_ids.count(g_dialog.active_dialog_id) > 0) return true;
  if (g_config.mode == dg_standalone::protection_mode::all_server) return true;
  if (g_dialog.style == kDialogStylePassword) return true;
  if (g_config.mode == dg_standalone::protection_mode::password_only || g_dialog.style != kDialogStyleInput) return false;

  auto norm = [](std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
      if (s[i] == '{' && i + 7 < s.size() && s[i + 7] == '}') {
        bool hex = true;
        for (std::size_t j = 1; j <= 6; ++j) if (hex_digit_value(s[i + j]) < 0) { hex = false; break; }
        if (hex) { i += 7; continue; }
      }
      out.push_back(static_cast<char>(lowercase_ascii(static_cast<unsigned char>(s[i]))));
    }
    return out;
  };
  const std::string cap = norm(g_dialog.caption), text = norm(g_dialog.text);
  auto has_kw = [](std::string_view hay, std::string_view kw) {
    if (kw.empty() || hay.size() < kw.size()) return false;
    auto word = [](char c) { return std::isalnum(static_cast<unsigned char>(c)) != 0; };
    for (std::size_t p = hay.find(kw); p != std::string_view::npos; p = hay.find(kw, p + 1)) {
      const bool left_ok = p == 0 || !word(hay[p - 1]) || !word(kw.front());
      const std::size_t end = p + kw.size();
      const bool right_ok = end == hay.size() || !word(hay[end]) || !word(kw.back());
      if (left_ok && right_ok) return true;
    }
    return false;
  };
  for (const auto& keyword : g_config.sensitive_keywords) {
    if (has_kw(cap, keyword) || has_kw(text, keyword)) return true;
  }
  return false;
}

} // namespace

bool dg_standalone::core::should_protect_active_dialog()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return active_dialog_is_protected_locked();
}

bool dg_standalone::core::get_active_dialog_response_action(guard_action& action)
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  if (!active_dialog_is_protected_locked()) return false;
  action = g_config.action;
  return true;
}

std::string dg_standalone::core::compute_sha256_bytes(const void* data, std::size_t len)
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

std::string dg_standalone::core::compute_sha256_file(const std::filesystem::path& path)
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

bool dg_standalone::core::is_lib_path(std::string_view path)
{
  if (path.empty()) return false;
  std::string l = to_lower(path);
  std::replace(l.begin(), l.end(), '\\', '/');
  return l.find("/lib/") != std::string::npos || l.rfind("lib/", 0) == 0;
}

bool dg_standalone::core::is_chunk_trusted(std::string_view chunk_name, const std::string& sha256_hex)
{
  std::string name = to_lower(chunk_name);
  if (!name.empty() && (name.front() == '@' || name.front() == '=')) name.erase(name.begin());
  std::replace(name.begin(), name.end(), '\\', '/');
  const std::string base = std::filesystem::path(name).filename().string();
  const std::string sha = sha256_hex.empty() ? std::string {} : ("sha256:" + to_lower(sha256_hex));

  std::lock_guard<std::mutex> lock(g_state_mutex);
  for (const auto& trusted : g_config.trusted_scripts) {
    const std::string value = to_lower(trusted);
    if (value == base || value == name || (!sha.empty() && (value == sha || value == to_lower(sha256_hex)))) return true;
  }
  return false;
}

bool dg_standalone::core::is_path_trusted(const std::filesystem::path& path, const std::string& sha256_hex)
{
  return is_chunk_trusted(path.generic_string(), sha256_hex);
}

std::vector<dg_standalone::detected_url> dg_standalone::core::extract_urls(std::string_view text, std::string_view layer)
{
  std::vector<detected_url> urls;
  // Keep HTTPS results before HTTP results.
  std::vector<detected_url> http_urls;
  std::unordered_set<std::string> seen;
  std::size_t search_from = 0;
  while (search_from < text.size()) {
    std::size_t scheme_length = 0;
    const std::size_t pos = find_url_scheme(text, search_from, scheme_length);
    if (pos == std::string_view::npos) break;
    search_from = pos + scheme_length;

    std::size_t end = search_from;
    while (end < text.size() && is_url_char(static_cast<unsigned char>(text[end]))) ++end;
    std::string url(text.substr(pos, end - pos));
    while (!url.empty() && (url.back() == '.' || url.back() == ',' || url.back() == ';' || url.back() == ':' || url.back() == '!'))
      url.pop_back();
    if (!url.empty() && url.back() == ']') {
      const std::size_t authority_start = url.find("://") + 3;
      const std::size_t authority_end = url.find_first_of("/?#", authority_start);
      const std::size_t bracket_open = url.find('[', authority_start);
      const std::size_t bracket_close = url.find(']', authority_start);
      const bool closes_ipv6_authority = bracket_open != std::string::npos
          && bracket_close == url.size() - 1
          && (authority_end == std::string::npos || bracket_close < authority_end);
      if (!closes_ipv6_authority) url.pop_back();
    }

    const std::string_view host = url_host(url);
    if (host.empty() || is_exempt_host(host) || !seen.insert(url).second) continue;
    detected_url detected { std::move(url), std::string(layer) };
    if (scheme_length == std::string_view("https://").size()) urls.push_back(std::move(detected));
    else http_urls.push_back(std::move(detected));
  }
  urls.reserve(urls.size() + http_urls.size());
  for (auto& url : http_urls) urls.push_back(std::move(url));
  return urls;
}

dg_standalone::inspection_result dg_standalone::core::inspect_buffer(const char* data, std::size_t len, std::string_view label)
{
  inspection_result result;
  if (!is_enabled() || !data || len == 0 || is_lib_path(label)) return result;

  g_scanned_count.fetch_add(1, std::memory_order_relaxed);
  result.sha256_hex = compute_sha256_bytes(data, len);
  if (is_chunk_trusted(label, result.sha256_hex)) return result;

  const std::string_view source(data, len);
  const script_api_tokens api_tokens = find_script_api_tokens(source);
  result.has_dialog_hook = api_tokens.has_dialog_hook;
  result.uses_network_api = api_tokens.uses_network_api;
  result.urls = extract_urls(source, "script");

  if (!result.urls.empty()) {
    result.suspicious = true;
    result.reason = "The script contains a web address.";
  } else if (result.has_dialog_hook && result.uses_network_api) {
    result.suspicious = true;
    result.reason = "The script combines dialog APIs with web requests.";
  }
  if (result.suspicious) g_flagged_count.fetch_add(1, std::memory_order_relaxed);
  return result;
}

dg_standalone::inspection_result dg_standalone::core::inspect_file(const std::filesystem::path& path)
{
  if (!is_enabled() || is_lib_path(path.generic_string())) return {};
  std::error_code ec;
  if (!std::filesystem::exists(path, ec) || !std::filesystem::is_regular_file(path, ec)) return {};
  std::ifstream file(path, std::ios::binary);
  if (!file) return {};

  const std::uintmax_t size = std::filesystem::file_size(path, ec);
  std::string content;
  if (!ec && size > 0) {
    content.resize(static_cast<std::size_t>(std::min<std::uintmax_t>(size, kMaxStaticScanBytes)));
    file.read(content.data(), static_cast<std::streamsize>(content.size()));
    content.resize(static_cast<std::size_t>(file.gcount()));
  }
  inspection_result result = inspect_buffer(content.data(), content.size(), path.generic_string());
  if (!ec && size > kMaxStaticScanBytes) {
    result.sha256_hex = compute_sha256_file(path);
    if (is_path_trusted(path, result.sha256_hex)) return {};
  }
  return result;
}

bool dg_standalone::core::scan_disk_scripts()
{
  if (!is_enabled() || !scan_scripts_at_startup()) return false;

  std::error_code ec;
  std::size_t total = 0;
  std::size_t flagged = 0;
  // Skip storage aliases of folders already scanned.
  std::unordered_set<std::string> scanned_directories;
  std::unordered_set<std::string> scanned_files;
  for (const auto& root : g_storage_roots) {
    for (const char* sub : { "monetloader", "moonloader" }) {
      const std::filesystem::path directory = root / sub;
      if (!std::filesystem::exists(directory, ec) || !std::filesystem::is_directory(directory, ec)) continue;
      if (!scanned_directories.insert(filesystem_object_identity(directory)).second) continue;
      for (std::filesystem::recursive_directory_iterator it(directory,
               std::filesystem::directory_options::skip_permission_denied, ec), end;
           it != end; it.increment(ec)) {
        if (ec) { ec.clear(); continue; }
        const auto path = it->path();
        if (it->is_directory(ec) && to_lower(path.filename().string()) == "lib") {
          it.disable_recursion_pending();
          continue;
        }
        if (!it->is_regular_file(ec)) continue;
        const std::string ext = to_lower(path.extension().string());
        if ((ext != ".lua" && ext != ".luac") || is_lib_path(path.generic_string())) continue;
        if (!scanned_files.insert(filesystem_object_identity(path)).second) continue;

        ++total;
        const auto result = inspect_file(path);
        if (!result.suspicious) continue;
        ++flagged;
        log_warn("Found a suspicious script '%s' (%s).", path.c_str(), result.reason.c_str());
        queue_script_unload(path.generic_string());
        if (result.urls.empty()) {
          report_suspicious_script(path.filename().string());
        } else {
          for (const auto& url : result.urls) record_script_url(url, path.generic_string());
        }
      }
    }
  }
  log_info("Startup scan complete: checked %zu scripts and flagged %zu as suspicious.", total, flagged);
  return true;
}

void dg_standalone::core::record_blocked_event(std::string_view source, std::uint16_t dialog_id, bool redacted_only)
{
  if (!is_enabled()) return;
  if (redacted_only) g_redacted_count.fetch_add(1, std::memory_order_relaxed);
  else g_blocked_count.fetch_add(1, std::memory_order_relaxed);
  bool log_ev = false;
  { std::lock_guard<std::mutex> l(g_state_mutex); log_ev = g_config.log_blocked_actions; }
  if (log_ev) {
    const char* action = redacted_only ? "Redacted an untrusted response for" : "Blocked an untrusted action for";
    log_warn("%s dialog #%u (source: '%.*s').", action, static_cast<unsigned>(dialog_id),
        static_cast<int>(source.size()), source.data() ? source.data() : "unknown");
  }
}

void dg_standalone::core::record_script_url(const detected_url& url, std::string_view context)
{
  if (!is_enabled() || url.url.empty() || is_url_exempt_from_detection(url.url)) return;
  const std::string source(context.empty() ? "unknown script" : context);
  const std::string key = url.url + "|" + source;
  bool is_new = false;
  {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    g_last_script_url = url.url;
    if (g_seen_script_urls.size() < 4096) is_new = g_seen_script_urls.insert(key).second;
  }
  if (!is_new) return;

  g_script_url_count.fetch_add(1, std::memory_order_relaxed);
  const std::string script_name = script_name_from_context(source);
  log_warn("Found a web address in '%s' (%s): %s.", script_name.c_str(),
      url.layer.empty() ? "script source" : url.layer.c_str(), url.url.c_str());
  send_script_url_notice(script_name, url.url);
  show_alert(true, "DialogGuard found a web address in a script.");
}

std::uint64_t dg_standalone::core::blocked_count() { return g_blocked_count.load(std::memory_order_relaxed); }
std::uint64_t dg_standalone::core::redacted_count() { return g_redacted_count.load(std::memory_order_relaxed); }
std::uint64_t dg_standalone::core::scanned_scripts_count() { return g_scanned_count.load(std::memory_order_relaxed); }
std::uint64_t dg_standalone::core::flagged_scripts_count() { return g_flagged_count.load(std::memory_order_relaxed); }
std::uint64_t dg_standalone::core::script_url_count() { return g_script_url_count.load(std::memory_order_relaxed); }
std::string dg_standalone::core::last_script_url() { std::lock_guard<std::mutex> l(g_state_mutex); return g_last_script_url; }
