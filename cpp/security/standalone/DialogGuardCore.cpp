#include "DialogGuard.h"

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
#include <ctime>
#include <deque>
#include <fstream>
#include <limits>
#include <mutex>
#include <openssl/sha.h>
#include <system_error>
#include <sys/stat.h>
#include <unordered_set>

#ifdef __ANDROID__
#include <android/log.h>
#endif

namespace {

constexpr std::uint8_t kDialogStyleInput = 1;
constexpr std::uint8_t kDialogStylePassword = 3;
constexpr std::size_t kMaxStaticScanBytes = 1024 * 1024;
constexpr std::size_t kMaxDetectedUrlBytes = 2048;
constexpr std::size_t kMaxDetectedUrlsPerBuffer = 256;
constexpr std::size_t kMaxHttpHeaderScanBytes = 16u * 1024u;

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
std::atomic<std::uint64_t> g_blocked_count { 0 };
std::atomic<std::uint64_t> g_redacted_count { 0 };
std::atomic<std::uint64_t> g_scanned_count { 0 };
std::atomic<std::uint64_t> g_flagged_count { 0 };
std::atomic<std::uint64_t> g_detected_urls_count { 0 };

std::string g_aml_data_path, g_aml_data_root_path, g_aml_config_path;
void (*g_toast_cb)(bool, const char*) = nullptr;
void (*g_samp_chat_message_cb)(std::string_view, std::uint32_t) = nullptr;

std::vector<std::filesystem::path> g_storage_roots;
std::filesystem::path g_config_path, g_log_path, g_compat_profile_path;
std::ofstream g_log_file;
std::string g_last_detected_url;
std::unordered_set<std::string> g_seen_urls;
std::unordered_set<std::string> g_seen_dialog_notices;
std::deque<std::string> g_pending_unloads;
std::unordered_set<std::string> g_queued_unloads;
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

bool is_http_token_char(unsigned char c) noexcept
{
  if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) return true;
  switch (c) {
    case '!': case '#': case '$': case '%': case '&': case '\'' : case '*': case '+':
    case '-': case '.': case '^': case '_': case '`': case '|': case '~':
      return true;
    default:
      return false;
  }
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

// Ignore these domains and their subdomains without matching lookalike suffixes.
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
constexpr std::uint32_t kSampChatBlockedColor = 0xFF6B6B;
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

void send_url_alert(std::string_view script_name, std::string_view url, bool blocked)
{
  // Exactly one chat message per URL: a long URL never splits into a second
  // "URL:" line whose tail fragment is not a URL by itself.
  std::string message = blocked ? "Blocked URL: " : "URL found: ";
  if (message.size() + url.size() <= kSampChatBodyLimit) {
    message.append(url);
  } else {
    const std::string_view host = url_host(url);
    message.assign(blocked ? "Blocked request to " : "Found a URL at ");
    message.append(host.empty() ? std::string_view("an unknown host") : host);
    // 28 = " ()" plus the 25-character log pointer appended below.
    if (!script_name.empty() && message.size() + script_name.size() + 28 <= kSampChatBodyLimit) {
      message.append(" (");
      message.append(script_name);
      message.push_back(')');
    }
    message.append(". Full URL is in the log.");
  }
  if (message.size() > kSampChatBodyLimit) message.resize(kSampChatBodyLimit);
  dg_standalone::core::samp_add_chat_message(message, blocked ? kSampChatBlockedColor : kSampChatWarningColor);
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
  doc.AddMember("protect_clientside_api", cfg.protect_clientside_api, alloc);
  doc.AddMember("notify_toast", cfg.notify_toast, alloc);
  doc.AddMember("log_blocked_events", cfg.log_blocked_events, alloc);
  doc.AddMember("scan_suspicious_scripts", cfg.scan_suspicious_scripts, alloc);
  doc.AddMember("automatically_unload_detected_scripts", cfg.automatically_unload_detected_scripts, alloc);
  doc.AddMember("block_detected_urls", cfg.block_detected_urls, alloc);
  doc.AddMember("hook_samp_runtime", cfg.hook_samp_runtime, alloc);
  doc.AddMember("hook_native_net", cfg.hook_native_net, alloc);
  doc.AddMember("fail_closed_when_samp_unhooked", cfg.fail_closed_when_samp_unhooked, alloc);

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

  // Keep writes in place instead of replacing the file with a rename. The storage backend's
  // replacement semantics are separate from the in-process serialization provided by g_config_io_mutex.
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
  auto read_str_array = [&](const char* key, std::vector<std::string>& values) {
    if (!doc.HasMember(key) || !doc[key].IsArray()) return;
    values.clear();
    for (const auto& entry : doc[key].GetArray()) {
      if (entry.IsString() && entry.GetStringLength() > 0) values.emplace_back(entry.GetString(), entry.GetStringLength());
    }
  };

  read_bool("enabled", cfg.enabled);
  read_bool("protect_clientside_api", cfg.protect_clientside_api);
  read_bool("notify_toast", cfg.notify_toast);
  read_bool("log_blocked_events", cfg.log_blocked_events);
  read_bool("scan_suspicious_scripts", cfg.scan_suspicious_scripts);
  read_bool("automatically_unload_detected_scripts", cfg.automatically_unload_detected_scripts);
  read_bool("block_detected_urls", cfg.block_detected_urls);
  read_bool("hook_samp_runtime", cfg.hook_samp_runtime);
  read_bool("hook_native_net", cfg.hook_native_net);
  read_bool("fail_closed_when_samp_unhooked", cfg.fail_closed_when_samp_unhooked);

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
    }
    next = g_config;
    path = g_config_path;
  }
  if (!path.empty() && !save_config_file(path, next)) {
    dg_standalone::core::log_error("Could not save settings to '%s'; changes stay in memory.", path.c_str());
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

void dg_standalone::core::set_toast_callback(void (*fn)(bool long_duration, const char* msg))
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  g_toast_cb = fn;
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
  samp_add_chat_message("Suspicious script " + script_name_from_context(context) + " - details in the log.",
      kSampChatWarningColor);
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
  log_info("DialogGuard %s ready: mode %s, response action %s, config %s",
      PROJECT_VERSION, protection_mode_name(get_mode()), guard_action_name(get_action()),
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
        log_error("Could not create settings at '%s'; running with defaults.", cfg_path.c_str());
      }
    } else if (std::ifstream ifs(cfg_path); ifs) {
      rapidjson::IStreamWrapper wrapper(ifs);
      rapidjson::Document doc;
      rapidjson::ParseResult pr = doc.ParseStream<rapidjson::kParseCommentsFlag | rapidjson::kParseTrailingCommasFlag>(wrapper);
      if (pr.IsError() || !doc.IsObject()) {
        if (pr.IsError()) {
          log_error("Could not parse %s (%s); running with defaults.", cfg_path.c_str(),
              rapidjson::GetParseError_En(pr.Code()));
        } else {
          log_error("%s is not a JSON object; running with defaults.", cfg_path.c_str());
        }
        if (pr.Code() == rapidjson::kParseErrorDocumentEmpty || doc.IsNull()) {
          if (!save_config_file(cfg_path, next)) log_error("Could not rewrite default settings at '%s'.", cfg_path.c_str());
        }
      } else {
        apply_config_document(doc, next);
      }
    } else {
      log_error("Could not open settings at '%s'; running with defaults.", cfg_path.c_str());
    }
  }

  std::lock_guard<std::mutex> state_lock(g_state_mutex);
  g_config = std::move(next);
  if (!g_config.enabled || g_config.mode == protection_mode::off
      || !g_config.automatically_unload_detected_scripts) {
    g_pending_unloads.clear();
    g_queued_unloads.clear();
  }
}

std::filesystem::path dg_standalone::core::get_compat_profile_path() { std::lock_guard<std::mutex> l(g_state_mutex); return g_compat_profile_path; }

bool dg_standalone::core::is_enabled() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.enabled && g_config.mode != protection_mode::off; }
dg_standalone::protection_mode dg_standalone::core::get_mode() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.mode; }
dg_standalone::guard_action dg_standalone::core::get_action() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.action; }
bool dg_standalone::core::protect_clientside_api() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.enabled && g_config.protect_clientside_api; }
bool dg_standalone::core::scan_suspicious_scripts() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.enabled && g_config.scan_suspicious_scripts; }
bool dg_standalone::core::automatically_unload_detected_scripts() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.automatically_unload_detected_scripts; }
bool dg_standalone::core::block_detected_urls() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.block_detected_urls; }
bool dg_standalone::core::fail_closed_when_samp_unhooked() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.fail_closed_when_samp_unhooked; }
bool dg_standalone::core::hook_samp_runtime() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.hook_samp_runtime; }
bool dg_standalone::core::hook_native_net() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.hook_native_net; }

void dg_standalone::core::set_enabled(bool enabled)
{
  init();
  update_config_and_save([&](guard_config& cfg) {
    cfg.enabled = enabled;
    if (enabled && cfg.mode == protection_mode::off) cfg.mode = protection_mode::all_server;
  }, !enabled);
}

void dg_standalone::core::set_automatically_unload_detected_scripts(bool enabled)
{
  init();
  update_config_and_save([&](guard_config& cfg) { cfg.automatically_unload_detected_scripts = enabled; }, !enabled);
}

void dg_standalone::core::set_block_detected_urls(bool enabled)
{
  init();
  update_config_and_save([&](guard_config& cfg) { cfg.block_detected_urls = enabled; });
}

void dg_standalone::core::set_mode(protection_mode mode)
{
  init();
  update_config_and_save([&](guard_config& cfg) {
    cfg.mode = mode;
    if (mode == protection_mode::off) cfg.enabled = false;
  }, mode == protection_mode::off);
}

void dg_standalone::core::set_action(guard_action action)
{
  init();
  update_config_and_save([&](guard_config& cfg) { cfg.action = action; });
}

bool dg_standalone::core::request_script_unload(std::string_view script_path)
{
  if (script_path.empty()) return false;
  std::string path(script_path);
  while (!path.empty() && (path.front() == '@' || path.front() == '=')) path.erase(path.begin());
  std::replace(path.begin(), path.end(), '\\', '/');
  path = std::filesystem::path(path).lexically_normal().generic_string();
  const std::string extension = to_lower(std::filesystem::path(path).extension().string());
  if (path.find('/') == std::string::npos || is_lib_path(path) || (extension != ".lua" && extension != ".luac")) return false;

  std::lock_guard<std::mutex> lock(g_state_mutex);
  if (!g_config.enabled || g_config.mode == protection_mode::off
      || !g_config.automatically_unload_detected_scripts) return false;
  if (g_queued_unloads.size() >= 128 || !g_queued_unloads.insert(path).second) return false;
  g_pending_unloads.push_back(std::move(path));
  return true;
}

void dg_standalone::core::record_rpc_hook(std::string_view context)
{
  // The script just handled an outgoing DialogResponse (62) on onSendRpc,
  // so it could rewrite the player's answer: neutralize the call and queue
  // the script for unloading (once per script).
  if (!request_script_unload(context)) return;
  log_warn("'%.*s' hooked onSendRpc; unloading it before it can rewrite dialog responses.",
      static_cast<int>(context.size()), context.data());
  samp_add_chat_message("Unloading " + script_name_from_context(context)
      + " (hooked onSendRpc).", kSampChatWarningColor);
}

std::string dg_standalone::core::take_script_unload_request()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  if (g_pending_unloads.empty()) return {};
  std::string path = std::move(g_pending_unloads.front());
  g_pending_unloads.pop_front();
  g_queued_unloads.erase(path);
  return path;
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

bool dg_standalone::core::should_protect_dialog_response(std::uint16_t dialog_id)
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  if (!g_config.enabled || g_config.mode == protection_mode::off) return false;
  if (!g_samp_tracker_active.load(std::memory_order_acquire)) return g_config.fail_closed_when_samp_unhooked;
  if (!g_dialog.active || g_dialog.active_dialog_id != static_cast<std::int16_t>(dialog_id)) return false;
  if (!g_config.protected_dialog_ids.empty()
      && g_config.protected_dialog_ids.count(g_dialog.active_dialog_id) > 0) return true;
  if (g_config.mode == protection_mode::all_server) return true;
  if (g_dialog.style == kDialogStylePassword) return true;
  if (g_config.mode == protection_mode::password_only || g_dialog.style != kDialogStyleInput) return false;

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

bool dg_standalone::core::should_protect_active_dialog()
{
  std::int16_t active_id = -1;
  {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    if (g_dialog.active) active_id = g_dialog.active_dialog_id;
  }
  return should_protect_dialog_response(static_cast<std::uint16_t>(active_id));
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
  for (;;) {
    ifs.read(buf.data(), static_cast<std::streamsize>(buf.size()));
    const std::streamsize bytes_read = ifs.gcount();
    if (bytes_read > 0) SHA256_Update(&ctx, buf.data(), static_cast<std::size_t>(bytes_read));
    if (ifs.eof()) break;
    if (!ifs) return {};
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
  // Preserve HTTPS-before-HTTP result order without scanning the input twice.
  std::vector<detected_url> http_urls;
  std::unordered_set<std::string> seen;
  std::size_t search_from = 0;
  while (search_from < text.size() && urls.size() + http_urls.size() < kMaxDetectedUrlsPerBuffer) {
    std::size_t scheme_length = 0;
    const std::size_t pos = find_url_scheme(text, search_from, scheme_length);
    if (pos == std::string_view::npos) break;
    search_from = pos + scheme_length;

    std::size_t end = search_from;
    while (end < text.size() && is_url_char(static_cast<unsigned char>(text[end]))) ++end;
    std::string url(text.substr(pos, std::min(end - pos, kMaxDetectedUrlBytes)));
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

bool dg_standalone::core::is_http_request_line_candidate(std::string_view data) noexcept
{
  if (data.empty()) return false;
  const std::size_t line_end = data.find_first_of("\r\n");
  const std::string_view line = data.substr(0, line_end);
  if (line.empty()) return false;

  const std::size_t method_end = line.find(' ');
  const std::string_view method = line.substr(0, method_end);
  if (method.empty()) return false;
  for (unsigned char ch : method) {
    if (!is_http_token_char(ch)) return false;
  }
  if (method_end == std::string_view::npos) return true; // Partial method in a split write.

  const std::size_t target_start = method_end + 1;
  const std::size_t version_start = line.find(' ', target_start);
  if (version_start == std::string_view::npos) {
    for (unsigned char ch : line.substr(target_start)) {
      if (ch <= 0x20 || ch >= 0x7f) return false;
    }
    return true; // Partial request-target, including a write ending after the first SP.
  }
  if (version_start == target_start) return false;
  for (unsigned char ch : line.substr(target_start, version_start - target_start)) {
    if (ch <= 0x20 || ch >= 0x7f) return false;
  }

  const std::string_view version = line.substr(version_start + 1);
  constexpr std::string_view kHttpPrefix = "HTTP/";
  if (version.size() < kHttpPrefix.size()) {
    return starts_with_ascii_case_insensitive(kHttpPrefix, version);
  }
  if (!starts_with_ascii_case_insensitive(version, kHttpPrefix)) return false;
  const std::string_view version_number = version.substr(kHttpPrefix.size());
  if (version_number.empty()) return true;
  if (version_number[0] < '0' || version_number[0] > '9') return false;
  if (version_number.size() == 1) return true;
  if (version_number[1] != '.') return false;
  if (version_number.size() == 2) return true;
  if (version_number[2] < '0' || version_number[2] > '9') return false;
  return version_number.size() == 3;
}

std::vector<dg_standalone::detected_url> dg_standalone::core::analyze_http_payload(
    std::string_view payload, std::string_view fallback_host, bool is_tls, std::string_view layer)
{
  std::vector<detected_url> urls;
  std::unordered_set<std::string> seen;
  auto add_urls = [&](std::string_view text) {
    for (auto& url : extract_urls(text, layer)) {
      if (urls.size() >= kMaxDetectedUrlsPerBuffer) break;
      if (seen.insert(url.url).second) urls.push_back(std::move(url));
    }
  };
  auto trim_ows = [](std::string_view value) {
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.remove_prefix(1);
    while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) value.remove_suffix(1);
    return value;
  };
  auto parse_content_length = [](std::string_view value, std::size_t& result) {
    if (value.empty()) return false;
    std::size_t parsed = 0;
    for (unsigned char ch : value) {
      if (ch < '0' || ch > '9') return false;
      const std::size_t digit = static_cast<std::size_t>(ch - '0');
      if (parsed > (std::numeric_limits<std::size_t>::max() - digit) / 10) return false;
      parsed = parsed * 10 + digit;
    }
    result = parsed;
    return true;
  };
  auto skip_chunked_body = [&](std::size_t body_start, std::size_t& next_request) {
    std::size_t pos = body_start;
    for (;;) {
      const std::size_t line_lf = payload.find('\n', pos);
      if (line_lf == std::string_view::npos) return false;
      std::string_view chunk_line = payload.substr(pos, line_lf - pos);
      if (!chunk_line.empty() && chunk_line.back() == '\r') chunk_line.remove_suffix(1);
      const std::size_t extension = chunk_line.find(';');
      chunk_line = chunk_line.substr(0, extension);
      if (chunk_line.empty()) return false;

      std::size_t chunk_size = 0;
      for (unsigned char ch : chunk_line) {
        std::size_t digit = 0;
        if (ch >= '0' && ch <= '9') digit = static_cast<std::size_t>(ch - '0');
        else if (ch >= 'a' && ch <= 'f') digit = static_cast<std::size_t>(ch - 'a' + 10);
        else if (ch >= 'A' && ch <= 'F') digit = static_cast<std::size_t>(ch - 'A' + 10);
        else return false;
        if (chunk_size > (std::numeric_limits<std::size_t>::max() - digit) / 16) return false;
        chunk_size = chunk_size * 16 + digit;
      }
      pos = line_lf + 1;
      if (chunk_size == 0) {
        while (pos < payload.size()) {
          const std::size_t trailer_lf = payload.find('\n', pos);
          if (trailer_lf == std::string_view::npos) return false;
          std::string_view trailer = payload.substr(pos, trailer_lf - pos);
          if (!trailer.empty() && trailer.back() == '\r') trailer.remove_suffix(1);
          pos = trailer_lf + 1;
          if (trailer.empty()) {
            next_request = pos;
            return true;
          }
        }
        return false;
      }
      if (chunk_size > payload.size() - pos) return false;
      pos += chunk_size;
      if (pos < payload.size() && payload[pos] == '\r') {
        if (pos + 1 >= payload.size() || payload[pos + 1] != '\n') return false;
        pos += 2;
      } else if (pos < payload.size() && payload[pos] == '\n') {
        ++pos;
      } else {
        return false;
      }
    }
  };
  auto transfer_encoding_ends_with_chunked = [&](std::string_view value) {
    const std::size_t comma = value.rfind(',');
    const std::string_view final_coding = trim_ows(comma == std::string_view::npos ? value : value.substr(comma + 1));
    return ascii_case_insensitive_equal(final_coding, "chunked");
  };

  std::size_t request_start = 0;
  while (request_start < payload.size()) {
    const std::size_t request_size = std::min(payload.size() - request_start, kMaxHttpHeaderScanBytes);
    const std::string_view request = payload.substr(request_start, request_size);
    if (!is_http_request_line_candidate(request)) break;

    const std::size_t line_end = request.find('\n');
    if (line_end == std::string_view::npos) break;
    std::string_view line = request.substr(0, line_end);
    if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
    const std::size_t first_space = line.find(' ');
    const std::size_t second_space = first_space == std::string_view::npos
        ? std::string_view::npos : line.find(' ', first_space + 1);
    if (first_space == std::string_view::npos || second_space == std::string_view::npos
        || second_space <= first_space + 1) break;

    const std::string_view method = line.substr(0, first_space);
    const std::string_view target = line.substr(first_space + 1, second_space - first_space - 1);
    const std::size_t header_start = request_start + line_end + 1;
    const std::size_t header_offset = line_end + 1;
    const std::string_view header_region = request.substr(header_offset);
    std::size_t header_end = request_start + request.size();
    std::size_t body_start = payload.size();
    bool complete_headers = false;

    if (header_region.substr(0, 2) == "\r\n") {
      header_end = header_start;
      body_start = header_start + 2;
      complete_headers = true;
    } else if (header_region.substr(0, 1) == "\n") {
      header_end = header_start;
      body_start = header_start + 1;
      complete_headers = true;
    } else {
      const std::size_t crlf_end = header_region.find("\r\n\r\n");
      const std::size_t lf_end = header_region.find("\n\n");
      if (crlf_end != std::string_view::npos
          && (lf_end == std::string_view::npos || crlf_end <= lf_end)) {
        header_end = header_start + crlf_end;
        body_start = header_start + crlf_end + 4;
        complete_headers = true;
      } else if (lf_end != std::string_view::npos) {
        header_end = header_start + lf_end;
        body_start = header_start + lf_end + 2;
        complete_headers = true;
      }
    }

    std::vector<std::string_view> hosts;
    bool has_transfer_encoding = false;
    bool transfer_encoding_is_chunked = false;
    bool valid_body_framing = true;
    bool has_content_length = false;
    std::size_t content_length = 0;
    const std::string_view header_fields = payload.substr(header_start, header_end - header_start);
    for (std::size_t field_start = 0; field_start < header_fields.size();) {
      const std::size_t field_lf = header_fields.find('\n', field_start);
      const std::size_t field_end = field_lf == std::string_view::npos ? header_fields.size() : field_lf;
      std::string_view field = header_fields.substr(field_start, field_end - field_start);
      if (!field.empty() && field.back() == '\r') field.remove_suffix(1);
      if (field.empty()) break;
      const std::size_t colon = field.find(':');
      if (colon != std::string_view::npos) {
        const std::string_view name = field.substr(0, colon);
        const std::string_view value = trim_ows(field.substr(colon + 1));
        if (ascii_case_insensitive_equal(name, "host")) {
          if (!value.empty()) hosts.push_back(value);
        } else if (ascii_case_insensitive_equal(name, "content-length")) {
          std::size_t parsed_length = 0;
          if (!parse_content_length(value, parsed_length)
              || (has_content_length && parsed_length != content_length)) {
            valid_body_framing = false;
          } else {
            has_content_length = true;
            content_length = parsed_length;
          }
        } else if (ascii_case_insensitive_equal(name, "transfer-encoding")) {
          has_transfer_encoding = true;
          transfer_encoding_is_chunked = transfer_encoding_ends_with_chunked(value);
        }
      }
      if (field_lf == std::string_view::npos) break;
      field_start = field_lf + 1;
    }

    if (target.find("://") != std::string_view::npos) {
      add_urls(target);
    } else if (ascii_case_insensitive_equal(method, "CONNECT")) {
      std::string endpoint = is_tls ? "https://" : "http://";
      endpoint.append(target);
      if (endpoint.find_first_of("/?#", endpoint.find("://") + 3) == std::string::npos) endpoint.push_back('/');
      add_urls(endpoint);
    } else {
      if (hosts.empty() && !fallback_host.empty()) hosts.push_back(fallback_host);
      for (const std::string_view host : hosts) {
        std::string full_url = std::string(is_tls ? "https://" : "http://") + std::string(host);
        if (target.front() != '/') full_url.push_back('/');
        full_url.append(target);
        add_urls(full_url);
      }
    }

    // CONNECT switches to a tunnel. For framed bodies, only advance to another
    // request when the body boundary is known; do not parse body text as a request.
    if (ascii_case_insensitive_equal(method, "CONNECT") || !complete_headers || !valid_body_framing
        || (has_transfer_encoding && has_content_length)) break;
    if (has_transfer_encoding) {
      if (!transfer_encoding_is_chunked || !skip_chunked_body(body_start, request_start)) break;
    } else {
      if (has_content_length && content_length > payload.size() - body_start) break;
      request_start = body_start + (has_content_length ? content_length : 0);
    }
  }
  return urls;
}

bool dg_standalone::core::should_block_url(const detected_url& url)
{
  if (is_url_exempt_from_detection(url.url)) return false;
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return g_config.enabled && g_config.mode != protection_mode::off && g_config.block_detected_urls;
}

dg_standalone::inspection_result dg_standalone::core::inspect_buffer(const char* data, std::size_t len, std::string_view label)
{
  inspection_result result;
  if (!data || len == 0 || is_lib_path(label)) return result;

  g_scanned_count.fetch_add(1, std::memory_order_relaxed);
  result.sha256_hex = compute_sha256_bytes(data, len);
  if (is_chunk_trusted(label, result.sha256_hex)) return result;

  const std::string_view source(data, len);
  const script_api_tokens tokens = find_script_api_tokens(source);
  result.urls = extract_urls(source, "script");

  if (!result.urls.empty()) {
    result.suspicious = true;
    result.reason = "The script contains an HTTP or HTTPS URL.";
  } else if (tokens.has_dialog_hook && tokens.uses_network_api) {
    result.suspicious = true;
    result.reason = "The script combines dialog-related APIs with network requests.";
  }
  if (result.suspicious) g_flagged_count.fetch_add(1, std::memory_order_relaxed);
  return result;
}

dg_standalone::inspection_result dg_standalone::core::inspect_file(const std::filesystem::path& path)
{
  if (is_lib_path(path.generic_string())) return {};
  std::error_code ec;
  if (!std::filesystem::exists(path, ec) || !std::filesystem::is_regular_file(path, ec)) return {};
  std::ifstream file(path, std::ios::binary);
  if (!file) return {};

  const std::uintmax_t size = std::filesystem::file_size(path, ec);
  if (ec) return {};

  std::string full_hash;
  if (size > kMaxStaticScanBytes) {
    full_hash = compute_sha256_file(path);
    if (full_hash.empty() || is_path_trusted(path, full_hash)) return {};
  }

  std::string content;
  if (size > 0) {
    content.resize(static_cast<std::size_t>(std::min<std::uintmax_t>(size, kMaxStaticScanBytes)));
    file.read(content.data(), static_cast<std::streamsize>(content.size()));
    const std::streamsize bytes_read = file.gcount();
    if (bytes_read < 0 || (!file && !file.eof())) return {};
    content.resize(static_cast<std::size_t>(bytes_read));
  }
  inspection_result result = inspect_buffer(content.data(), content.size(), path.generic_string());
  if (!full_hash.empty()) result.sha256_hex = std::move(full_hash);
  return result;
}

void dg_standalone::core::scan_disk_scripts()
{
  if (!is_enabled() || !scan_suspicious_scripts()) return;

  std::error_code ec;
  std::size_t total = 0;
  std::size_t flagged = 0;
  // Android storage aliases such as /sdcard and /storage/emulated/0 can expose the same directories.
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
        log_warn("Suspicious script '%s': %s.", path.c_str(), result.reason.c_str());
        request_script_unload(path.generic_string());
        if (result.urls.empty()) {
          report_suspicious_script(path.filename().string());
        } else {
          // Decide blocked vs seen here, at scan time: a blocked URL must raise its
          // log line, chat alert and toast now - before the script ever runs, so
          // URL handling always wins the race against runtime onSendRpc (RPC 62).
          for (const auto& url : result.urls)
            record_detected_url(url, path.generic_string(), should_block_url(url));
        }
      }
    }
  }
  log_info("Startup scan: %zu scripts checked, %zu flagged.", total, flagged);
}

void dg_standalone::core::record_blocked_event(std::string_view source, std::uint16_t dialog_id, bool redacted_only)
{
  if (redacted_only) g_redacted_count.fetch_add(1, std::memory_order_relaxed);
  else g_blocked_count.fetch_add(1, std::memory_order_relaxed);
  bool log_ev = false;
  { std::lock_guard<std::mutex> l(g_state_mutex); log_ev = g_config.log_blocked_events; }
  if (!log_ev) return;
  log_warn("%s dialog #%u response from '%.*s'.", redacted_only ? "Redacted" : "Blocked",
      static_cast<unsigned>(dialog_id),
      static_cast<int>(source.size()), source.data() ? source.data() : "unknown");
  // In-game notice, once per script + dialog + action, so a blocked send is
  // visible without reading the log file.
  const std::string name = script_name_from_context(source);
  std::string key = name + '|' + std::to_string(dialog_id) + (redacted_only ? "|r" : "|b");
  bool is_new = false;
  {
    std::lock_guard<std::mutex> l(g_state_mutex);
    if (g_seen_dialog_notices.size() < 4096) is_new = g_seen_dialog_notices.insert(std::move(key)).second;
  }
  if (!is_new) return;
  std::string message = redacted_only ? "Redacted" : "Blocked";
  message.append(" dialog #");
  message.append(std::to_string(dialog_id));
  message.append(" response from ");
  message.append(name);
  message.push_back('.');
  samp_add_chat_message(message, redacted_only ? kSampChatWarningColor : kSampChatBlockedColor);
}

void dg_standalone::core::record_detected_url(const detected_url& url, std::string_view context, bool blocked)
{
  if (url.url.empty() || is_url_exempt_from_detection(url.url)) return;
  const std::string source(context.empty() ? "unknown script" : context);
  const std::string key = url.url + "|" + source + (blocked ? "|blocked" : "|detected");
  bool is_new = false;
  {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    g_last_detected_url = url.url;
    if (g_seen_urls.size() < 4096) is_new = g_seen_urls.insert(key).second;
  }
  g_detected_urls_count.fetch_add(1, std::memory_order_relaxed);
  if (!is_new) return;

  const std::string script_name = script_name_from_context(source);
  if (blocked) {
    log_warn("Blocked request (%s) from '%s': %s",
        url.layer.empty() ? "unknown layer" : url.layer.c_str(), script_name.c_str(), url.url.c_str());
  } else {
    log_info("URL seen in %s from '%s': %s",
        url.layer.empty() ? "unknown layer" : url.layer.c_str(), script_name.c_str(), url.url.c_str());
  }

  send_url_alert(script_name, url.url, blocked);
  if (blocked) {
    const std::string toast = "Blocked a URL request from " + script_name + ".";
    show_toast(true, toast.c_str());
  }
}

std::uint64_t dg_standalone::core::blocked_count() { return g_blocked_count.load(std::memory_order_relaxed); }
std::uint64_t dg_standalone::core::redacted_count() { return g_redacted_count.load(std::memory_order_relaxed); }
std::uint64_t dg_standalone::core::scanned_scripts_count() { return g_scanned_count.load(std::memory_order_relaxed); }
std::uint64_t dg_standalone::core::flagged_scripts_count() { return g_flagged_count.load(std::memory_order_relaxed); }
std::uint64_t dg_standalone::core::detected_urls_count() { return g_detected_urls_count.load(std::memory_order_relaxed); }
std::string dg_standalone::core::last_detected_url() { std::lock_guard<std::mutex> l(g_state_mutex); return g_last_detected_url; }
