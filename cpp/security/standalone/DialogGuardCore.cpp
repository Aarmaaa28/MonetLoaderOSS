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
#include <cstdlib>
#include <cstring>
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
std::mutex g_log_mutex;

dg_standalone::guard_config g_config {};
struct {
  bool active { false };
  bool server_originated { false };
  bool clientside { false };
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
std::atomic<std::uint64_t> g_detected_urls_count { 0 };

std::string g_aml_data_path, g_aml_data_root_path, g_aml_config_path;
void (*g_toast_cb)(bool, const char*) = nullptr;
void (*g_samp_chat_message_cb)(std::string_view, std::uint32_t) = nullptr;

std::vector<std::filesystem::path> g_storage_roots;
std::filesystem::path g_config_path, g_log_path, g_compat_profile_path;
std::ofstream g_log_file;
std::string g_last_detected_url;
std::unordered_set<std::string> g_seen_urls;
std::deque<std::string> g_pending_unloads;
std::unordered_set<std::string> g_queued_unloads;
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
      && c != '{' && c != '}' && c != '('
      && c != ')' && c != ',' && c != ';' && c != '\\';
}

// Ignore these domains and their subdomains without matching lookalike suffixes.
bool is_url_exempt_from_detection(std::string_view url)
{
  const std::size_t scheme_end = url.find("://");
  if (scheme_end == std::string_view::npos) return false;

  const std::size_t authority_begin = scheme_end + 3;
  const std::size_t authority_end = url.find_first_of("/?#", authority_begin);
  std::string_view authority = url.substr(authority_begin,
      authority_end == std::string_view::npos ? std::string_view::npos : authority_end - authority_begin);
  if (const std::size_t userinfo_end = authority.rfind('@'); userinfo_end != std::string_view::npos)
    authority.remove_prefix(userinfo_end + 1);
  if (authority.empty() || authority.front() == '[') return false;

  const std::size_t port_begin = authority.find(':');
  std::string_view host = authority.substr(0, port_begin);
  while (!host.empty() && host.back() == '.') host.remove_suffix(1);
  const std::string normalized_host = to_lower(host);
  for (const std::string_view domain : { "wearedevs.net", "luaobfuscator.com" }) {
    if (normalized_host == domain) return true;
    if (normalized_host.size() > domain.size()
        && normalized_host.compare(normalized_host.size() - domain.size(), domain.size(), domain) == 0
        && normalized_host[normalized_host.size() - domain.size() - 1] == '.') return true;
  }
  return false;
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

std::string scan_file_identity(const std::filesystem::path& path)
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
  const std::string lead = blocked ? "Blocked a URL request from " : "Detected a URL in ";
  const std::uint32_t color = blocked ? kSampChatBlockedColor : kSampChatWarningColor;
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

std::vector<std::string> default_keywords()
{
  return {
    "password", "pass", "passwd", "pwd", "sandi", "kata sandi", "pin",
    "kode", "code", "otp", "secret", "rahasia", "token", "auth", "login",
    "register", "daftar", "verifikasi", "verify", "2fa", "bank", "rekening",
    "email", "gmail", "parol", "vhod", "parol'"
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
  doc.AddMember("dialog_protection_mode", rapidjson::Value(mode_to_str(cfg.mode), alloc), alloc);
  doc.AddMember("dialog_action", rapidjson::Value(action_to_str(cfg.action), alloc), alloc);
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
void update_config(Change&& change)
{
  dg_standalone::guard_config next;
  std::filesystem::path path;
  {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    change(g_config);
    next = g_config;
    path = g_config_path;
  }
  if (!path.empty()) write_config_file(path, next);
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
  samp_add_chat_message("A suspicious script was found: " + script_name_from_context(context) + ".",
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
  }

  reload_config();
  log_info("DialogGuard initialized (mode=%s, action=%s, config=%s)",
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
        log_error("Invalid DialogGuard.json (%s); using defaults", rapidjson::GetParseError_En(pr.Code()));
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
std::filesystem::path dg_standalone::core::get_log_path() { std::lock_guard<std::mutex> l(g_state_mutex); return g_log_path; }
std::filesystem::path dg_standalone::core::get_config_path() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config_path; }

bool dg_standalone::core::is_enabled() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.enabled && g_config.mode != protection_mode::off; }
dg_standalone::protection_mode dg_standalone::core::get_mode() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.mode; }
dg_standalone::guard_action dg_standalone::core::get_action() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.action; }
bool dg_standalone::core::protect_clientside_api() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.enabled && g_config.protect_clientside_api; }
bool dg_standalone::core::log_security_events() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.log_blocked_events; }
bool dg_standalone::core::scan_suspicious_scripts() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.enabled && g_config.scan_suspicious_scripts; }
bool dg_standalone::core::automatically_unload_detected_scripts() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.automatically_unload_detected_scripts; }
bool dg_standalone::core::block_detected_urls() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.block_detected_urls; }
bool dg_standalone::core::fail_closed_when_samp_unhooked() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.fail_closed_when_samp_unhooked; }
bool dg_standalone::core::hook_samp_runtime() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.hook_samp_runtime; }
bool dg_standalone::core::hook_native_net() { std::lock_guard<std::mutex> l(g_state_mutex); return g_config.hook_native_net; }

void dg_standalone::core::set_enabled(bool enabled)
{
  init();
  update_config([&](guard_config& cfg) {
    cfg.enabled = enabled;
    if (enabled && cfg.mode == protection_mode::off) cfg.mode = protection_mode::all_server;
  });
  if (!enabled) {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    g_pending_unloads.clear();
    g_queued_unloads.clear();
  }
}

void dg_standalone::core::set_automatically_unload_detected_scripts(bool enabled)
{
  init();
  update_config([&](guard_config& cfg) { cfg.automatically_unload_detected_scripts = enabled; });
  if (!enabled) {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    g_pending_unloads.clear();
    g_queued_unloads.clear();
  }
}

void dg_standalone::core::set_block_detected_urls(bool enabled)
{
  init();
  update_config([&](guard_config& cfg) { cfg.block_detected_urls = enabled; });
}

void dg_standalone::core::set_mode(protection_mode mode)
{
  init();
  update_config([&](guard_config& cfg) {
    cfg.mode = mode;
    if (mode == protection_mode::off) cfg.enabled = false;
  });
  if (mode == protection_mode::off) {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    g_pending_unloads.clear();
    g_queued_unloads.clear();
  }
}

void dg_standalone::core::set_action(guard_action action)
{
  init();
  update_config([&](guard_config& cfg) { cfg.action = action; });
}

void dg_standalone::core::request_script_unload(std::string_view script_path)
{
  if (script_path.empty() || !is_enabled() || !automatically_unload_detected_scripts()) return;
  std::string path(script_path);
  while (!path.empty() && (path.front() == '@' || path.front() == '=')) path.erase(path.begin());
  std::replace(path.begin(), path.end(), '\\', '/');
  path = std::filesystem::path(path).lexically_normal().generic_string();
  const std::string extension = to_lower(std::filesystem::path(path).extension().string());
  if (path.find('/') == std::string::npos || is_lib_path(path) || (extension != ".lua" && extension != ".luac")) return;

  std::lock_guard<std::mutex> lock(g_state_mutex);
  if (g_queued_unloads.size() >= 128 || !g_queued_unloads.insert(path).second) return;
  g_pending_unloads.push_back(std::move(path));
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
  g_dialog.clientside = false;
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

void dg_standalone::core::set_dialog_clientside(bool clientside)
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  if (clientside && g_dialog.active && g_dialog.server_originated) return;
  g_dialog.clientside = clientside;
  if (clientside) g_dialog.server_originated = false;
}

bool dg_standalone::core::should_protect_active_dialog()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  if (!g_config.enabled || g_config.mode == protection_mode::off) return false;
  if (!g_samp_tracker_active.load(std::memory_order_acquire)) return g_config.fail_closed_when_samp_unhooked;
  if (g_dialog.clientside && !g_dialog.server_originated) return false;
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
  std::unordered_set<std::string> seen;
  const std::string lower = to_lower(text);
  for (const std::string_view scheme : { "https://", "http://" }) {
    for (std::size_t pos = lower.find(scheme); pos != std::string::npos; pos = lower.find(scheme, pos + scheme.size())) {
      std::size_t end = pos + scheme.size();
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
      const std::size_t host_start = url.find("://") + 3;
      const std::size_t host_end = url.find_first_of("/?#", host_start);
      const std::size_t host_size = (host_end == std::string::npos ? url.size() : host_end) - host_start;
      if (host_size == 0 || url.size() <= scheme.size() || is_url_exempt_from_detection(url)
          || !seen.insert(url).second) continue;
      urls.push_back({ std::move(url), std::string(layer) });
    }
  }
  return urls;
}

std::vector<dg_standalone::detected_url> dg_standalone::core::analyze_http_payload(
    std::string_view payload, std::string_view fallback_host, bool is_tls, std::string_view layer)
{
  std::vector<detected_url> urls;
  std::unordered_set<std::string> seen;
  auto add_urls = [&](std::string_view text) {
    for (auto& url : extract_urls(text, layer)) {
      if (seen.insert(url.url).second) urls.push_back(std::move(url));
    }
  };

  const std::size_t line_end = payload.find('\n');
  if (line_end != std::string_view::npos) {
    std::string_view line = payload.substr(0, line_end);
    if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
    const std::size_t first_space = line.find(' ');
    const std::size_t second_space = first_space == std::string_view::npos
        ? std::string_view::npos : line.find(' ', first_space + 1);
    if (first_space != std::string_view::npos && second_space != std::string_view::npos && second_space > first_space + 1) {
      const std::string_view target = line.substr(first_space + 1, second_space - first_space - 1);
      if (target.find("://") != std::string_view::npos) {
        add_urls(target);
      } else {
        const std::string lower = to_lower(payload.substr(0, std::min<std::size_t>(payload.size(), 4096)));
        std::size_t host_pos = lower.find("\nhost:");
        std::size_t value_start = host_pos == std::string::npos ? std::string::npos : host_pos + 6;
        if (host_pos == std::string::npos && lower.rfind("host:", 0) == 0) value_start = 5;
        std::string host;
        if (value_start != std::string::npos) {
          while (value_start < payload.size() && (payload[value_start] == ' ' || payload[value_start] == '\t')) ++value_start;
          std::size_t value_end = value_start;
          while (value_end < payload.size() && payload[value_end] != '\r' && payload[value_end] != '\n') ++value_end;
          host.assign(payload.substr(value_start, value_end - value_start));
        } else {
          host.assign(fallback_host);
        }
        if (!host.empty()) {
          std::string full_url = std::string(is_tls ? "https://" : "http://") + host;
          if (target.front() != '/') full_url.push_back('/');
          full_url.append(target);
          add_urls(full_url);
        }
      }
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

  const std::string_view source(data, std::min(len, kMaxStaticScanBytes));
  const std::string lower = to_lower(source);
  result.has_dialog_hook = contains_any(lower, {
      "onsendrpc", "onsenddialogresponse", "samphasdialogrespond",
      "sampsetdialogclientside", "sampgetcurrentdialogeditboxtext"
  });
  result.uses_network_api = contains_any(lower, {
      "asynchttprequest", "http.request", "socket.http", "ssl.https", "requests.get",
      "requests.post", "socket:send", "ffi.C.send"
  });
  result.urls = extract_urls(source, "script");

  if (!result.urls.empty()) {
    result.suspicious = true;
    result.reason = "The script contains a URL.";
  } else if (result.has_dialog_hook && result.uses_network_api) {
    result.suspicious = true;
    result.reason = "The script combines dialog access with network requests.";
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

void dg_standalone::core::scan_disk_scripts()
{
  if (!is_enabled() || !scan_suspicious_scripts()) return;

  std::error_code ec;
  std::size_t total = 0;
  std::size_t flagged = 0;
  // Android storage aliases such as /sdcard and /storage/emulated/0 can expose the same files.
  std::unordered_set<std::string> scanned_paths;
  for (const auto& root : g_storage_roots) {
    for (const char* sub : { "monetloader", "moonloader" }) {
      const std::filesystem::path directory = root / sub;
      if (!std::filesystem::exists(directory, ec) || !std::filesystem::is_directory(directory, ec)) continue;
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
        if (!scanned_paths.insert(scan_file_identity(path)).second) continue;

        ++total;
        const auto result = inspect_file(path);
        if (!result.suspicious) continue;
        ++flagged;
        log_warn("Found a suspicious script '%s' (%s).", path.c_str(), result.reason.c_str());
        request_script_unload(path.generic_string());
        if (result.urls.empty()) {
          report_suspicious_script(path.filename().string());
        } else {
          for (const auto& url : result.urls) record_detected_url(url, path.generic_string(), false);
        }
      }
    }
  }
  log_info("Startup scan complete: checked %zu scripts and found %zu suspicious scripts.", total, flagged);
}

void dg_standalone::core::record_blocked_event(std::string_view source, std::uint16_t dialog_id, bool redacted_only)
{
  if (redacted_only) g_redacted_count.fetch_add(1, std::memory_order_relaxed);
  else g_blocked_count.fetch_add(1, std::memory_order_relaxed);
  bool log_ev = false;
  { std::lock_guard<std::mutex> l(g_state_mutex); log_ev = g_config.log_blocked_events; }
  if (log_ev) {
    log_warn("%s untrusted access to dialog #%u (source=%.*s)",
        redacted_only ? "Redacted" : "Blocked", static_cast<unsigned>(dialog_id),
        static_cast<int>(source.size()), source.data() ? source.data() : "unknown");
  }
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
  if (!is_new && !blocked) return;

  const std::string script_name = script_name_from_context(source);
  if (blocked) {
    log_warn("Blocked a URL request from '%s' through %s. URL: %s.", script_name.c_str(),
        url.layer.empty() ? "an unknown layer" : url.layer.c_str(), url.url.c_str());
  } else {
    log_info("Detected a URL in '%s' through %s. URL: %s.", script_name.c_str(),
        url.layer.empty() ? "an unknown layer" : url.layer.c_str(), url.url.c_str());
  }

  if (is_new || blocked) send_url_alert(script_name, url.url, blocked);
  if (blocked) show_toast(true, "DialogGuard blocked a URL request.");
}

std::uint64_t dg_standalone::core::blocked_count() { return g_blocked_count.load(std::memory_order_relaxed); }
std::uint64_t dg_standalone::core::redacted_count() { return g_redacted_count.load(std::memory_order_relaxed); }
std::uint64_t dg_standalone::core::scanned_scripts_count() { return g_scanned_count.load(std::memory_order_relaxed); }
std::uint64_t dg_standalone::core::flagged_scripts_count() { return g_flagged_count.load(std::memory_order_relaxed); }
std::uint64_t dg_standalone::core::detected_urls_count() { return g_detected_urls_count.load(std::memory_order_relaxed); }
std::string dg_standalone::core::last_detected_url() { std::lock_guard<std::mutex> l(g_state_mutex); return g_last_detected_url; }
