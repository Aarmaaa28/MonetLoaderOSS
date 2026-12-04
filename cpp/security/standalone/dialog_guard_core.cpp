#include "dialog_guard_core.h"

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
#include <dlfcn.h>
#include <fstream>
#include <mutex>
#include <openssl/sha.h>
#include <system_error>

#ifdef __ANDROID__
#include <android/log.h>
#include <jni.h>
#endif

namespace {

constexpr std::uint8_t kDialogStyleInput = 1;
constexpr std::uint8_t kDialogStylePassword = 3;
constexpr std::size_t kMaxStaticScanBytes = 512 * 1024;

std::mutex g_state_mutex;
std::mutex g_log_mutex;

dg_standalone::guard_config g_config {};
dg_standalone::dialog_state g_dialog {};

std::atomic<bool> g_samp_tracker_active { false };
std::atomic<std::uint64_t> g_blocked_count { 0 };
std::atomic<std::uint64_t> g_redacted_count { 0 };
std::atomic<std::uint64_t> g_scanned_count { 0 };
std::atomic<std::uint64_t> g_flagged_count { 0 };
std::atomic<std::uint64_t> g_captured_webhooks_count { 0 };

std::string g_aml_data_path;
std::string g_aml_data_root_path;
std::string g_aml_config_path;
void (*g_toast_cb)(bool, const char*) = nullptr;

std::vector<std::filesystem::path> g_storage_roots;
std::filesystem::path g_config_path;
std::filesystem::path g_log_path;
std::filesystem::path g_webhooks_log_path;
std::filesystem::path g_compat_profile_path;
std::ofstream g_log_file;
std::ofstream g_webhooks_log_file;
std::string g_last_captured_webhook;
std::unordered_set<std::string> g_seen_webhooks;
bool g_initialized = false;

std::string to_lower_ascii(std::string_view input)
{
  std::string out;
  out.reserve(input.size());
  for (unsigned char ch : input) {
    out.push_back(static_cast<char>(std::tolower(ch)));
  }
  return out;
}

std::string normalize_dialog_text(std::string_view input)
{
  std::string out;
  out.reserve(input.size());
  for (std::size_t i = 0; i < input.size(); ++i) {
    if (input[i] == '{' && i + 7 < input.size() && input[i + 7] == '}') {
      bool is_hex = true;
      for (std::size_t j = 1; j <= 6; ++j) {
        if (!std::isxdigit(static_cast<unsigned char>(input[i + j]))) {
          is_hex = false;
          break;
        }
      }
      if (is_hex) {
        i += 7;
        continue;
      }
    }
    out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(input[i]))));
  }
  return out;
}

bool is_ascii_word_char(char ch)
{
  return std::isalnum(static_cast<unsigned char>(ch)) != 0;
}

bool contains_keyword(std::string_view haystack, std::string_view keyword)
{
  if (keyword.empty() || haystack.size() < keyword.size()) {
    return false;
  }

  std::size_t pos = 0;
  while ((pos = haystack.find(keyword, pos)) != std::string_view::npos) {
    bool left_ok = (pos == 0) || !is_ascii_word_char(haystack[pos - 1]) || !is_ascii_word_char(keyword.front());
    std::size_t end_pos = pos + keyword.size();
    bool right_ok = (end_pos == haystack.size()) || !is_ascii_word_char(haystack[end_pos]) || !is_ascii_word_char(keyword.back());
    if (left_ok && right_ok) {
      return true;
    }
    ++pos;
  }
  return false;
}

std::vector<std::string> default_sensitive_keywords()
{
  return {
    "password",
    "pass",
    "passwd",
    "pwd",
    "sandi",
    "kata sandi",
    "pin",
    "kode",
    "code",
    "otp",
    "secret",
    "rahasia",
    "token",
    "auth",
    "login",
    "register",
    "daftar",
    "verifikasi",
    "verify",
    "2fa",
    "bank",
    "rekening",
    "email",
    "gmail",
    "parol",
    "vhod",
    "parol'"
  };
}

void reset_default_config(dg_standalone::guard_config& cfg)
{
  cfg = dg_standalone::guard_config {};
  cfg.sensitive_keywords = default_sensitive_keywords();
}

const char* mode_to_str(dg_standalone::protection_mode m)
{
  switch (m) {
  case dg_standalone::protection_mode::off:
    return "off";
  case dg_standalone::protection_mode::password_only:
    return "password_only";
  case dg_standalone::protection_mode::sensitive:
    return "sensitive";
  case dg_standalone::protection_mode::all_server:
    return "all_server";
  }
  return "all_server";
}

const char* action_to_str(dg_standalone::guard_action a)
{
  switch (a) {
  case dg_standalone::guard_action::block:
    return "block";
  case dg_standalone::guard_action::redact:
    return "redact";
  }
  return "block";
}

dg_standalone::protection_mode parse_mode(std::string_view s)
{
  std::string lower = to_lower_ascii(s);
  if (lower == "off" || lower == "disabled") {
    return dg_standalone::protection_mode::off;
  }
  if (lower == "password_only" || lower == "password") {
    return dg_standalone::protection_mode::password_only;
  }
  if (lower == "sensitive" || lower == "smart") {
    return dg_standalone::protection_mode::sensitive;
  }
  return dg_standalone::protection_mode::all_server;
}

dg_standalone::guard_action parse_action(std::string_view s)
{
  std::string lower = to_lower_ascii(s);
  if (lower == "redact" || lower == "mask") {
    return dg_standalone::guard_action::redact;
  }
  return dg_standalone::guard_action::block;
}

void write_config_file(const std::filesystem::path& path, const dg_standalone::guard_config& cfg)
{
  if (path.empty()) {
    return;
  }

  std::error_code ec;
  std::filesystem::create_directories(path.parent_path(), ec);
  if (ec) {
    return;
  }

  rapidjson::Document doc;
  doc.SetObject();
  auto& alloc = doc.GetAllocator();

  doc.AddMember("enabled", cfg.enabled, alloc);
  doc.AddMember("mode", rapidjson::Value(mode_to_str(cfg.mode), alloc), alloc);
  doc.AddMember("action", rapidjson::Value(action_to_str(cfg.action), alloc), alloc);
  doc.AddMember("protect_clientside_api", cfg.protect_clientside_api, alloc);
  doc.AddMember("notify_toast", cfg.notify_toast, alloc);
  doc.AddMember("log_blocked_events", cfg.log_blocked_events, alloc);
  doc.AddMember("scan_suspicious_scripts", cfg.scan_suspicious_scripts, alloc);
  doc.AddMember("auto_block_suspicious", cfg.auto_block_suspicious, alloc);
  doc.AddMember("quarantine_suspicious_scripts", cfg.quarantine_suspicious_scripts, alloc);
  doc.AddMember("capture_webhooks", cfg.capture_webhooks, alloc);
  doc.AddMember("block_webhook_exfil", cfg.block_webhook_exfil, alloc);
  doc.AddMember("hook_luajit_runtime", cfg.hook_luajit_runtime, alloc);
  doc.AddMember("hook_samp_runtime", cfg.hook_samp_runtime, alloc);
  doc.AddMember("hook_native_net", cfg.hook_native_net, alloc);
  doc.AddMember("fail_closed_when_samp_unhooked", cfg.fail_closed_when_samp_unhooked, alloc);

  rapidjson::Value trusted(rapidjson::kArrayType);
  for (const auto& item : cfg.trusted_scripts) {
    trusted.PushBack(rapidjson::Value(item.c_str(), alloc), alloc);
  }
  doc.AddMember("trusted_scripts", trusted, alloc);

  rapidjson::Value trusted_urls(rapidjson::kArrayType);
  for (const auto& item : cfg.trusted_urls) {
    trusted_urls.PushBack(rapidjson::Value(item.c_str(), alloc), alloc);
  }
  doc.AddMember("trusted_urls", trusted_urls, alloc);

  rapidjson::Value keywords(rapidjson::kArrayType);
  for (const auto& kw : cfg.sensitive_keywords) {
    keywords.PushBack(rapidjson::Value(kw.c_str(), alloc), alloc);
  }
  doc.AddMember("sensitive_keywords", keywords, alloc);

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
  if (!doc.IsObject()) {
    return;
  }

  auto read_bool = [&](const char* key, bool& target) {
    if (doc.HasMember(key) && doc[key].IsBool()) {
      target = doc[key].GetBool();
    }
  };

  read_bool("enabled", cfg.enabled);
  read_bool("protect_clientside_api", cfg.protect_clientside_api);
  read_bool("notify_toast", cfg.notify_toast);
  read_bool("log_blocked_events", cfg.log_blocked_events);
  read_bool("scan_suspicious_scripts", cfg.scan_suspicious_scripts);
  read_bool("auto_block_suspicious", cfg.auto_block_suspicious);
  read_bool("quarantine_suspicious_scripts", cfg.quarantine_suspicious_scripts);
  read_bool("capture_webhooks", cfg.capture_webhooks);
  read_bool("block_webhook_exfil", cfg.block_webhook_exfil);
  read_bool("hook_luajit_runtime", cfg.hook_luajit_runtime);
  read_bool("hook_samp_runtime", cfg.hook_samp_runtime);
  read_bool("hook_native_net", cfg.hook_native_net);
  read_bool("fail_closed_when_samp_unhooked", cfg.fail_closed_when_samp_unhooked);

  if (doc.HasMember("mode") && doc["mode"].IsString()) {
    cfg.mode = parse_mode(doc["mode"].GetString());
  }
  if (doc.HasMember("action") && doc["action"].IsString()) {
    cfg.action = parse_action(doc["action"].GetString());
  }

  if (doc.HasMember("trusted_scripts") && doc["trusted_scripts"].IsArray()) {
    cfg.trusted_scripts.clear();
    for (const auto& entry : doc["trusted_scripts"].GetArray()) {
      if (entry.IsString()) {
        std::string v = to_lower_ascii(entry.GetString());
        if (!v.empty()) {
          cfg.trusted_scripts.push_back(std::move(v));
        }
      }
    }
  }

  if (doc.HasMember("trusted_urls") && doc["trusted_urls"].IsArray()) {
    cfg.trusted_urls.clear();
    for (const auto& entry : doc["trusted_urls"].GetArray()) {
      if (entry.IsString()) {
        std::string v = to_lower_ascii(entry.GetString());
        if (!v.empty()) {
          cfg.trusted_urls.push_back(std::move(v));
        }
      }
    }
  }

  if (doc.HasMember("sensitive_keywords") && doc["sensitive_keywords"].IsArray()) {
    cfg.sensitive_keywords.clear();
    for (const auto& entry : doc["sensitive_keywords"].GetArray()) {
      if (entry.IsString()) {
        std::string v = to_lower_ascii(entry.GetString());
        if (!v.empty()) {
          cfg.sensitive_keywords.push_back(std::move(v));
        }
      }
    }
  }

  if (doc.HasMember("protected_dialog_ids") && doc["protected_dialog_ids"].IsArray()) {
    cfg.protected_dialog_ids.clear();
    for (const auto& entry : doc["protected_dialog_ids"].GetArray()) {
      if (entry.IsInt()) {
        cfg.protected_dialog_ids.insert(entry.GetInt());
      }
    }
  }
}

std::string read_package_name()
{
  std::ifstream ifs("/proc/self/cmdline", std::ios::binary);
  if (!ifs) {
    return {};
  }
  std::string raw;
  std::getline(ifs, raw, '\0');
  std::size_t colon = raw.find(':');
  if (colon != std::string::npos) {
    raw.resize(colon);
  }
  return raw;
}

void push_unique_path(std::vector<std::filesystem::path>& out, const std::filesystem::path& p)
{
  if (p.empty()) {
    return;
  }
  std::error_code ec;
  std::filesystem::path normalized = p.lexically_normal();
  for (const auto& existing : out) {
    if (existing == normalized) {
      return;
    }
  }
  out.push_back(std::move(normalized));
  (void)ec;
}

#ifdef __ANDROID__
void collect_jni_paths(std::vector<std::filesystem::path>& out)
{
  using GetCreatedJavaVMsFn = jint (*)(JavaVM**, jsize, jsize*);
  auto get_vms = reinterpret_cast<GetCreatedJavaVMsFn>(dlsym(RTLD_DEFAULT, "JNI_GetCreatedJavaVMs"));
  if (!get_vms) {
    void* art = dlopen("libart.so", RTLD_LAZY | RTLD_NOLOAD);
    if (art) {
      get_vms = reinterpret_cast<GetCreatedJavaVMsFn>(dlsym(art, "JNI_GetCreatedJavaVMs"));
    }
  }
  if (!get_vms) {
    return;
  }

  JavaVM* vms[4] {};
  jsize count = 0;
  if (get_vms(vms, 4, &count) != JNI_OK || count <= 0 || !vms[0]) {
    return;
  }

  JavaVM* jvm = vms[0];
  JNIEnv* env = nullptr;
  bool detach = false;
  jint res = jvm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6);
  if (res == JNI_EDETACHED) {
    if (jvm->AttachCurrentThread(&env, nullptr) != JNI_OK) {
      return;
    }
    detach = true;
  } else if (res != JNI_OK || !env) {
    return;
  }

  auto clear_exc = [&]() {
    if (env->ExceptionCheck()) {
      env->ExceptionClear();
      return true;
    }
    return false;
  };

  auto extract_file_path = [&](jobject file_obj) -> std::string {
    if (!file_obj) {
      return {};
    }
    jclass c_file = env->GetObjectClass(file_obj);
    if (!c_file || clear_exc()) {
      return {};
    }
    jmethodID m_abs = env->GetMethodID(c_file, "getAbsolutePath", "()Ljava/lang/String;");
    env->DeleteLocalRef(c_file);
    if (!m_abs || clear_exc()) {
      return {};
    }
    auto jstr = static_cast<jstring>(env->CallObjectMethod(file_obj, m_abs));
    if (clear_exc() || !jstr) {
      return {};
    }
    const char* utf = env->GetStringUTFChars(jstr, nullptr);
    std::string result = utf ? utf : "";
    if (utf) {
      env->ReleaseStringUTFChars(jstr, utf);
    }
    env->DeleteLocalRef(jstr);
    return result;
  };

  jobject app_ctx = nullptr;
  jclass c_at = env->FindClass("android/app/ActivityThread");
  if (c_at && !clear_exc()) {
    jmethodID m_curr = env->GetStaticMethodID(c_at, "currentApplication", "()Landroid/app/Application;");
    if (m_curr && !clear_exc()) {
      app_ctx = env->CallStaticObjectMethod(c_at, m_curr);
      if (clear_exc()) {
        app_ctx = nullptr;
      }
    }
    env->DeleteLocalRef(c_at);
  } else {
    clear_exc();
  }

  if (app_ctx) {
    jclass c_ctx = env->GetObjectClass(app_ctx);
    if (c_ctx && !clear_exc()) {
      jmethodID m_media = env->GetMethodID(c_ctx, "getExternalMediaDirs", "()[Ljava/io/File;");
      if (m_media && !clear_exc()) {
        auto arr = static_cast<jobjectArray>(env->CallObjectMethod(app_ctx, m_media));
        if (!clear_exc() && arr) {
          jsize len = env->GetArrayLength(arr);
          for (jsize i = 0; i < len; ++i) {
            jobject item = env->GetObjectArrayElement(arr, i);
            if (!clear_exc() && item) {
              std::string s = extract_file_path(item);
              if (!s.empty()) {
                push_unique_path(out, std::filesystem::path(s));
              }
              env->DeleteLocalRef(item);
            }
          }
          env->DeleteLocalRef(arr);
        }
      } else {
        clear_exc();
      }

      jmethodID m_files = env->GetMethodID(c_ctx, "getExternalFilesDir", "(Ljava/lang/String;)Ljava/io/File;");
      if (m_files && !clear_exc()) {
        jobject f = env->CallObjectMethod(app_ctx, m_files, nullptr);
        if (!clear_exc() && f) {
          std::string s = extract_file_path(f);
          if (!s.empty()) {
            push_unique_path(out, std::filesystem::path(s));
          }
          env->DeleteLocalRef(f);
        }
      } else {
        clear_exc();
      }

      env->DeleteLocalRef(c_ctx);
    }
    env->DeleteLocalRef(app_ctx);
  }

  jclass c_env = env->FindClass("android/os/Environment");
  if (c_env && !clear_exc()) {
    jmethodID m_ext = env->GetStaticMethodID(c_env, "getExternalStorageDirectory", "()Ljava/io/File;");
    if (m_ext && !clear_exc()) {
      jobject ext_dir = env->CallStaticObjectMethod(c_env, m_ext);
      if (!clear_exc() && ext_dir) {
        std::string s = extract_file_path(ext_dir);
        std::string pkg = read_package_name();
        if (!s.empty() && !pkg.empty()) {
          push_unique_path(out, std::filesystem::path(s) / "Android" / "media" / pkg);
          push_unique_path(out, std::filesystem::path(s) / "Android" / "data" / pkg / "files");
        }
        env->DeleteLocalRef(ext_dir);
      }
    } else {
      clear_exc();
    }
    env->DeleteLocalRef(c_env);
  } else {
    clear_exc();
  }

  if (detach) {
    jvm->DetachCurrentThread();
  }
}
#endif

void discover_storage_paths()
{
  g_storage_roots.clear();

  if (!g_aml_data_path.empty()) {
    push_unique_path(g_storage_roots, std::filesystem::path(g_aml_data_path));
  }
  if (!g_aml_data_root_path.empty()) {
    push_unique_path(g_storage_roots, std::filesystem::path(g_aml_data_root_path) / "files");
    push_unique_path(g_storage_roots, std::filesystem::path(g_aml_data_root_path));
  }

#ifdef __ANDROID__
  collect_jni_paths(g_storage_roots);
#endif

  std::string pkg = read_package_name();
  if (!pkg.empty()) {
    push_unique_path(g_storage_roots, std::filesystem::path("/storage/emulated/0/Android/media") / pkg);
    push_unique_path(g_storage_roots, std::filesystem::path("/storage/emulated/0/Android/data") / pkg / "files");
    push_unique_path(g_storage_roots, std::filesystem::path("/sdcard/Android/media") / pkg);
    push_unique_path(g_storage_roots, std::filesystem::path("/sdcard/Android/data") / pkg / "files");
  }

  std::error_code ec;
  std::filesystem::path chosen_root;
  std::string loader_subdir = "dialog_guard";

  for (const auto& root : g_storage_roots) {
    if (std::filesystem::exists(root / "monetloader", ec) && std::filesystem::is_directory(root / "monetloader", ec)) {
      chosen_root = root;
      loader_subdir = "monetloader";
      break;
    }
  }
  if (chosen_root.empty()) {
    for (const auto& root : g_storage_roots) {
      if (std::filesystem::exists(root / "moonloader", ec) && std::filesystem::is_directory(root / "moonloader", ec)) {
        chosen_root = root;
        loader_subdir = "moonloader";
        break;
      }
    }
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
    if (loader_subdir == "monetloader" || loader_subdir == "moonloader") {
      g_config_path = chosen_root / loader_subdir / "security" / "dialog_guard.json";
      g_log_path = chosen_root / loader_subdir / "logs" / "dialog_guard.log";
      g_webhooks_log_path = chosen_root / loader_subdir / "logs" / "captured_webhooks.log";
    } else if (!g_aml_config_path.empty()) {
      g_config_path = std::filesystem::path(g_aml_config_path) / "dialog_guard.json";
      g_log_path = chosen_root / "dialog_guard" / "dialog_guard.log";
      g_webhooks_log_path = chosen_root / "dialog_guard" / "captured_webhooks.log";
    } else {
      g_config_path = chosen_root / "dialog_guard" / "dialog_guard.json";
      g_log_path = chosen_root / "dialog_guard" / "dialog_guard.log";
      g_webhooks_log_path = chosen_root / "dialog_guard" / "captured_webhooks.log";
    }
  } else if (!g_aml_config_path.empty()) {
    g_config_path = std::filesystem::path(g_aml_config_path) / "dialog_guard.json";
    g_log_path = std::filesystem::path(g_aml_config_path) / "dialog_guard.log";
    g_webhooks_log_path = std::filesystem::path(g_aml_config_path) / "captured_webhooks.log";
  }

  for (const auto& root : g_storage_roots) {
    auto candidate = root / "monetloader" / "compat" / "profile.json";
    if (std::filesystem::exists(candidate, ec) && std::filesystem::is_regular_file(candidate, ec)) {
      g_compat_profile_path = candidate;
      break;
    }
  }
}

void open_log_file()
{
  std::lock_guard<std::mutex> lock(g_log_mutex);
  std::error_code ec;
  if (!g_log_file.is_open() && !g_log_path.empty()) {
    std::filesystem::create_directories(g_log_path.parent_path(), ec);
    if (!ec) {
      g_log_file.open(g_log_path, std::ios::app);
    }
  }
  if (!g_webhooks_log_file.is_open() && !g_webhooks_log_path.empty()) {
    ec.clear();
    std::filesystem::create_directories(g_webhooks_log_path.parent_path(), ec);
    if (!ec) {
      g_webhooks_log_file.open(g_webhooks_log_path, std::ios::app);
    }
  }
}

void write_log_line(int prio, const char* level_tag, const char* fmt, std::va_list args)
{
  char buf[1024];
  std::vsnprintf(buf, sizeof(buf), fmt, args);
  buf[sizeof(buf) - 1] = '\0';

#ifdef __ANDROID__
  __android_log_print(prio, "DialogGuard", "[%s] %s", level_tag, buf);
#else
  (void)prio;
#endif

  std::lock_guard<std::mutex> lock(g_log_mutex);
  if (g_log_file.is_open()) {
    auto now = std::chrono::system_clock::now();
    std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm tm_now {};
    localtime_r(&tt, &tm_now);
    char ts[32];
    std::strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_now);
    g_log_file << "[" << ts << "] (" << level_tag << ") " << buf << '\n';
    g_log_file.flush();
  }
}

std::string sha256_to_hex(const unsigned char digest[SHA256_DIGEST_LENGTH])
{
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(SHA256_DIGEST_LENGTH * 2);
  for (int i = 0; i < SHA256_DIGEST_LENGTH; ++i) {
    out.push_back(kHex[(digest[i] >> 4) & 0xF]);
    out.push_back(kHex[digest[i] & 0xF]);
  }
  return out;
}

bool contains_any(std::string_view haystack, std::initializer_list<const char*> needles)
{
  for (const char* needle : needles) {
    if (haystack.find(needle) != std::string_view::npos) {
      return true;
    }
  }
  return false;
}

} // namespace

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
  if (notify && cb && msg) {
    cb(long_duration, msg);
  }
}

void dg_standalone::core::init()
{
  {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    if (g_initialized) {
      return;
    }
    reset_default_config(g_config);
    discover_storage_paths();
    g_initialized = true;
  }

  open_log_file();
  reload_config();

  auto cfg = get_config_snapshot();
  log_info("DialogGuard standalone initialized (enabled=%s, mode=%s, action=%s, config=%s)",
      cfg.enabled ? "true" : "false",
      mode_to_str(cfg.mode),
      action_to_str(cfg.action),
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
    } else {
      std::ifstream ifs(cfg_path);
      if (ifs) {
        rapidjson::IStreamWrapper wrapper(ifs);
        rapidjson::Document doc;
        rapidjson::ParseResult pr = doc.ParseStream<rapidjson::kParseCommentsFlag | rapidjson::kParseTrailingCommasFlag>(wrapper);
        if (pr.IsError() || !doc.IsObject()) {
          log_error("Invalid dialog_guard.json (%s at %zu); using defaults",
              rapidjson::GetParseError_En(pr.Code()), pr.Offset());
          if (pr.Code() == rapidjson::kParseErrorDocumentEmpty || doc.IsNull()) {
            write_config_file(cfg_path, next);
          }
        } else {
          apply_config_doc(doc, next);
        }
      }
    }
  }

  std::lock_guard<std::mutex> lock(g_state_mutex);
  g_config = std::move(next);
}

const std::vector<std::filesystem::path>& dg_standalone::core::get_storage_roots()
{
  return g_storage_roots;
}

std::filesystem::path dg_standalone::core::get_compat_profile_path()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return g_compat_profile_path;
}

std::filesystem::path dg_standalone::core::get_log_path()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return g_log_path;
}

std::filesystem::path dg_standalone::core::get_webhooks_log_path()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return g_webhooks_log_path;
}

std::filesystem::path dg_standalone::core::get_config_path()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return g_config_path;
}

dg_standalone::guard_config dg_standalone::core::get_config_snapshot()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return g_config;
}

bool dg_standalone::core::is_enabled()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return g_config.enabled && g_config.mode != protection_mode::off;
}

dg_standalone::protection_mode dg_standalone::core::get_mode()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return g_config.mode;
}

dg_standalone::guard_action dg_standalone::core::get_action()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return g_config.action;
}

bool dg_standalone::core::protect_clientside_api()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return g_config.enabled && g_config.protect_clientside_api;
}

bool dg_standalone::core::capture_webhooks()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return g_config.enabled && g_config.capture_webhooks;
}

bool dg_standalone::core::block_webhook_exfil()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return g_config.enabled && g_config.block_webhook_exfil;
}

bool dg_standalone::core::fail_closed_when_samp_unhooked()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return g_config.fail_closed_when_samp_unhooked;
}

bool dg_standalone::core::hook_luajit_runtime()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return g_config.enabled && g_config.hook_luajit_runtime;
}

bool dg_standalone::core::hook_samp_runtime()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return g_config.enabled && g_config.hook_samp_runtime;
}

bool dg_standalone::core::hook_native_net()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return g_config.enabled && g_config.hook_native_net;
}

bool dg_standalone::core::auto_block_suspicious()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return g_config.enabled && g_config.auto_block_suspicious;
}

void dg_standalone::core::set_samp_tracker_active(bool active)
{
  g_samp_tracker_active.store(active, std::memory_order_release);
}

bool dg_standalone::core::is_samp_tracker_active()
{
  return g_samp_tracker_active.load(std::memory_order_acquire);
}

void dg_standalone::core::on_server_show_dialog(std::int16_t dialog_id, std::uint8_t style, std::string caption, std::string text)
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  if (dialog_id < 0) {
    g_dialog.active = false;
    g_dialog.server_originated = false;
    g_dialog.clientside = false;
    g_dialog.active_dialog_id = dialog_id;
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
  g_dialog.clientside = false;
  g_dialog.active_dialog_id = -1;
  g_dialog.caption.clear();
  g_dialog.text.clear();
}

void dg_standalone::core::on_client_dialog_response(std::uint16_t dialog_id)
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  g_dialog.response_dialog_id = dialog_id;
  g_dialog.active = false;
  g_dialog.server_originated = false;
  g_dialog.clientside = false;
}

void dg_standalone::core::set_dialog_clientside(bool clientside)
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  if (g_dialog.active && g_dialog.server_originated && clientside && g_config.enabled && g_config.protect_clientside_api) {
    return;
  }
  g_dialog.clientside = clientside;
}

bool dg_standalone::core::should_protect_dialog_state(const dialog_state& st)
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  if (!g_config.enabled || g_config.mode == protection_mode::off) {
    return false;
  }

  if (st.clientside && !st.server_originated) {
    return false;
  }

  if (!g_samp_tracker_active.load(std::memory_order_acquire)) {
    // Unknown SAMP client binary without RPC hook: fail closed in all_server / sensitive modes
    if (g_config.fail_closed_when_samp_unhooked
        && (g_config.mode == protection_mode::all_server || g_config.mode == protection_mode::sensitive)) {
      return true;
    }
    return false;
  }

  if (!st.active || !st.server_originated) {
    return false;
  }

  if (g_config.protected_dialog_ids.find(static_cast<std::int32_t>(st.active_dialog_id)) != g_config.protected_dialog_ids.end()) {
    return true;
  }

  if (g_config.mode == protection_mode::all_server) {
    return true;
  }

  if (st.style == kDialogStylePassword) {
    return true;
  }

  if (g_config.mode == protection_mode::password_only) {
    return false;
  }

  if (st.style != kDialogStyleInput) {
    return false;
  }

  std::string caption_norm = normalize_dialog_text(st.caption);
  std::string text_norm = normalize_dialog_text(st.text);
  for (const auto& kw : g_config.sensitive_keywords) {
    if (contains_keyword(caption_norm, kw) || contains_keyword(text_norm, kw)) {
      return true;
    }
  }

  return false;
}

bool dg_standalone::core::should_protect_active_dialog()
{
  dialog_state copy;
  {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    copy = g_dialog;
  }
  return should_protect_dialog_state(copy);
}

std::string dg_standalone::core::compute_sha256_bytes(const void* data, std::size_t len)
{
  unsigned char digest[SHA256_DIGEST_LENGTH] {};
  SHA256_CTX ctx;
  SHA256_Init(&ctx);
  if (data && len > 0) {
    SHA256_Update(&ctx, data, len);
  }
  SHA256_Final(digest, &ctx);
  return sha256_to_hex(digest);
}

std::string dg_standalone::core::compute_sha256_file(const std::filesystem::path& path)
{
  std::ifstream ifs(path, std::ios::binary);
  if (!ifs) {
    return {};
  }
  SHA256_CTX ctx;
  SHA256_Init(&ctx);
  std::array<char, 8192> buf {};
  while (ifs.good()) {
    ifs.read(buf.data(), static_cast<std::streamsize>(buf.size()));
    std::streamsize n = ifs.gcount();
    if (n > 0) {
      SHA256_Update(&ctx, buf.data(), static_cast<std::size_t>(n));
    }
  }
  unsigned char digest[SHA256_DIGEST_LENGTH] {};
  SHA256_Final(digest, &ctx);
  return sha256_to_hex(digest);
}

bool dg_standalone::core::is_chunk_trusted(std::string_view chunk_name, const std::string& sha256_hex)
{
  std::string lower_name = to_lower_ascii(chunk_name);
  if (!lower_name.empty() && lower_name.front() == '@') {
    lower_name.erase(lower_name.begin());
  }
  std::string base_name = std::filesystem::path(lower_name).filename().string();
  std::string sha_tag = sha256_hex.empty() ? std::string {} : ("sha256:" + to_lower_ascii(sha256_hex));

  std::lock_guard<std::mutex> lock(g_state_mutex);
  for (const auto& entry : g_config.trusted_scripts) {
    if (entry == base_name || entry == lower_name) {
      return true;
    }
    if (!sha_tag.empty() && (entry == sha_tag || entry == sha256_hex)) {
      return true;
    }
  }
  return false;
}

bool dg_standalone::core::is_path_trusted(const std::filesystem::path& path, const std::string& sha256_hex)
{
  return is_chunk_trusted(path.generic_string(), sha256_hex);
}

bool dg_standalone::core::is_url_trusted(std::string_view url)
{
  if (url.empty()) {
    return false;
  }
  std::string lower_url = to_lower_ascii(url);
  std::lock_guard<std::mutex> lock(g_state_mutex);
  for (const auto& entry : g_config.trusted_urls) {
    if (!entry.empty() && lower_url.find(entry) != std::string::npos) {
      return true;
    }
  }
  return false;
}

bool dg_standalone::core::should_block_endpoint(const extracted_endpoint& ep)
{
  if (!block_webhook_exfil()) {
    return false;
  }
  if (is_url_trusted(ep.url)) {
    return false;
  }
  if (ep.kind == endpoint_kind::discord_webhook ||
      ep.kind == endpoint_kind::telegram_bot_api ||
      ep.kind == endpoint_kind::slack_webhook ||
      ep.kind == endpoint_kind::teams_webhook ||
      ep.kind == endpoint_kind::relay_or_tunnel ||
      ep.kind == endpoint_kind::suspicious_ip_or_panel) {
    return true;
  }
  // Also block unknown/custom webhook URLs with explicit webhook/stealer/token markers
  std::string lower = to_lower_ascii(ep.url);
  return contains_any(lower, {
      "/api/webhooks/",
      "webhook",
      "/sendmessage",
      "/senddocument",
      "stealer",
      "exfil"
  });
}

dg_standalone::inspection_result dg_standalone::core::inspect_buffer(const char* data, std::size_t len, std::string_view label)
{
  inspection_result res;
  if (!data || len == 0) {
    return res;
  }

  g_scanned_count.fetch_add(1, std::memory_order_relaxed);
  res.sha256_hex = compute_sha256_bytes(data, len);

  if (is_chunk_trusted(label, res.sha256_hex)) {
    return res;
  }

  analysis_report report = analyzer::analyze_chunk(data, len, label);
  res.is_bytecode = report.is_bytecode;
  res.is_obfuscated = report.is_obfuscated;
  res.has_dialog_hook = report.has_dialog_hook;
  res.has_exfiltration = report.has_exfiltration;
  res.obfuscator_hint = std::move(report.obfuscator_hint);
  res.endpoints = std::move(report.endpoints);
  res.suspicious = report.suspicious;
  res.reason = std::move(report.reason);

  bool has_high_risk_endpoint = false;
  for (const auto& ep : res.endpoints) {
    if (ep.kind != endpoint_kind::generic_http) {
      has_high_risk_endpoint = true;
    }
    if (capture_webhooks()) {
      record_captured_webhook(ep, label, false);
    }
  }

  if (!res.suspicious && has_high_risk_endpoint) {
    res.suspicious = true;
    res.reason = "script contains high-risk webhook/exfiltration endpoint";
  }

  if (res.suspicious) {
    g_flagged_count.fetch_add(1, std::memory_order_relaxed);
  }

  return res;
}

dg_standalone::inspection_result dg_standalone::core::inspect_file(const std::filesystem::path& path)
{
  std::error_code ec;
  if (!std::filesystem::exists(path, ec) || !std::filesystem::is_regular_file(path, ec)) {
    return {};
  }

  std::ifstream ifs(path, std::ios::binary);
  if (!ifs) {
    return {};
  }

  std::string content;
  auto fsize = std::filesystem::file_size(path, ec);
  if (!ec && fsize > 0) {
    std::size_t to_read = static_cast<std::size_t>(std::min<std::uintmax_t>(fsize, kMaxStaticScanBytes));
    content.resize(to_read);
    ifs.read(content.data(), static_cast<std::streamsize>(to_read));
    content.resize(static_cast<std::size_t>(ifs.gcount()));
  }

  inspection_result res = inspect_buffer(content.data(), content.size(), path.generic_string());
  if (!ec && fsize > kMaxStaticScanBytes) {
    res.sha256_hex = compute_sha256_file(path);
    if (is_path_trusted(path, res.sha256_hex)) {
      res.suspicious = false;
      res.reason.clear();
    }
  }
  return res;
}

void dg_standalone::core::scan_disk_scripts()
{
  auto cfg = get_config_snapshot();
  if (!cfg.enabled || !cfg.scan_suspicious_scripts) {
    return;
  }

  std::error_code ec;
  std::size_t total = 0;
  std::size_t flagged = 0;

  for (const auto& root : g_storage_roots) {
    for (const char* sub : { "monetloader", "moonloader" }) {
      std::filesystem::path dir = root / sub;
      if (!std::filesystem::exists(dir, ec) || !std::filesystem::is_directory(dir, ec)) {
        continue;
      }

      for (std::filesystem::recursive_directory_iterator it(dir, std::filesystem::directory_options::skip_permission_denied, ec), end;
           it != end;
           it.increment(ec)) {
        if (ec) {
          ec.clear();
          continue;
        }
        if (!it->is_regular_file(ec)) {
          continue;
        }
        auto p = it->path();
        std::string ext = to_lower_ascii(p.extension().string());
        if (ext != ".lua" && ext != ".luac") {
          continue;
        }
        // Skip standard library helper directories when scanning disk
        std::string generic = to_lower_ascii(p.generic_string());
        if (generic.find("/lib/samp/") != std::string::npos || generic.find("/lib/mimgui/") != std::string::npos) {
          continue;
        }

        ++total;
        auto res = inspect_file(p);
        if (res.suspicious) {
          ++flagged;
          log_warn("Suspicious script detected on disk: %s (sha256=%s, reason=%s, obf=%s, endpoints=%zu)",
              p.c_str(),
              res.sha256_hex.c_str(),
              res.reason.c_str(),
              res.obfuscator_hint.empty() ? "none" : res.obfuscator_hint.c_str(),
              res.endpoints.size());
          for (const auto& ep : res.endpoints) {
            log_warn("  -> [%s/%s] %s",
                analyzer::endpoint_kind_name(ep.kind),
                ep.source_layer.c_str(),
                ep.url.c_str());
          }

          if (cfg.quarantine_suspicious_scripts) {
            std::filesystem::path blocked = p;
            blocked += ".dg_blocked";
            std::filesystem::rename(p, blocked, ec);
            if (!ec) {
              log_warn("Quarantined suspicious script to %s", blocked.c_str());
            } else {
              ec.clear();
            }
          }
        }
      }
    }
  }

  log_info("Disk audit complete: scanned=%zu, flagged=%zu", total, flagged);
  if (flagged > 0) {
    show_toast(true, "DialogGuard: Suspicious Lua script detected! Check dialog_guard.log");
  }
}

void dg_standalone::core::record_blocked_event(std::string_view source, std::uint16_t dialog_id, bool redacted_only)
{
  if (redacted_only) {
    g_redacted_count.fetch_add(1, std::memory_order_relaxed);
  } else {
    g_blocked_count.fetch_add(1, std::memory_order_relaxed);
  }

  auto cfg = get_config_snapshot();
  if (cfg.log_blocked_events) {
    log_warn("%s untrusted access to protected dialog #%u (source=%.*s)",
        redacted_only ? "Redacted" : "Blocked",
        static_cast<unsigned>(dialog_id),
        static_cast<int>(source.size()),
        source.data() ? source.data() : "unknown");
  }
}

void dg_standalone::core::record_captured_webhook(const extracted_endpoint& ep, std::string_view context_label, bool blocked)
{
  if (ep.url.empty()) {
    return;
  }

  std::string dedup_key = ep.url + "|" + (blocked ? "B" : "S");
  bool is_new = false;
  {
    std::lock_guard<std::mutex> lock(g_state_mutex);
    g_last_captured_webhook = ep.url;
    if (g_seen_webhooks.size() < 4096) {
      is_new = g_seen_webhooks.insert(std::move(dedup_key)).second;
    }
  }

  g_captured_webhooks_count.fetch_add(1, std::memory_order_relaxed);
  if (!is_new && !blocked) {
    return;
  }

  const char* kind_str = analyzer::endpoint_kind_name(ep.kind);
  const char* action_str = blocked ? "BLOCKED" : "CAPTURED";
  std::string ctx(context_label.empty() ? "unknown" : context_label);

  log_warn("[%s WEBHOOK] kind=%s layer=%s context=%s url=%s%s%s",
      action_str, kind_str, ep.source_layer.c_str(), ctx.c_str(), ep.url.c_str(),
      ep.extra_detail.empty() ? "" : " detail=",
      ep.extra_detail.empty() ? "" : ep.extra_detail.c_str());

  {
    std::lock_guard<std::mutex> lock(g_log_mutex);
    if (g_webhooks_log_file.is_open()) {
      auto now = std::chrono::system_clock::now();
      std::time_t tt = std::chrono::system_clock::to_time_t(now);
      std::tm tm_now {};
      localtime_r(&tt, &tm_now);
      char ts[32];
      std::strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_now);
      g_webhooks_log_file << "[" << ts << "] " << action_str
                          << " kind=" << kind_str
                          << " layer=" << ep.source_layer
                          << " context=" << ctx
                          << " url=" << ep.url;
      if (!ep.extra_detail.empty()) {
        g_webhooks_log_file << " detail=" << ep.extra_detail;
      }
      g_webhooks_log_file << '\n';
      g_webhooks_log_file.flush();
    }
  }

  if (blocked || ep.kind == endpoint_kind::discord_webhook || ep.kind == endpoint_kind::telegram_bot_api) {
    show_toast(true, blocked
        ? "DialogGuard: Blocked stealer webhook upload! See captured_webhooks.log"
        : "DialogGuard: Detected webhook URL in script! See captured_webhooks.log");
  }
}

std::uint64_t dg_standalone::core::blocked_count()
{
  return g_blocked_count.load(std::memory_order_relaxed);
}

std::uint64_t dg_standalone::core::redacted_count()
{
  return g_redacted_count.load(std::memory_order_relaxed);
}

std::uint64_t dg_standalone::core::scanned_scripts_count()
{
  return g_scanned_count.load(std::memory_order_relaxed);
}

std::uint64_t dg_standalone::core::flagged_scripts_count()
{
  return g_flagged_count.load(std::memory_order_relaxed);
}

std::uint64_t dg_standalone::core::captured_webhooks_count()
{
  return g_captured_webhooks_count.load(std::memory_order_relaxed);
}

std::string dg_standalone::core::last_captured_webhook()
{
  std::lock_guard<std::mutex> lock(g_state_mutex);
  return g_last_captured_webhook;
}

void dg_standalone::core::secure_zero(void* ptr, std::size_t len)
{
  if (!ptr || len == 0) {
    return;
  }
  volatile unsigned char* p = static_cast<volatile unsigned char*>(ptr);
  while (len--) {
    *p++ = 0;
  }
}
