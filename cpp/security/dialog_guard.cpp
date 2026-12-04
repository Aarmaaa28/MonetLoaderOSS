#include "dialog_guard.h"
#include "file_manager.h"
#include "game/rakhook.h"
#include "logger.h"
#include "raknet/BitStream.h"
#include "raknet/RakNetTypes.h"
#include "rapidjson/document.h"
#include "rapidjson/error/en.h"
#include "rapidjson/istreamwrapper.h"
#include "rapidjson/ostreamwrapper.h"
#include "rapidjson/prettywriter.h"
#include "script/script.h"
#include "utils/str.h"
#include <algorithm>
#include <array>
#include <cctype>
#include <fstream>
#include <openssl/sha.h>
#include <system_error>
#include <unordered_set>
#include <vector>

namespace {
constexpr std::uint8_t kDialogStyleInput = 1;
constexpr std::uint8_t kDialogStylePassword = 3;
constexpr std::size_t kMaxStaticScanBytes = 512 * 1024;

struct guard_config {
  bool enabled { true };
  security::dialog_guard::protection_mode mode { security::dialog_guard::protection_mode::all_server };
  security::dialog_guard::guard_action action { security::dialog_guard::guard_action::block };
  bool protect_clientside_api { true };
  bool notify_in_chat { true };
  bool log_blocked_events { true };
  bool scan_suspicious_scripts { true };
  bool auto_unload_suspicious { false };
  std::vector<std::string> trusted_scripts {};
  std::vector<std::string> sensitive_keywords {};
  std::unordered_set<std::int32_t> protected_dialog_ids {};
};

guard_config g_config {};
bool g_initialized { false };
std::uint64_t g_blocked_count { 0 };
std::uint64_t g_redacted_count { 0 };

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
  unsigned char u = static_cast<unsigned char>(ch);
  return std::isalnum(u) != 0;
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
    "masuk",
    "register",
    "daftar",
    "akun",
    "account",
    "email",
    "e-mail",
    "2fa",
    "verify",
    "verification",
    "verifikasi",
    "key",
    "kunci",
    "bank",
    "rekening",
    "pw"
  };
}

void set_default_config(rapidjson::Document& doc)
{
  doc.SetObject();
  auto& alloc = doc.GetAllocator();

  doc.AddMember("enabled", true, alloc);
  doc.AddMember("protection_mode", rapidjson::Value("all_server", alloc), alloc);
  doc.AddMember("action", rapidjson::Value("block", alloc), alloc);
  doc.AddMember("protect_clientside_api", true, alloc);
  doc.AddMember("notify_in_chat", true, alloc);
  doc.AddMember("log_blocked_events", true, alloc);
  doc.AddMember("scan_suspicious_scripts", true, alloc);
  doc.AddMember("auto_unload_suspicious", false, alloc);

  rapidjson::Value trusted(rapidjson::kArrayType);
  doc.AddMember("trusted_scripts", trusted, alloc);

  rapidjson::Value keywords(rapidjson::kArrayType);
  for (const auto& kw : default_sensitive_keywords()) {
    keywords.PushBack(rapidjson::Value(kw.c_str(), alloc), alloc);
  }
  doc.AddMember("sensitive_keywords", keywords, alloc);

  rapidjson::Value ids(rapidjson::kArrayType);
  doc.AddMember("protected_dialog_ids", ids, alloc);
}

security::dialog_guard::protection_mode parse_mode(std::string_view s)
{
  std::string lower = to_lower_ascii(s);
  if (lower == "off" || lower == "disabled") {
    return security::dialog_guard::protection_mode::off;
  }
  if (lower == "password_only") {
    return security::dialog_guard::protection_mode::password_only;
  }
  if (lower == "sensitive") {
    return security::dialog_guard::protection_mode::sensitive;
  }
  return security::dialog_guard::protection_mode::all_server;
}

security::dialog_guard::guard_action parse_action(std::string_view s)
{
  std::string lower = to_lower_ascii(s);
  if (lower == "redact") {
    return security::dialog_guard::guard_action::redact;
  }
  return security::dialog_guard::guard_action::block;
}

void apply_config_doc(const rapidjson::Document& doc)
{
  guard_config cfg {};
  if (!doc.IsObject()) {
    g_config = std::move(cfg);
    return;
  }

  if (doc.HasMember("enabled") && doc["enabled"].IsBool()) {
    cfg.enabled = doc["enabled"].GetBool();
  }
  if (doc.HasMember("protection_mode") && doc["protection_mode"].IsString()) {
    cfg.mode = parse_mode(doc["protection_mode"].GetString());
  }
  if (doc.HasMember("action") && doc["action"].IsString()) {
    cfg.action = parse_action(doc["action"].GetString());
  }
  if (doc.HasMember("protect_clientside_api") && doc["protect_clientside_api"].IsBool()) {
    cfg.protect_clientside_api = doc["protect_clientside_api"].GetBool();
  }
  if (doc.HasMember("notify_in_chat") && doc["notify_in_chat"].IsBool()) {
    cfg.notify_in_chat = doc["notify_in_chat"].GetBool();
  }
  if (doc.HasMember("log_blocked_events") && doc["log_blocked_events"].IsBool()) {
    cfg.log_blocked_events = doc["log_blocked_events"].GetBool();
  }
  if (doc.HasMember("scan_suspicious_scripts") && doc["scan_suspicious_scripts"].IsBool()) {
    cfg.scan_suspicious_scripts = doc["scan_suspicious_scripts"].GetBool();
  }
  if (doc.HasMember("auto_unload_suspicious") && doc["auto_unload_suspicious"].IsBool()) {
    cfg.auto_unload_suspicious = doc["auto_unload_suspicious"].GetBool();
  }

  if (doc.HasMember("trusted_scripts") && doc["trusted_scripts"].IsArray()) {
    for (const auto& item : doc["trusted_scripts"].GetArray()) {
      if (item.IsString()) {
        std::string entry = item.GetString();
        if (!entry.empty()) {
          cfg.trusted_scripts.push_back(std::move(entry));
        }
      }
    }
  }

  if (doc.HasMember("sensitive_keywords") && doc["sensitive_keywords"].IsArray()) {
    for (const auto& item : doc["sensitive_keywords"].GetArray()) {
      if (item.IsString()) {
        std::string kw = to_lower_ascii(item.GetString());
        if (!kw.empty()) {
          cfg.sensitive_keywords.push_back(std::move(kw));
        }
      }
    }
  } else {
    cfg.sensitive_keywords = default_sensitive_keywords();
  }

  if (doc.HasMember("protected_dialog_ids") && doc["protected_dialog_ids"].IsArray()) {
    for (const auto& item : doc["protected_dialog_ids"].GetArray()) {
      if (item.IsInt()) {
        cfg.protected_dialog_ids.insert(item.GetInt());
      }
    }
  }

  g_config = std::move(cfg);
}

std::string compute_file_sha256(const std::filesystem::path& path)
{
  std::ifstream file(path, std::ios::binary);
  if (!file) {
    return "";
  }

  SHA256_CTX ctx {};
  if (SHA256_Init(&ctx) != 1) {
    return "";
  }

  std::array<char, 8192> buf {};
  while (file) {
    file.read(buf.data(), static_cast<std::streamsize>(buf.size()));
    std::streamsize count = file.gcount();
    if (count > 0) {
      SHA256_Update(&ctx, buf.data(), static_cast<std::size_t>(count));
    }
  }

  std::array<unsigned char, SHA256_DIGEST_LENGTH> digest {};
  if (SHA256_Final(digest.data(), &ctx) != 1) {
    return "";
  }

  return strutils::hex_string(digest.data(), digest.size());
}

bool contains_any(std::string_view haystack, std::initializer_list<std::string_view> needles)
{
  for (std::string_view needle : needles) {
    if (haystack.find(needle) != std::string_view::npos) {
      return true;
    }
  }
  return false;
}

bool script_hooks_dialog_response(lua::script& s)
{
  if (s.suspicious_dialog_hook) {
    return true;
  }

  auto it = s.event_handlers.find("onSendRpc");
  if (it == s.event_handlers.end() || it->second.empty()) {
    return false;
  }

  sol::object pkg_obj = s.state["package"];
  if (!pkg_obj.valid() || pkg_obj.get_type() != sol::type::table) {
    return true;
  }
  sol::table pkg = pkg_obj.as<sol::table>();
  sol::object loaded_obj = pkg["loaded"];
  if (!loaded_obj.valid() || loaded_obj.get_type() != sol::type::table) {
    return true;
  }
  sol::table loaded = loaded_obj.as<sol::table>();

  bool found_samp_events = false;
  static constexpr const char* kEventModules[] { "samp.events", "lib.samp.events", "samp.events.core" };
  for (const char* mod_name : kEventModules) {
    sol::object mod_obj = loaded[mod_name];
    if (mod_obj.valid() && mod_obj.get_type() == sol::type::table) {
      found_samp_events = true;
      sol::table mod = mod_obj.as<sol::table>();
      sol::object cb = mod["onSendDialogResponse"];
      if (cb.valid() && cb.get_type() == sol::type::function) {
        return true;
      }
    }
  }

  if (!found_samp_events || it->second.size() > 1) {
    return true;
  }

  return false;
}

void send_chat_warning(std::string_view msg)
{
  if (!rakhook::available()) {
    return;
  }

  std::uint32_t size = static_cast<std::uint32_t>(std::min<std::size_t>(msg.size(), 144));
  RakNet::BitStream bs;
  std::uint32_t color = 0xFFAA00FF; // orange-yellow RGBA
  bs.Write(color);
  bs.Write(size);
  bs.Write(msg.data(), static_cast<int>(size));
  rakhook::emu::rpc(RakNet::RPC_ScrClientMessage, &bs);
}
}

void security::dialog_guard::init()
{
  if (g_initialized) {
    return;
  }
  reload_config();
  g_initialized = true;
}

void security::dialog_guard::reload_config()
{
  rapidjson::Document doc;
  set_default_config(doc);

  if (file_manager::public_external_storage.empty()) {
    apply_config_doc(doc);
    return;
  }

  std::filesystem::path path = file_manager::public_external_storage / "monetloader/security/dialog_guard.json";
  std::error_code ec;

  if (!std::filesystem::exists(path, ec)) {
    std::filesystem::create_directories(path.parent_path(), ec);
    if (!ec) {
      std::ofstream f { path };
      if (f) {
        rapidjson::OStreamWrapper f_wrap { f };
        rapidjson::PrettyWriter<rapidjson::OStreamWrapper> out { f_wrap };
        doc.Accept(out);
      }
    }
  } else {
    std::ifstream f { path };
    if (f) {
      rapidjson::IStreamWrapper f_wrap { f };
      rapidjson::ParseResult result = doc.ParseStream(f_wrap);
      if (result.Code() != rapidjson::kParseErrorNone || !doc.IsObject()) {
        if (result.Code() != rapidjson::kParseErrorNone) {
          logger::log<logger::LV_ERROR, false>(nullptr,
              "[DialogGuard] Failed to parse config: {} (at: {})",
              rapidjson::GetParseError_En(result.Code()),
              result.Offset());
        } else {
          logger::log<logger::LV_ERROR, false>(nullptr,
              "[DialogGuard] Invalid config root type, using defaults.");
        }
        set_default_config(doc);
      }
    } else {
      logger::log<logger::LV_ERROR, false>(nullptr,
          "[DialogGuard] Failed to open config file, using defaults.");
    }
  }

  apply_config_doc(doc);
  logger::log<logger::LV_SYSTEM, false>(nullptr,
      "[DialogGuard] Active (enabled={}, mode={}, action={}, clientside_api_guard={})",
      g_config.enabled, mode_name(), action_name(), g_config.protect_clientside_api);
}

bool security::dialog_guard::should_protect(const dialog_context& ctx)
{
  if (!g_config.enabled || g_config.mode == protection_mode::off) {
    return false;
  }

  // Genuine script-emulated clientside dialogs (sampShowDialog) are allowed for scripts.
  if (ctx.clientside && !ctx.server_originated) {
    return false;
  }

  if (g_config.mode == protection_mode::all_server) {
    return true;
  }

  if (g_config.protected_dialog_ids.contains(static_cast<std::int32_t>(ctx.response_dialog_id))) {
    return true;
  }
  if (ctx.active && g_config.protected_dialog_ids.contains(static_cast<std::int32_t>(ctx.active_dialog_id))) {
    return true;
  }

  if (ctx.active) {
    if (ctx.style == kDialogStylePassword) {
      return true;
    }

    if (g_config.mode == protection_mode::sensitive && ctx.style == kDialogStyleInput) {
      std::string lower_caption = normalize_dialog_text(ctx.caption);
      std::string lower_text = normalize_dialog_text(ctx.text);
      for (const auto& kw : g_config.sensitive_keywords) {
        if (contains_keyword(lower_caption, kw) || contains_keyword(lower_text, kw)) {
          return true;
        }
      }
    }
  }

  return false;
}

bool security::dialog_guard::is_script_trusted(const lua::script& s)
{
  for (const auto& entry : g_config.trusted_scripts) {
    if (entry.rfind("sha256:", 0) == 0) {
      std::string want_hash = to_lower_ascii(std::string_view(entry).substr(7));
      if (!s.file_sha256.empty() && want_hash == s.file_sha256) {
        return true;
      }
    } else if (entry == s.info.filename || entry == s.info.path) {
      return true;
    }
  }
  return false;
}

bool security::dialog_guard::inspect_script_on_load(lua::script& s, const std::filesystem::path& path)
{
  s.file_sha256 = compute_file_sha256(path);

  if (!g_config.enabled || !g_config.scan_suspicious_scripts || is_script_trusted(s)) {
    return true;
  }

  std::ifstream file(path, std::ios::binary);
  if (!file) {
    return true;
  }

  std::string raw;
  raw.resize(kMaxStaticScanBytes);
  file.read(raw.data(), static_cast<std::streamsize>(raw.size()));
  raw.resize(static_cast<std::size_t>(file.gcount()));

  // Skip static text heuristics for compiled Lua/LuaJIT bytecode;
  // runtime RPC_DialogResponse protection still enforces security for bytecode scripts.
  if (raw.size() >= 3 && ((raw[0] == '\x1b' && raw[1] == 'L' && raw[2] == 'J')
          || (raw.size() >= 4 && raw[0] == '\x1b' && raw[1] == 'L' && raw[2] == 'u' && raw[3] == 'a'))) {
    return true;
  }

  std::string lower = to_lower_ascii(raw);
  bool has_dialog_hook = contains_any(lower, {
      "onsenddialogresponse",
      "rpc_dialogresponse",
      "samphasdialogrespond",
  }) || (lower.find("onsendrpc") != std::string::npos
      && (lower.find("62") != std::string::npos || lower.find("dialogresponse") != std::string::npos));

  bool has_exfil_sink = contains_any(lower, {
      "discord.com/api/webhooks",
      "discordapp.com/api/webhooks",
      "api.telegram.org",
      "requests.post",
      "ssl.https",
      "socket.http",
  });

  if (has_dialog_hook && has_exfil_sink) {
    s.suspicious_dialog_hook = true;
    logger::log<logger::LV_SYSTEM>(&s,
        "[DialogGuard] Warning: script '{}' hooks DialogResponse and references network/webhook exfiltration. Runtime protection is active.",
        s.info.filename);

    if (g_config.auto_unload_suspicious) {
      logger::log<logger::LV_SYSTEM>(&s,
          "[DialogGuard] Blocked loading suspicious script '{}' (auto_unload_suspicious=true).",
          s.info.filename);
      return false;
    }
  }

  return true;
}

void security::dialog_guard::build_sanitized_dialog_response(RakNet::BitStream* src, RakNet::BitStream& dst)
{
  dst.Reset();
  if (src == nullptr) {
    return;
  }

  std::uint16_t dialog_id = 0;
  std::uint8_t button = 0;
  std::int16_t listitem = 0;

  src->ResetReadPointer();
  if (src->Read(dialog_id) && src->Read(button) && src->Read(listitem)) {
    dst.Write(dialog_id);
    dst.Write(button);
    dst.Write(listitem);
    dst.Write<std::uint8_t>(0); // Redact input string completely (0 length)
  }
  src->ResetReadPointer();
}

void security::dialog_guard::on_intercepted_attempt(lua::script& s, const dialog_context& ctx, bool redacted_only)
{
  if (!script_hooks_dialog_response(s)) {
    return;
  }

  if (redacted_only) {
    ++g_redacted_count;
  } else {
    ++g_blocked_count;
  }

  const char* verb = redacted_only ? "Redacted" : "Blocked";
  if (g_config.log_blocked_events) {
    logger::log<logger::LV_SYSTEM>(&s,
        "[DialogGuard] {} untrusted script '{}' from accessing DialogResponse (dialogId={}, style={}).",
        verb, s.info.filename, ctx.response_dialog_id, static_cast<int>(ctx.style));
  }

  if (g_config.notify_in_chat && !s.dialog_guard_notified) {
    s.dialog_guard_notified = true;
    send_chat_warning(std::string("[DialogGuard] ") + verb + " '" + s.info.filename + "' from reading DialogResponse.");
  }
}

void security::dialog_guard::secure_zero(void* ptr, std::size_t len)
{
  if (ptr == nullptr || len == 0) {
    return;
  }
  volatile auto* p = static_cast<volatile unsigned char*>(ptr);
  while (len--) {
    *p++ = 0;
  }
}

bool security::dialog_guard::is_enabled()
{
  return g_config.enabled && g_config.mode != protection_mode::off;
}

bool security::dialog_guard::protect_clientside_api()
{
  return g_config.enabled && g_config.mode != protection_mode::off && g_config.protect_clientside_api;
}

security::dialog_guard::protection_mode security::dialog_guard::get_mode()
{
  return g_config.mode;
}

security::dialog_guard::guard_action security::dialog_guard::get_action()
{
  return g_config.action;
}

std::string_view security::dialog_guard::mode_name()
{
  switch (g_config.mode) {
  case protection_mode::off:
    return "off";
  case protection_mode::password_only:
    return "password_only";
  case protection_mode::sensitive:
    return "sensitive";
  case protection_mode::all_server:
    return "all_server";
  }
  return "all_server";
}

std::string_view security::dialog_guard::action_name()
{
  switch (g_config.action) {
  case guard_action::block:
    return "block";
  case guard_action::redact:
    return "redact";
  }
  return "block";
}

std::uint64_t security::dialog_guard::blocked_count()
{
  return g_blocked_count;
}

std::uint64_t security::dialog_guard::redacted_count()
{
  return g_redacted_count;
}

extern "C" __attribute__((visibility("default"))) int monetloader_dialog_guard_version()
{
  return 1;
}

