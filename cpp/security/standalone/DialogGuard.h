#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace dg_standalone {

enum class protection_mode : int {
  off = 0,
  password_only = 1,
  sensitive = 2,
  all_server = 3
};

enum class guard_action : int {
  block = 0,
  redact = 1
};

struct detected_url {
  std::string url;
  std::string layer;
};

struct inspection_result {
  bool suspicious { false };
  bool has_dialog_hook { false };
  bool uses_network_api { false };
  std::string reason;
  std::string sha256_hex;
  std::vector<detected_url> urls;
};

struct guard_config {
  bool enabled { true };
  protection_mode mode { protection_mode::all_server };
  guard_action action { guard_action::block };
  bool protect_clientside_api { true };
  bool notify_toast { true };
  bool log_blocked_events { true };
  bool scan_suspicious_scripts { true };
  bool automatically_unload_detected_scripts { true };
  bool block_detected_urls { true };
  bool hook_samp_runtime { true };
  bool hook_native_net { true };
  bool fail_closed_when_samp_unhooked { true };
  std::vector<std::string> trusted_scripts;
  std::vector<std::string> sensitive_keywords;
  std::unordered_set<std::int32_t> protected_dialog_ids;
};

namespace core {

void set_aml_paths(const std::string& data_path, const std::string& data_root_path, const std::string& config_path);
void set_toast_callback(void (*fn)(bool long_duration, const char* msg));
void set_samp_chat_message_callback(void (*fn)(std::string_view text, std::uint32_t color));
void samp_add_chat_message(std::string_view text, std::uint32_t color = 0xFFFFFF);
void report_suspicious_script(std::string_view context);

void init();
void reload_config();
void set_enabled(bool enabled);
void set_automatically_unload_detected_scripts(bool enabled);
void set_block_detected_urls(bool enabled);
void set_mode(protection_mode mode);
void set_action(guard_action action);

void log_info(const char* fmt, ...);
void log_warn(const char* fmt, ...);
void log_error(const char* fmt, ...);
void show_toast(bool long_duration, const char* msg);

std::filesystem::path get_compat_profile_path();
std::filesystem::path get_log_path();
std::filesystem::path get_config_path();

bool is_enabled();
protection_mode get_mode();
guard_action get_action();
bool protect_clientside_api();
bool log_security_events();
bool scan_suspicious_scripts();
bool automatically_unload_detected_scripts();
bool block_detected_urls();
bool fail_closed_when_samp_unhooked();
bool hook_samp_runtime();
bool hook_native_net();

void request_script_unload(std::string_view script_path);
std::string take_script_unload_request();

void set_samp_tracker_active(bool active);
bool is_samp_tracker_active();

void on_server_show_dialog(std::int16_t dialog_id, std::uint8_t style, std::string caption, std::string text);
void on_server_hide_dialog();
void on_client_dialog_response(std::uint16_t dialog_id);
void set_dialog_clientside(bool clientside);
bool should_protect_active_dialog();

std::string compute_sha256_bytes(const void* data, std::size_t len);
std::string compute_sha256_file(const std::filesystem::path& path);
bool is_lib_path(std::string_view path);
bool is_chunk_trusted(std::string_view chunk_name, const std::string& sha256_hex);
bool is_path_trusted(const std::filesystem::path& path, const std::string& sha256_hex);
std::vector<detected_url> extract_urls(std::string_view text, std::string_view layer);
std::vector<detected_url> analyze_http_payload(std::string_view payload, std::string_view fallback_host, bool is_tls, std::string_view layer);
bool should_block_url(const detected_url& url);

inspection_result inspect_buffer(const char* data, std::size_t len, std::string_view label);
inspection_result inspect_file(const std::filesystem::path& path);
void scan_disk_scripts();

void record_blocked_event(std::string_view source, std::uint16_t dialog_id, bool redacted_only);
void record_detected_url(const detected_url& url, std::string_view context, bool blocked);
std::uint64_t blocked_count();
std::uint64_t redacted_count();
std::uint64_t scanned_scripts_count();
std::uint64_t flagged_scripts_count();
std::uint64_t detected_urls_count();
std::string last_detected_url();

} // namespace core

namespace hooks {

void start_watcher();
void stop_watcher();
bool is_luajit_hooked();
bool is_samp_hooked();
bool is_deferred_to_builtin();

} // namespace hooks
} // namespace dg_standalone
