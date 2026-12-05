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

enum class endpoint_kind : int {
  generic_http = 0,
  discord_webhook = 1,
  telegram_bot_api = 2,
  slack_webhook = 3,
  teams_webhook = 4,
  relay_or_tunnel = 5,
  suspicious_ip_or_panel = 6
};

struct extracted_endpoint {
  endpoint_kind kind { endpoint_kind::generic_http };
  std::string url {};
  std::string detail {};
  std::string layer {};
};

struct inspection_result {
  bool suspicious { false };
  bool is_bytecode { false };
  bool is_obfuscated { false };
  bool has_dialog_hook { false };
  bool has_exfiltration { false };
  std::string obfuscator_hint {};
  std::string reason {};
  std::string sha256_hex {};
  std::vector<extracted_endpoint> endpoints {};
};

struct guard_config {
  bool enabled { true };
  protection_mode mode { protection_mode::all_server };
  guard_action action { guard_action::block };
  bool protect_dialog_apis { true };
  bool notify_in_chat { true };
  bool notify_toast { true };
  bool log_events { true };
  bool scan_on_startup { true };
  bool block_suspicious_scripts { false };
  bool unload_suspicious_scripts { true };
  bool quarantine_suspicious_scripts { false };
  bool capture_webhooks { true };
  bool block_webhooks { true };
  bool hook_luajit { true };
  bool hook_samp { true };
  bool hook_native_network { true };
  bool protect_before_samp_hook { true };
  std::vector<std::string> trusted_scripts {};
  std::vector<std::string> trusted_urls {};
  std::vector<std::string> sensitive_keywords {};
  std::unordered_set<std::int32_t> protected_dialog_ids {};
};

namespace core {

void set_aml_paths(const std::string& data_path, const std::string& data_root_path, const std::string& config_path);
void set_toast_callback(void (*fn)(bool long_duration, const char* msg));

void init();
void reload_config();

void log_info(const char* fmt, ...);
void log_warn(const char* fmt, ...);
void log_error(const char* fmt, ...);
void show_toast(bool long_duration, const char* msg);
void queue_samp_message(std::uint32_t color_rgb, std::string_view msg);
bool pop_samp_message(std::uint32_t& color_rgb_out, std::string& msg_out);
bool has_pending_samp_messages();

std::filesystem::path get_compat_profile_path();

bool is_enabled();
protection_mode get_mode();
guard_action get_action();
bool protect_dialog_apis();
bool notify_in_chat();
bool capture_webhooks();
bool block_webhooks();
bool protect_before_samp_hook();
bool hook_luajit();
bool hook_samp();
bool hook_native_network();
bool block_suspicious_scripts();
bool unload_suspicious_scripts();

void set_samp_tracker_active(bool active);

void on_server_show_dialog(std::int16_t dialog_id, std::uint8_t style, std::string caption, std::string text);
void on_server_hide_dialog();
void on_client_dialog_response(std::uint16_t dialog_id);
bool should_protect_active_dialog();
std::int16_t get_active_dialog_id();
bool is_samp_tracker_active();
bool is_dialog_window_hot();

std::string compute_sha256_bytes(const void* data, std::size_t len);
std::string compute_sha256_file(const std::filesystem::path& path);
bool is_lib_path(std::string_view path);
bool is_chunk_trusted(std::string_view chunk_name, const std::string& sha256_hex);
bool is_path_trusted(const std::filesystem::path& path, const std::string& sha256_hex);
bool is_url_trusted(std::string_view url);

const char* endpoint_kind_name(endpoint_kind k);
const char* endpoint_display_name(endpoint_kind k);
std::string short_source_name(std::string_view src);
bool should_block_endpoint(const extracted_endpoint& ep);
std::vector<extracted_endpoint> extract_endpoints(std::string_view text, std::string_view layer);
std::vector<extracted_endpoint> analyze_http_request(std::string_view url, std::string_view method, std::string_view body_or_headers, bool caller_tainted, bool is_tls, std::string_view layer);
std::vector<extracted_endpoint> analyze_http_payload(std::string_view payload, std::string_view fallback_host, bool is_tls, std::string_view layer, bool caller_tainted = false);

inspection_result inspect_buffer(const char* data, std::size_t len, std::string_view label);
inspection_result inspect_file(const std::filesystem::path& path);
void scan_disk_scripts();

void record_blocked_event(std::string_view source, std::uint16_t dialog_id, bool redacted_only);
void record_captured_webhook(const extracted_endpoint& ep, std::string_view context, bool blocked, bool notify_alert = false);
std::uint64_t blocked_count();
std::uint64_t redacted_count();
std::uint64_t scanned_scripts_count();
std::uint64_t flagged_scripts_count();
std::uint64_t captured_webhooks_count();
std::string last_captured_webhook();

} // namespace core

namespace hooks {

void start_watcher();
void stop_watcher();
void sendSampMessage(std::string_view msg, std::uint32_t color_rgb = 0xFFAA00u);

} // namespace hooks
} // namespace dg_standalone
