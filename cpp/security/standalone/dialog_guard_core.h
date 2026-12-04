#pragma once

#include "dialog_guard_analyzer.h"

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

struct dialog_state {
  bool active { false };
  bool server_originated { false };
  bool clientside { false };
  std::int16_t active_dialog_id { -1 };
  std::uint16_t response_dialog_id { 0 };
  std::uint8_t style { 0 };
  std::string caption {};
  std::string text {};
  bool last_input_protected { false };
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
  bool protect_clientside_api { true };
  bool notify_toast { true };
  bool log_blocked_events { true };
  bool scan_suspicious_scripts { true };
  bool auto_block_suspicious { false };
  bool quarantine_suspicious_scripts { false };
  bool capture_webhooks { true };
  bool block_webhook_exfil { true };
  bool hook_luajit_runtime { true };
  bool hook_samp_runtime { true };
  bool hook_native_net { true };
  bool fail_closed_when_samp_unhooked { true };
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

const std::vector<std::filesystem::path>& get_storage_roots();
std::filesystem::path get_compat_profile_path();
std::filesystem::path get_log_path();
std::filesystem::path get_webhooks_log_path();
std::filesystem::path get_config_path();

guard_config get_config_snapshot();
bool is_enabled();
protection_mode get_mode();
guard_action get_action();
bool protect_clientside_api();
bool capture_webhooks();
bool block_webhook_exfil();
bool fail_closed_when_samp_unhooked();
bool hook_luajit_runtime();
bool hook_samp_runtime();
bool hook_native_net();
bool auto_block_suspicious();

void set_samp_tracker_active(bool active);
bool is_samp_tracker_active();

void on_server_show_dialog(std::int16_t dialog_id, std::uint8_t style, std::string caption, std::string text);
void on_server_hide_dialog();
void on_client_dialog_response(std::uint16_t dialog_id);
void set_dialog_clientside(bool clientside);

bool should_protect_active_dialog();
bool should_protect_dialog_state(const dialog_state& st);

std::string compute_sha256_bytes(const void* data, std::size_t len);
std::string compute_sha256_file(const std::filesystem::path& path);

bool is_path_trusted(const std::filesystem::path& path, const std::string& sha256_hex);
bool is_chunk_trusted(std::string_view chunk_name, const std::string& sha256_hex);
bool is_url_trusted(std::string_view url);
bool should_block_endpoint(const extracted_endpoint& ep);

inspection_result inspect_buffer(const char* data, std::size_t len, std::string_view label);
inspection_result inspect_file(const std::filesystem::path& path);

void scan_disk_scripts();

void record_blocked_event(std::string_view source, std::uint16_t dialog_id, bool redacted_only);
void record_captured_webhook(const extracted_endpoint& ep, std::string_view context_label, bool blocked);
std::uint64_t blocked_count();
std::uint64_t redacted_count();
std::uint64_t scanned_scripts_count();
std::uint64_t flagged_scripts_count();
std::uint64_t captured_webhooks_count();
std::string last_captured_webhook();

void secure_zero(void* ptr, std::size_t len);

} // namespace core
} // namespace dg_standalone
