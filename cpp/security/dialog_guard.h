#pragma once
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

namespace RakNet {
class BitStream;
}

namespace lua {
struct script;
}

namespace security {
class dialog_guard {
  public:
  enum class protection_mode {
    off,
    password_only,
    sensitive,
    all_server
  };

  enum class guard_action {
    block,
    redact
  };

  struct dialog_context {
    bool active { false };
    bool server_originated { false };
    bool clientside { false };
    std::int16_t active_dialog_id { 0 };
    std::uint16_t response_dialog_id { 0 };
    std::uint8_t style { 0 };
    std::string caption {};
    std::string text {};
  };

  static void init();
  static void reload_config();

  static bool should_protect(const dialog_context& ctx);
  static bool is_script_trusted(const lua::script& s);
  static bool inspect_script_on_load(lua::script& s, const std::filesystem::path& path);

  static void build_sanitized_dialog_response(RakNet::BitStream* src, RakNet::BitStream& dst);
  static void on_intercepted_attempt(lua::script& s, const dialog_context& ctx, bool redacted_only);

  static void secure_zero(void* ptr, std::size_t len);

  static bool is_enabled();
  static bool protect_clientside_api();
  static protection_mode get_mode();
  static guard_action get_action();
  static std::string_view mode_name();
  static std::string_view action_name();
  static std::uint64_t blocked_count();
  static std::uint64_t redacted_count();
};
}
