#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIALOG_GUARD_API_VERSION 3

typedef struct DialogGuardAPI {
  uint32_t struct_size;
  uint32_t api_version;

  int (*is_enabled)(void);
  int (*get_mode)(void);
  int (*get_action)(void);
  int (*protect_clientside_api)(void);

  uint64_t (*get_blocked_count)(void);
  uint64_t (*get_redacted_count)(void);
  uint64_t (*get_scanned_scripts_count)(void);
  uint64_t (*get_flagged_scripts_count)(void);

  void (*reload_config)(void);
  int (*inspect_lua_buffer)(const char* source, size_t len, char* reason_out, size_t reason_cap);
  int (*is_active_dialog_protected)(void);

  /* v2 compatibility fields; DialogGuard no longer captures live traffic. */
  uint64_t (*get_captured_webhooks_count)(void);
  int (*get_last_captured_webhook)(char* url_out, size_t url_cap);

  /* v3 fields for URLs found in script text. */
  uint64_t (*get_detected_urls_count)(void);
  int (*get_last_detected_url)(char* url_out, size_t url_cap);
} DialogGuardAPI;

const DialogGuardAPI* DialogGuard_GetAPI(void);

#ifdef __cplusplus
}
#endif
