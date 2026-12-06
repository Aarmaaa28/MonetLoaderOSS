#include "DialogGuardAPI.h"
#include "DialogGuard.h"

#include "aml_stuff.h"

#include <atomic>
#include <chrono>
#include <cstring>
#include <dlfcn.h>
#include <jni.h>
#include <string>
#include <thread>

#define DG_EXPORT __attribute__((visibility("default")))

namespace {

std::atomic<bool> g_started { false };
aml::ModInfo g_mod_info("com.aarmaaa28.dialogguard", "DialogGuard", 1, 0, 0, "Aarmaaa28");
aml::IAML* g_aml = nullptr;

void toast_via_aml(bool long_duration, const char* msg)
{
  if (g_aml && msg) g_aml->ShowToast(long_duration, "%s", msg);
}

void start_once()
{
  if (g_started.exchange(true, std::memory_order_acq_rel)) return;

  using GetInterfaceFn = void* (*)(const char*);
  auto get_iface = reinterpret_cast<GetInterfaceFn>(dlsym(RTLD_DEFAULT, "GetInterface"));
  void* aml_handle = nullptr;
  if (!get_iface && (aml_handle = dlopen("libAML.so", RTLD_LAZY | RTLD_NOLOAD)) != nullptr) {
    get_iface = reinterpret_cast<GetInterfaceFn>(dlsym(aml_handle, "GetInterface"));
  }
  if (get_iface) {
    g_aml = reinterpret_cast<aml::IAML*>(get_iface("AMLInterface"));
    if (g_aml) {
      const char* dp = g_aml->GetAndroidDataPath();
      const char* dr = g_aml->GetAndroidDataRootPath();
      const char* cp = g_aml->GetConfigPath();
      dg_standalone::core::set_aml_paths(dp ? dp : "", dr ? dr : "", cp ? cp : "");
      dg_standalone::core::set_alert_callback(toast_via_aml);
    }
  }
  if (aml_handle) dlclose(aml_handle);

  dg_standalone::hooks::start_watcher();
}

__attribute__((constructor)) void dg_on_so_load()
{
  std::thread([]() {
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    start_once();
  }).detach();
}

int api_is_enabled() { return dg_standalone::core::is_enabled() ? 1 : 0; }
int api_get_mode() { return static_cast<int>(dg_standalone::core::get_mode()); }
int api_get_action() { return static_cast<int>(dg_standalone::core::get_action()); }
int api_protect_client_dialog_api() { return dg_standalone::core::protect_client_dialog_api() ? 1 : 0; }
uint64_t api_get_blocked_count() { return dg_standalone::core::blocked_count(); }
uint64_t api_get_redacted_count() { return dg_standalone::core::redacted_count(); }
uint64_t api_get_scanned_scripts_count() { return dg_standalone::core::scanned_scripts_count(); }
uint64_t api_get_flagged_scripts_count() { return dg_standalone::core::flagged_scripts_count(); }
void api_reload_config() { dg_standalone::core::reload_config(); }
int api_is_active_dialog_protected() { return dg_standalone::core::should_protect_active_dialog() ? 1 : 0; }
uint64_t api_get_captured_webhooks_count() { return 0; }

int api_get_last_captured_webhook(char* url_out, size_t url_cap)
{
  if (url_out && url_cap > 0) url_out[0] = '\0';
  return 0;
}

uint64_t api_get_detected_urls_count() { return dg_standalone::core::script_url_count(); }

int api_inspect_lua_buffer(const char* source, size_t len, char* reason_out, size_t reason_cap)
{
  auto res = dg_standalone::core::inspect_buffer(source, len, "<api>");
  if (reason_out && reason_cap > 0) {
    if (res.reason.empty()) reason_out[0] = '\0';
    else { std::strncpy(reason_out, res.reason.c_str(), reason_cap - 1); reason_out[reason_cap - 1] = '\0'; }
  }
  return res.suspicious ? 1 : 0;
}

int api_get_last_detected_url(char* url_out, size_t url_cap)
{
  std::string url = dg_standalone::core::last_script_url();
  if (url.empty()) {
    if (url_out && url_cap > 0) url_out[0] = '\0';
    return 0;
  }
  if (url_out && url_cap > 0) {
    std::strncpy(url_out, url.c_str(), url_cap - 1);
    url_out[url_cap - 1] = '\0';
  }
  return 1;
}

const DialogGuardAPI g_api {
  sizeof(DialogGuardAPI),
  DIALOG_GUARD_API_VERSION,
  api_is_enabled,
  api_get_mode,
  api_get_action,
  api_protect_client_dialog_api,
  api_get_blocked_count,
  api_get_redacted_count,
  api_get_scanned_scripts_count,
  api_get_flagged_scripts_count,
  api_reload_config,
  api_inspect_lua_buffer,
  api_is_active_dialog_protected,
  api_get_captured_webhooks_count,
  api_get_last_captured_webhook,
  api_get_detected_urls_count,
  api_get_last_detected_url
};

} // namespace

extern "C" {

DG_EXPORT aml::ModInfo* __GetModInfo() { return &g_mod_info; }
DG_EXPORT void OnModPreLoad() { start_once(); }
DG_EXPORT void OnModLoad() { start_once(); }
DG_EXPORT void OnAllModsLoaded() { start_once(); }
DG_EXPORT void OnModUnload() { dg_standalone::hooks::stop_watcher(); }
DG_EXPORT jint JNI_OnLoad(JavaVM*, void*) { start_once(); return JNI_VERSION_1_6; }
DG_EXPORT const DialogGuardAPI* DialogGuard_GetAPI(void) { return &g_api; }

}
