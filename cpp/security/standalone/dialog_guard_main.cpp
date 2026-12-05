#include "dialog_guard_api.h"
#include "dialog_guard.h"

#include "aml_stuff.h"

#include <atomic>
#include <chrono>
#include <cstring>
#include <dlfcn.h>
#include <jni.h>
#include <mutex>
#include <string>
#include <thread>

#define DG_EXPORT __attribute__((visibility("default")))

namespace {

std::mutex g_init_mutex;
bool g_aml_bound = false;
bool g_watcher_started = false;
std::atomic<bool> g_unloaded { false };
aml::ModInfo g_mod_info("com.aarmaaa28.dialogguard", "DialogGuard", 2, 0, 0, "Aarmaaa28");
std::atomic<aml::IAML*> g_aml { nullptr };

void toast_via_aml(bool long_duration, const char* msg)
{
  if (auto* aml_ptr = g_aml.load(std::memory_order_acquire); aml_ptr && msg) {
    aml_ptr->ShowToast(long_duration, "%s", msg);
  }
}

void start_once()
{
  std::lock_guard<std::mutex> lock(g_init_mutex);
  if (g_unloaded.load(std::memory_order_acquire)) return;

  if (!g_aml_bound) {
    using GetInterfaceFn = void* (*)(const char*);
    auto get_iface = reinterpret_cast<GetInterfaceFn>(dlsym(RTLD_DEFAULT, "GetInterface"));
    void* aml_handle = nullptr;
    if (!get_iface && (aml_handle = dlopen("libAML.so", RTLD_LAZY | RTLD_NOLOAD)) != nullptr) {
      get_iface = reinterpret_cast<GetInterfaceFn>(dlsym(aml_handle, "GetInterface"));
    }
    if (get_iface) {
      if (auto* aml_ptr = reinterpret_cast<aml::IAML*>(get_iface("AMLInterface"))) {
        g_aml.store(aml_ptr, std::memory_order_release);
        const char* dp = aml_ptr->GetAndroidDataPath();
        const char* dr = aml_ptr->GetAndroidDataRootPath();
        const char* cp = aml_ptr->GetConfigPath();
        dg_standalone::core::set_aml_paths(dp ? dp : "", dr ? dr : "", cp ? cp : "");
        dg_standalone::core::set_toast_callback(toast_via_aml);
        g_aml_bound = true;
      }
    }
    if (aml_handle) dlclose(aml_handle);
  }

  if (!g_watcher_started) {
    g_watcher_started = true;
    dg_standalone::hooks::start_watcher();
  }
}

__attribute__((constructor)) void dg_on_so_load()
{
  std::thread([]() {
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    if (!g_unloaded.load(std::memory_order_acquire)) start_once();
  }).detach();
}

int api_is_enabled() { return dg_standalone::core::is_enabled() ? 1 : 0; }
int api_get_mode() { return static_cast<int>(dg_standalone::core::get_mode()); }
int api_get_action() { return static_cast<int>(dg_standalone::core::get_action()); }
int api_protect_clientside_api() { return dg_standalone::core::protect_dialog_apis() ? 1 : 0; }
uint64_t api_get_blocked_count() { return dg_standalone::core::blocked_count(); }
uint64_t api_get_redacted_count() { return dg_standalone::core::redacted_count(); }
uint64_t api_get_scanned_scripts_count() { return dg_standalone::core::scanned_scripts_count(); }
uint64_t api_get_flagged_scripts_count() { return dg_standalone::core::flagged_scripts_count(); }
void api_reload_config() { dg_standalone::core::reload_config(); }
int api_is_active_dialog_protected() { return dg_standalone::core::should_protect_active_dialog() ? 1 : 0; }
uint64_t api_get_captured_webhooks_count() { return dg_standalone::core::captured_webhooks_count(); }

int api_inspect_lua_buffer(const char* source, size_t len, char* reason_out, size_t reason_cap)
{
  auto res = dg_standalone::core::inspect_buffer(source, len, "<api>");
  if (reason_out && reason_cap > 0) {
    if (res.reason.empty()) reason_out[0] = '\0';
    else { std::strncpy(reason_out, res.reason.c_str(), reason_cap - 1); reason_out[reason_cap - 1] = '\0'; }
  }
  return res.suspicious ? 1 : 0;
}

int api_get_last_captured_webhook(char* url_out, size_t url_cap)
{
  std::string url = dg_standalone::core::last_captured_webhook();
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

int api_send_samp_message(uint32_t color_rgb, const char* msg)
{
  if (!msg || !*msg) return 0;
  dg_standalone::hooks::sendSampMessage(msg, color_rgb);
  return 1;
}

const DialogGuardAPI g_api {
  sizeof(DialogGuardAPI),
  DIALOG_GUARD_API_VERSION,
  api_is_enabled,
  api_get_mode,
  api_get_action,
  api_protect_clientside_api,
  api_get_blocked_count,
  api_get_redacted_count,
  api_get_scanned_scripts_count,
  api_get_flagged_scripts_count,
  api_reload_config,
  api_inspect_lua_buffer,
  api_is_active_dialog_protected,
  api_get_captured_webhooks_count,
  api_get_last_captured_webhook,
  api_send_samp_message
};

} // namespace

extern "C" {

DG_EXPORT aml::ModInfo* __GetModInfo();
DG_EXPORT void OnModPreLoad();
DG_EXPORT void OnModLoad();
DG_EXPORT void OnAllModsLoaded();
DG_EXPORT void OnModUnload();
DG_EXPORT jint JNI_OnLoad(JavaVM*, void*);

DG_EXPORT aml::ModInfo* __GetModInfo() { return &g_mod_info; }
DG_EXPORT void OnModPreLoad() { start_once(); }
DG_EXPORT void OnModLoad() { start_once(); }
DG_EXPORT void OnAllModsLoaded() { start_once(); }
DG_EXPORT void OnModUnload()
{
  g_unloaded.store(true, std::memory_order_release);
  dg_standalone::hooks::stop_watcher();
}
DG_EXPORT jint JNI_OnLoad(JavaVM*, void*) { start_once(); return JNI_VERSION_1_6; }
DG_EXPORT const DialogGuardAPI* DialogGuard_GetAPI(void) { return &g_api; }

}
