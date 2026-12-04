#pragma once

namespace dg_standalone {
namespace hooks {

void start_watcher();
void stop_watcher();
bool is_luajit_hooked();
bool is_samp_hooked();
bool is_deferred_to_builtin();

} // namespace hooks
} // namespace dg_standalone
