#include "dialog_guard.h"

#include "hook/monethook.h"
#include "lua.h"
#include "raknet/BitStream.h"
#include "raknet/RakClientInterface.h"
#include "raknet/RakNetTypes.h"
#include "raknet/StringCompressor.h"
#include "rapidjson/document.h"
#include "rapidjson/istreamwrapper.h"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <elf.h>
#include <fstream>
#include <link.h>
#include <mutex>
#include <netdb.h>
#include <netinet/in.h>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

bool hook_ok(monethook::detail::hook_result r)
{
  return r == monethook::detail::hook_result::success || r == monethook::detail::hook_result::already_hooked;
}

std::string to_lower(std::string_view s)
{
  std::string out;
  out.reserve(s.size());
  for (char raw : s) out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(raw))));
  return out;
}

std::atomic<bool> g_stop_requested { false };
std::atomic<bool> g_luajit_hooked { false };
std::atomic<bool> g_samp_hooked { false };
std::atomic<bool> g_samp_rx_active { false };
std::atomic<bool> g_native_net_hooked { false };
std::atomic<bool> g_deferred_builtin { false };
std::thread g_watcher_thread;
std::mutex g_watcher_lifecycle_mutex;
std::mutex g_watcher_cv_mutex;
std::condition_variable g_watcher_cv;

std::mutex g_hooked_addrs_mutex;
std::unordered_set<std::uintptr_t> g_hooked_addrs;

bool mark_addr_hooked(std::uintptr_t addr)
{
  if (addr == 0) return false;
  std::lock_guard<std::mutex> lock(g_hooked_addrs_mutex);
  return g_hooked_addrs.insert(addr).second;
}

// ------ In-Memory ELF Dynamic Symbol Resolver (Namespace-Independent) ------

struct elf_lib_entry {
  std::string path;
  std::uintptr_t base { 0 };
  std::uintptr_t end { 0 };
  const ElfW(Phdr)* phdr { nullptr };
  ElfW(Half) phnum { 0 };
};

std::uint32_t elf_sysv_hash(const char* name)
{
  std::uint32_t h = 0, g = 0;
  for (const auto* p = reinterpret_cast<const unsigned char*>(name); *p; ++p) {
    h = (h << 4) + *p;
    g = h & 0xf0000000u;
    if (g) h ^= (g >> 24);
    h &= ~g;
  }
  return h;
}

std::uint32_t elf_gnu_hash(const char* name)
{
  std::uint32_t h = 5381u;
  for (const auto* p = reinterpret_cast<const unsigned char*>(name); *p; ++p) {
    h = (h << 5) + h + *p;
  }
  return h;
}

void* elf_resolve_symbol_mem(const elf_lib_entry& lib, const char* sym_name)
{
  if (!sym_name || !*sym_name || lib.base == 0) return nullptr;

  const ElfW(Phdr)* phdr = lib.phdr;
  ElfW(Half) phnum = lib.phnum;
  ElfW(Addr) load_bias = 0;
  std::uintptr_t max_end = lib.end;

  if (!phdr || phnum == 0) {
    const auto* ehdr = reinterpret_cast<const ElfW(Ehdr)*>(lib.base);
    if (ehdr->e_ident[EI_MAG0] != ELFMAG0 || ehdr->e_ident[EI_MAG1] != ELFMAG1
        || ehdr->e_ident[EI_MAG2] != ELFMAG2 || ehdr->e_ident[EI_MAG3] != ELFMAG3) {
      return nullptr;
    }
    constexpr unsigned char kExpectedClass = (sizeof(void*) == 8) ? ELFCLASS64 : ELFCLASS32;
    if (ehdr->e_ident[EI_CLASS] != kExpectedClass || ehdr->e_phoff == 0 || ehdr->e_phnum == 0) {
      return nullptr;
    }
    phdr = reinterpret_cast<const ElfW(Phdr)*>(lib.base + ehdr->e_phoff);
    phnum = ehdr->e_phnum;
    bool found_load = false;
    for (ElfW(Half) i = 0; i < phnum; ++i) {
      if (phdr[i].p_type == PT_LOAD) {
        if (!found_load) {
          load_bias = static_cast<ElfW(Addr)>(lib.base) - phdr[i].p_vaddr;
          found_load = true;
        }
        std::uintptr_t seg_end = static_cast<std::uintptr_t>(load_bias + phdr[i].p_vaddr + phdr[i].p_memsz);
        if (seg_end > max_end) max_end = seg_end;
      }
    }
    if (!found_load) return nullptr;
  } else {
    load_bias = static_cast<ElfW(Addr)>(lib.base);
    bool found_load = false;
    for (ElfW(Half) i = 0; i < phnum; ++i) {
      if (phdr[i].p_type == PT_LOAD) {
        found_load = true;
        std::uintptr_t seg_start = static_cast<std::uintptr_t>(load_bias + phdr[i].p_vaddr);
        std::uintptr_t seg_end = seg_start + static_cast<std::uintptr_t>(phdr[i].p_memsz);
        if (seg_end > max_end) max_end = seg_end;
      }
    }
    if (!found_load) return nullptr;
  }

  const ElfW(Dyn)* dyn = nullptr;
  for (ElfW(Half) i = 0; i < phnum; ++i) {
    if (phdr[i].p_type == PT_DYNAMIC && phdr[i].p_memsz >= sizeof(ElfW(Dyn))) {
      std::uintptr_t daddr = static_cast<std::uintptr_t>(load_bias + phdr[i].p_vaddr);
      if (daddr >= (lib.base) && daddr + sizeof(ElfW(Dyn)) <= max_end) {
        dyn = reinterpret_cast<const ElfW(Dyn)*>(daddr);
      }
      break;
    }
  }
  if (!dyn) return nullptr;

  ElfW(Addr) symtab_raw = 0, strtab_raw = 0, hash_raw = 0, gnu_hash_raw = 0;
  std::size_t strsz = 0, syment = sizeof(ElfW(Sym));
  for (int guard = 0; guard < 512 && dyn[guard].d_tag != DT_NULL; ++guard) {
    switch (dyn[guard].d_tag) {
      case DT_SYMTAB: symtab_raw = dyn[guard].d_un.d_ptr; break;
      case DT_STRTAB: strtab_raw = dyn[guard].d_un.d_ptr; break;
      case DT_STRSZ: strsz = static_cast<std::size_t>(dyn[guard].d_un.d_val); break;
      case DT_SYMENT: syment = static_cast<std::size_t>(dyn[guard].d_un.d_val); break;
      case DT_HASH: hash_raw = dyn[guard].d_un.d_ptr; break;
      case DT_GNU_HASH: gnu_hash_raw = dyn[guard].d_un.d_ptr; break;
      default: break;
    }
  }
  if (!symtab_raw || !strtab_raw || syment < sizeof(ElfW(Sym))) return nullptr;

  auto fix_ptr = [&](ElfW(Addr) raw) -> std::uintptr_t {
    if (raw == 0) return 0;
    std::uintptr_t p = static_cast<std::uintptr_t>(raw);
    if (p >= lib.base && p < max_end) return p;
    std::uintptr_t reloc = static_cast<std::uintptr_t>(load_bias + raw);
    if (reloc >= lib.base && reloc < max_end) return reloc;
    return 0;
  };

  std::uintptr_t symtab_addr = fix_ptr(symtab_raw);
  std::uintptr_t strtab_addr = fix_ptr(strtab_raw);
  if (!symtab_addr || !strtab_addr) return nullptr;
  const char* strtab = reinterpret_cast<const char*>(strtab_addr);
  std::size_t str_limit = (strsz > 0) ? strsz : (max_end - strtab_addr);

  auto check_sym = [&](std::uint32_t idx) -> void* {
    std::uintptr_t saddr = symtab_addr + static_cast<std::uintptr_t>(idx) * syment;
    if (saddr + sizeof(ElfW(Sym)) > max_end) return nullptr;
    const auto* sym = reinterpret_cast<const ElfW(Sym)*>(saddr);
    if (sym->st_name >= str_limit || sym->st_shndx == SHN_UNDEF || sym->st_value == 0) return nullptr;
    if (std::strncmp(strtab + sym->st_name, sym_name, str_limit - sym->st_name) == 0) {
      return reinterpret_cast<void*>(static_cast<std::uintptr_t>(load_bias + sym->st_value));
    }
    return nullptr;
  };

  if (std::uintptr_t gh_addr = fix_ptr(gnu_hash_raw); gh_addr && gh_addr + 16 <= max_end) {
    const auto* gh = reinterpret_cast<const std::uint32_t*>(gh_addr);
    std::uint32_t nbuckets = gh[0];
    std::uint32_t symoffset = gh[1];
    std::uint32_t bloom_size = gh[2];
    if (nbuckets > 0 && nbuckets < 131072 && bloom_size > 0 && bloom_size < 131072) {
      std::uintptr_t buckets_addr = gh_addr + 16 + static_cast<std::uintptr_t>(bloom_size) * sizeof(ElfW(Addr));
      std::uintptr_t chains_addr = buckets_addr + static_cast<std::uintptr_t>(nbuckets) * sizeof(std::uint32_t);
      if (chains_addr <= max_end) {
        const auto* buckets = reinterpret_cast<const std::uint32_t*>(buckets_addr);
        const auto* chains = reinterpret_cast<const std::uint32_t*>(chains_addr);
        std::uint32_t h = elf_gnu_hash(sym_name);
        std::uint32_t symidx = buckets[h % nbuckets];
        if (symidx >= symoffset) {
          for (std::uint32_t step = 0; step < 65536; ++step, ++symidx) {
            std::uintptr_t caddr = chains_addr + static_cast<std::uintptr_t>(symidx - symoffset) * sizeof(std::uint32_t);
            if (caddr + sizeof(std::uint32_t) > max_end) break;
            std::uint32_t cval = chains[symidx - symoffset];
            if (((cval ^ h) & ~1u) == 0) {
              if (void* hit = check_sym(symidx)) return hit;
            }
            if ((cval & 1u) != 0) break;
          }
        }
      }
    }
  }

  if (std::uintptr_t sysv_hash_addr = fix_ptr(hash_raw); sysv_hash_addr && sysv_hash_addr + 8 <= max_end) {
    const auto* htbl = reinterpret_cast<const std::uint32_t*>(sysv_hash_addr);
    std::uint32_t nbuckets = htbl[0];
    std::uint32_t nchain = htbl[1];
    if (nbuckets > 0 && nbuckets < 131072 && nchain > 0 && nchain < 262144
        && sysv_hash_addr + (2u + nbuckets + nchain) * sizeof(std::uint32_t) <= max_end) {
      const auto* buckets = htbl + 2;
      const auto* chains = buckets + nbuckets;
      std::uint32_t h = elf_sysv_hash(sym_name);
      std::uint32_t symidx = buckets[h % nbuckets];
      for (std::uint32_t step = 0; symidx != 0 && symidx < nchain && step < nchain; ++step) {
        if (void* hit = check_sym(symidx)) return hit;
        symidx = chains[symidx];
      }
    }
  }

  return nullptr;
}

std::vector<elf_lib_entry> collect_loaded_elf_libs()
{
  std::vector<elf_lib_entry> out;
  std::unordered_set<std::string> seen_paths;

  auto phdr_cb = [](struct dl_phdr_info* info, size_t, void* data) -> int {
    if (!info || !info->dlpi_name || !info->dlpi_name[0] || !info->dlpi_phdr || info->dlpi_phnum == 0) return 0;
    auto* vec = static_cast<std::vector<elf_lib_entry>*>(data);
    elf_lib_entry e;
    e.path = info->dlpi_name;
    e.base = static_cast<std::uintptr_t>(info->dlpi_addr);
    e.phdr = info->dlpi_phdr;
    e.phnum = info->dlpi_phnum;
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
      if (info->dlpi_phdr[i].p_type == PT_LOAD) {
        std::uintptr_t seg_end = static_cast<std::uintptr_t>(info->dlpi_addr + info->dlpi_phdr[i].p_vaddr + info->dlpi_phdr[i].p_memsz);
        if (seg_end > e.end) e.end = seg_end;
      }
    }
    if (e.base != 0 && e.end > e.base) vec->push_back(std::move(e));
    return 0;
  };
  dl_iterate_phdr(phdr_cb, &out);
  for (const auto& e : out) seen_paths.insert(e.path);

  struct local_map_span {
    std::uintptr_t start { 0 };
    std::uintptr_t end { 0 };
    bool readable_base { false };
    bool has_exec { false };
  };
  std::unordered_map<std::string, local_map_span> local_maps;
  if (std::ifstream ifs { "/proc/self/maps" }; ifs) {
    std::string line;
    while (std::getline(ifs, line)) {
      std::istringstream iss { line };
      std::uintptr_t seg_start = 0, seg_end = 0, seg_off = 0;
      char sep = 0, c_r = 0, c_w = 0, c_x = 0, c_s = 0;
      std::uint16_t d1 = 0, d2 = 0;
      std::uint64_t inode = 0;
      std::string path;
      if (!(iss >> std::hex >> seg_start >> sep >> seg_end >> c_r >> c_w >> c_x >> c_s
          >> seg_off >> d1 >> sep >> d2 >> std::dec >> inode >> std::ws)) {
        continue;
      }
      std::getline(iss, path);
      if (path.empty() || path.front() != '/' || seen_paths.count(path) > 0) continue;
      auto it = local_maps.find(path);
      if (it == local_maps.end()) {
        local_maps.emplace(std::move(path), local_map_span { seg_start, seg_end, c_r == 'r', c_x == 'x' });
      } else {
        if (seg_start < it->second.start) {
          it->second.start = seg_start;
          it->second.readable_base = (c_r == 'r');
        }
        if (seg_end > it->second.end) it->second.end = seg_end;
        if (c_x == 'x') it->second.has_exec = true;
      }
    }
  }
  for (const auto& entry : local_maps) {
    if (entry.second.readable_base && entry.second.has_exec && entry.second.end > entry.second.start) {
      elf_lib_entry e;
      e.path = entry.first;
      e.base = entry.second.start;
      e.end = entry.second.end;
      out.push_back(std::move(e));
    }
  }
  return out;
}

std::string lib_basename(std::string_view path)
{
  auto slash = path.find_last_of('/');
  if (slash != std::string_view::npos && slash + 1 < path.size()) {
    return std::string(path.substr(slash + 1));
  }
  return std::string(path);
}

struct lib_sym_lookup {
  const elf_lib_entry* lib { nullptr };
  void* dl_handle { nullptr };
  bool dl_owned { false };
  bool used_elf_mem { false };

  explicit lib_sym_lookup(const elf_lib_entry& entry) : lib(&entry)
  {
    dl_handle = dlopen(entry.path.c_str(), RTLD_LAZY | RTLD_NOLOAD);
    if (!dl_handle) {
      std::string base = lib_basename(entry.path);
      if (!base.empty() && base != entry.path) {
        dl_handle = dlopen(base.c_str(), RTLD_LAZY | RTLD_NOLOAD);
      }
    }
    if (dl_handle) dl_owned = true;
  }
  ~lib_sym_lookup()
  {
    if (dl_owned && dl_handle) dlclose(dl_handle);
  }
  lib_sym_lookup(const lib_sym_lookup&) = delete;
  lib_sym_lookup& operator=(const lib_sym_lookup&) = delete;

  void* find(const char* name)
  {
    if (dl_handle) {
      if (void* s = dlsym(dl_handle, name)) return s;
    }
    if (lib) {
      if (void* s = elf_resolve_symbol_mem(*lib, name)) {
        used_elf_mem = true;
        return s;
      }
    }
    return nullptr;
  }
};

// ------ Dynamic LuaJIT C API (zero DT_NEEDED) ------
struct {
  lua_State* (*l_newstate)(void) = nullptr;
  lua_State* (*newstate)(void*, void*) = nullptr;
  lua_State* (*newthread)(lua_State*) = nullptr;
  int (*loadx)(lua_State*, lua_Reader, void*, const char*, const char*) = nullptr;
  int (*load)(lua_State*, lua_Reader, void*, const char*) = nullptr;
  int (*loadbufferx)(lua_State*, const char*, size_t, const char*, const char*) = nullptr;
  int (*loadbuffer)(lua_State*, const char*, size_t, const char*) = nullptr;
  int (*loadfilex)(lua_State*, const char*, const char*) = nullptr;
  int (*loadfile)(lua_State*, const char*) = nullptr;
  void (*close)(lua_State*) = nullptr;
  int (*gettop)(lua_State*) = nullptr;
  void (*settop)(lua_State*, int) = nullptr;
  int (*checkstack)(lua_State*, int) = nullptr;
  int (*type)(lua_State*, int) = nullptr;
  const char* (*tolstring)(lua_State*, int, size_t*) = nullptr;
  lua_Integer (*tointeger)(lua_State*, int) = nullptr;
  int (*toboolean)(lua_State*, int) = nullptr;
  lua_CFunction (*tocfunction)(lua_State*, int) = nullptr;
  const void* (*topointer)(lua_State*, int) = nullptr;
  lua_State* (*tothread)(lua_State*, int) = nullptr;
  void (*pushnil)(lua_State*) = nullptr;
  void (*pushboolean)(lua_State*, int) = nullptr;
  void (*pushinteger)(lua_State*, lua_Integer) = nullptr;
  void (*pushlstring)(lua_State*, const char*, size_t) = nullptr;
  void (*pushstring)(lua_State*, const char*) = nullptr;
  void (*pushvalue)(lua_State*, int) = nullptr;
  void (*pushcclosure)(lua_State*, lua_CFunction, int) = nullptr;
  void (*getfield)(lua_State*, int, const char*) = nullptr;
  void (*setfield)(lua_State*, int, const char*) = nullptr;
  void (*rawget)(lua_State*, int) = nullptr;
  void (*rawgeti)(lua_State*, int, int) = nullptr;
  void (*rawset)(lua_State*, int) = nullptr;
  void (*replace)(lua_State*, int) = nullptr;
  void (*insert)(lua_State*, int) = nullptr;
  void (*createtable)(lua_State*, int, int) = nullptr;
  int (*getmetatable)(lua_State*, int) = nullptr;
  int (*setmetatable)(lua_State*, int) = nullptr;
  int (*next)(lua_State*, int) = nullptr;
  void (*concat)(lua_State*, int) = nullptr;
  int (*dump)(lua_State*, lua_Writer, void*) = nullptr;
  const char* (*getupvalue)(lua_State*, int, int) = nullptr;
  int (*getstack)(lua_State*, int, lua_Debug*) = nullptr;
  const char* (*getlocal)(lua_State*, const lua_Debug*, int) = nullptr;
  int (*getinfo)(lua_State*, const char*, lua_Debug*) = nullptr;
  int (*pcall)(lua_State*, int, int, int) = nullptr;
  void (*call)(lua_State*, int, int) = nullptr;
  int (*resume)(lua_State*, int) = nullptr;
  int (*error)(lua_State*) = nullptr;
} g_lua;

struct vm_scan_budget {
  int calls_seen { 0 };
  int scans_done { 0 };
  std::chrono::steady_clock::time_point last_scan {};
};

std::mutex g_states_mutex;
std::unordered_map<lua_State*, std::string> g_guarded_states;
std::unordered_map<lua_State*, int> g_early_probe_count;
std::unordered_map<lua_State*, vm_scan_budget> g_vm_scan_budgets;
std::unordered_set<lua_State*> g_fully_guarded_states;
std::unordered_set<lua_State*> g_state_disk_inspected;
std::unordered_set<lua_State*> g_suspicious_states;
std::unordered_set<std::string> g_suspicious_labels;
std::unordered_map<lua_State*, lua_State*> g_effil_parent;
std::unordered_map<std::string, lua_State*> g_script_states;
std::unordered_set<lua_State*> g_pending_unload_states;
std::unordered_map<lua_State*, int> g_unload_attempts;
std::unordered_set<lua_State*> g_unloaded_states;
std::atomic<bool> g_has_pending_unloads { false };
constexpr std::size_t kGuardCacheSlots = 8;
std::array<std::atomic<lua_State*>, kGuardCacheSlots> g_guard_cache {};
std::atomic<std::size_t> g_guard_cache_next { 0 };
thread_local lua_State* tl_active_lua_state = nullptr;
thread_local int g_load_depth = 0;
thread_local bool g_in_lua_guard = false;

struct active_lua_state_guard {
  lua_State* prev;
  explicit active_lua_state_guard(lua_State* L) : prev(tl_active_lua_state) { tl_active_lua_state = L; }
  ~active_lua_state_guard() { tl_active_lua_state = prev; }
  active_lua_state_guard(const active_lua_state_guard&) = delete;
  active_lua_state_guard& operator=(const active_lua_state_guard&) = delete;
};

struct scope_bool_guard {
  bool& flag;
  explicit scope_bool_guard(bool& f) : flag(f) { flag = true; }
  ~scope_bool_guard() { flag = false; }
  scope_bool_guard(const scope_bool_guard&) = delete;
  scope_bool_guard& operator=(const scope_bool_guard&) = delete;
};

struct scope_depth_guard {
  int& depth;
  explicit scope_depth_guard(int& d) : depth(d) { ++depth; }
  ~scope_depth_guard() { --depth; }
  scope_depth_guard(const scope_depth_guard&) = delete;
  scope_depth_guard& operator=(const scope_depth_guard&) = delete;
};

bool is_state_guard_cached(lua_State* L)
{
  for (const auto& slot : g_guard_cache) {
    if (slot.load(std::memory_order_acquire) == L) return true;
  }
  return false;
}

void cache_guarded_state(lua_State* L)
{
  for (const auto& slot : g_guard_cache) {
    if (slot.load(std::memory_order_relaxed) == L) return;
  }
  std::size_t idx = g_guard_cache_next.fetch_add(1, std::memory_order_relaxed) % kGuardCacheSlots;
  g_guard_cache[idx].store(L, std::memory_order_release);
}

void uncache_guarded_state(lua_State* L)
{
  for (auto& slot : g_guard_cache) {
    lua_State* expected = L;
    slot.compare_exchange_strong(expected, nullptr, std::memory_order_release, std::memory_order_relaxed);
  }
}

bool has_lua_wrap_api()
{
  return g_lua.gettop && g_lua.settop && g_lua.type && g_lua.tolstring
      && g_lua.tointeger && g_lua.toboolean && g_lua.pushnil && g_lua.pushboolean
      && g_lua.pushinteger && g_lua.pushlstring && g_lua.pushstring && g_lua.pushvalue
      && g_lua.pushcclosure && g_lua.getfield && g_lua.setfield && g_lua.rawset
      && g_lua.createtable && g_lua.getmetatable && g_lua.setmetatable && g_lua.pcall;
}

int call_orig_pcall(lua_State* L, int nargs, int nresults, int errfunc);

bool is_generic_state_label(std::string_view s)
{
  return s.empty() || s == "lua_call" || s == "lua_pcall" || s == "lua_resume"
      || s == "lua_state" || s == "<buffer>" || s == "unknown" || s == "unknown script"
      || (s.rfind("compat", 0) == 0 && s.find('/') == std::string_view::npos);
}

std::string strip_chunk_prefix(std::string_view s)
{
  while (!s.empty() && s.front() == '@') s.remove_prefix(1);
  return std::string(s);
}

std::string read_script_info_label(lua_State* L, int info_idx)
{
  std::string out;
  int base = g_lua.gettop(L);
  for (const char* field : { "path", "filename", "name" }) {
    g_lua.getfield(L, info_idx, field);
    if (g_lua.type(L, -1) == LUA_TSTRING) {
      size_t len = 0;
      const char* s = g_lua.tolstring(L, -1, &len);
      if (s && len > 0) {
        out.assign(s, len);
        g_lua.settop(L, base);
        break;
      }
    }
    g_lua.settop(L, base);
  }
  return out;
}

std::string resolve_this_script_label(lua_State* L)
{
  if (!L || !has_lua_wrap_api()) return {};
  if (g_lua.checkstack) g_lua.checkstack(L, 4);
  int saved_top = g_lua.gettop(L);
  std::string resolved;
  g_lua.getfield(L, LUA_GLOBALSINDEX, "thisScript");
  if (g_lua.type(L, -1) == LUA_TFUNCTION && call_orig_pcall(L, 0, 1, 0) == LUA_OK && g_lua.gettop(L) > saved_top) {
    resolved = read_script_info_label(L, g_lua.gettop(L));
  }
  g_lua.settop(L, saved_top);
  if (!resolved.empty()) {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    g_guarded_states[L] = resolved;
    g_script_states[resolved] = L;
    g_script_states["@" + resolved] = L;
  }
  return resolved;
}

void ensure_coroutine_linked(lua_State* L);

std::string get_state_label(lua_State* L)
{
  ensure_coroutine_linked(L);
  std::string cached;
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    if (auto it = g_guarded_states.find(L); it != g_guarded_states.end()) {
      cached = it->second;
    }
  }
  if (!is_generic_state_label(cached)) return cached;
  if (L && !g_in_lua_guard && has_lua_wrap_api()) {
    scope_bool_guard guard(g_in_lua_guard);
    std::string resolved = resolve_this_script_label(L);
    if (!resolved.empty()) return resolved;
  }
  return cached.empty() ? std::string("unknown script") : cached;
}

std::string get_cached_state_label_only(lua_State* L)
{
  if (!L) return "unknown script";
  std::lock_guard<std::mutex> lock(g_states_mutex);
  if (auto it = g_guarded_states.find(L); it != g_guarded_states.end() && !is_generic_state_label(it->second)) {
    return it->second;
  }
  lua_State* cur = L;
  for (int i = 0; i < 8 && cur; ++i) {
    auto pit = g_effil_parent.find(cur);
    if (pit == g_effil_parent.end() || !pit->second || pit->second == cur) break;
    cur = pit->second;
    if (auto it = g_guarded_states.find(cur); it != g_guarded_states.end() && !is_generic_state_label(it->second)) {
      return it->second;
    }
  }
  if (auto it = g_guarded_states.find(L); it != g_guarded_states.end() && !it->second.empty()) return it->second;
  return "unknown script";
}

lua_State* resolve_root_state_locked(lua_State* L)
{
  lua_State* cur = L;
  for (int i = 0; i < 8 && cur; ++i) {
    auto it = g_effil_parent.find(cur);
    if (it == g_effil_parent.end() || !it->second || it->second == cur) break;
    cur = it->second;
  }
  return cur;
}

void link_child_state(lua_State* child, lua_State* parent)
{
  if (!child || !parent || child == parent) return;
  std::lock_guard<std::mutex> lock(g_states_mutex);
  if (g_effil_parent.size() > 1024) g_effil_parent.clear();
  lua_State* root = resolve_root_state_locked(parent);
  g_effil_parent[child] = root;
  std::string lbl;
  if (auto it = g_guarded_states.find(root); it != g_guarded_states.end() && !is_generic_state_label(it->second)) {
    lbl = it->second;
    g_guarded_states[child] = lbl;
  }
  if (g_suspicious_states.count(root) > 0 || (!lbl.empty() && g_suspicious_labels.count(lbl) > 0)) {
    g_suspicious_states.insert(child);
  }
}

void ensure_coroutine_linked(lua_State* L)
{
  lua_State* active = tl_active_lua_state;
  if (!L || !active || L == active) return;
  bool known = false;
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    known = (g_effil_parent.count(L) > 0) || (g_guarded_states.count(L) > 0);
  }
  if (!known) link_child_state(L, active);
}

void mark_state_flag(lua_State* L, std::unordered_set<lua_State*>& state_set, std::unordered_set<std::string>& label_set)
{
  if (!L) return;
  std::string lbl;
  lua_State* root = L;
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    root = resolve_root_state_locked(L);
    if (state_set.size() > 512) state_set.clear();
    state_set.insert(L);
    state_set.insert(root);
    if (auto it = g_guarded_states.find(root); it != g_guarded_states.end() && !is_generic_state_label(it->second)) {
      lbl = it->second;
    } else if (auto it2 = g_guarded_states.find(L); it2 != g_guarded_states.end() && !is_generic_state_label(it2->second)) {
      lbl = it2->second;
    }
  }
  if (lbl.empty() && !g_in_lua_guard && has_lua_wrap_api()) {
    scope_bool_guard guard(g_in_lua_guard);
    lbl = resolve_this_script_label(root);
  }
  if (!is_generic_state_label(lbl)) {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    if (label_set.size() > 512) label_set.clear();
    label_set.insert(lbl);
  }
}

bool check_state_flag(lua_State* L, const std::unordered_set<lua_State*>& state_set, const std::unordered_set<std::string>& label_set)
{
  if (!L) return false;
  ensure_coroutine_linked(L);
  std::string lbl;
  lua_State* root = L;
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    root = resolve_root_state_locked(L);
    if (state_set.count(L) > 0 || state_set.count(root) > 0) return true;
    if (auto it = g_guarded_states.find(root); it != g_guarded_states.end() && !is_generic_state_label(it->second)) {
      lbl = it->second;
      if (label_set.count(lbl) > 0) return true;
    }
  }
  if (lbl.empty() && !g_in_lua_guard && has_lua_wrap_api()) {
    scope_bool_guard guard(g_in_lua_guard);
    lbl = resolve_this_script_label(root);
    if (!is_generic_state_label(lbl)) {
      std::lock_guard<std::mutex> lock(g_states_mutex);
      return label_set.count(lbl) > 0;
    }
  }
  return false;
}

void mark_state_suspicious(lua_State* L) { mark_state_flag(L, g_suspicious_states, g_suspicious_labels); }
bool is_state_suspicious(lua_State* L) { return check_state_flag(L, g_suspicious_states, g_suspicious_labels); }

void queue_state_unload(lua_State* L)
{
  if (!L || !dg_standalone::core::unload_suspicious_scripts()) return;
  std::lock_guard<std::mutex> lock(g_states_mutex);
  lua_State* target = resolve_root_state_locked(L);
  if (target == L) {
    auto lit = g_guarded_states.find(L);
    if (lit != g_guarded_states.end() && !is_generic_state_label(lit->second)) {
      if (auto sit = g_script_states.find(lit->second); sit != g_script_states.end() && sit->second) {
        target = sit->second;
      }
    }
  }
  if (target && g_unloaded_states.count(target) == 0) {
    g_pending_unload_states.insert(target);
    g_has_pending_unloads.store(true, std::memory_order_release);
  }
}

bool is_samp_ready_lua(lua_State* L, int saved_top)
{
  g_lua.getfield(L, LUA_GLOBALSINDEX, "isSampAvailable");
  if (g_lua.type(L, -1) == LUA_TFUNCTION) {
    bool ready = (call_orig_pcall(L, 0, 1, 0) == LUA_OK && g_lua.gettop(L) > saved_top && g_lua.toboolean(L, -1) != 0);
    g_lua.settop(L, saved_top);
    return ready;
  }
  g_lua.settop(L, saved_top);
  return true;
}

bool find_chat_sender_lua(lua_State* L, int saved_top)
{
  g_lua.getfield(L, LUA_GLOBALSINDEX, "sendSampMessage");
  if (g_lua.type(L, -1) == LUA_TFUNCTION) return true;
  g_lua.settop(L, saved_top);
  g_lua.getfield(L, LUA_GLOBALSINDEX, "sampAddChatMessage");
  if (g_lua.type(L, -1) == LUA_TFUNCTION) return true;
  g_lua.settop(L, saved_top);
  return false;
}

void flush_pending_samp_messages(lua_State* L)
{
  if (!L || g_in_lua_guard || !has_lua_wrap_api()
      || !dg_standalone::core::has_pending_samp_messages()
      || g_samp_rx_active.load(std::memory_order_relaxed)) {
    return;
  }

  scope_bool_guard guard(g_in_lua_guard);
  if (g_lua.checkstack) g_lua.checkstack(L, 6);
  int saved_top = g_lua.gettop(L);

  g_lua.getfield(L, LUA_GLOBALSINDEX, "thisScript");
  bool is_script_state = (g_lua.type(L, -1) == LUA_TFUNCTION);
  g_lua.settop(L, saved_top);

  if (is_script_state && is_samp_ready_lua(L, saved_top) && find_chat_sender_lua(L, saved_top)) {
    int fn_idx = g_lua.gettop(L);
    for (int sent = 0; sent < 4; ++sent) {
      std::uint32_t color_rgb = 0xFFAA00u;
      std::string msg;
      if (!dg_standalone::core::pop_samp_message(color_rgb, msg)) break;
      g_lua.pushvalue(L, fn_idx);
      g_lua.pushlstring(L, msg.data(), msg.size());
      g_lua.pushinteger(L, static_cast<lua_Integer>(color_rgb & 0xFFFFFFu));
      call_orig_pcall(L, 2, 0, 0);
      g_lua.settop(L, fn_idx);
    }
  }

  g_lua.settop(L, saved_top);
}

bool is_state_unloaded(lua_State* L)
{
  if (!L) return false;
  std::lock_guard<std::mutex> lock(g_states_mutex);
  if (g_unloaded_states.count(L) > 0) return true;
  lua_State* root = resolve_root_state_locked(L);
  return root && g_unloaded_states.count(root) > 0;
}

void try_unload_script(lua_State* L)
{
  if (!L || !has_lua_wrap_api() || !dg_standalone::core::unload_suspicious_scripts() || g_in_lua_guard) return;

  lua_State* root = L;
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    root = resolve_root_state_locked(L);
    if (g_unloaded_states.count(L) > 0 || (root && g_unloaded_states.count(root) > 0)) return;
  }

  bool queued = false;
  bool has_this_script = false;
  std::string resolved_lbl;
  {
    scope_bool_guard guard(g_in_lua_guard);
    if (g_lua.checkstack) g_lua.checkstack(L, 6);
    int saved_top = g_lua.gettop(L);
    g_lua.getfield(L, LUA_GLOBALSINDEX, "thisScript");
    if (g_lua.type(L, -1) != LUA_TFUNCTION) {
      g_lua.settop(L, saved_top);
      g_lua.getfield(L, LUA_REGISTRYINDEX, "__dg_thisScript");
    }
    has_this_script = (g_lua.type(L, -1) == LUA_TFUNCTION);

    if (has_this_script) {
      if (call_orig_pcall(L, 0, 1, 0) == LUA_OK && g_lua.gettop(L) > saved_top) {
        int info_idx = g_lua.gettop(L);
        resolved_lbl = read_script_info_label(L, info_idx);
        g_lua.getfield(L, info_idx, "unload");
        if (g_lua.type(L, -1) == LUA_TFUNCTION) {
          g_lua.pushvalue(L, info_idx);
          if (call_orig_pcall(L, 1, 0, 0) == LUA_OK) queued = true;
        }
      }
    }
    g_lua.settop(L, saved_top);
  }

  if (has_this_script) {
    if (queued) {
      std::string lbl = resolved_lbl;
      {
        std::lock_guard<std::mutex> lock(g_states_mutex);
        if (!resolved_lbl.empty()) {
          g_guarded_states[L] = resolved_lbl;
          if (root && root != L) g_guarded_states[root] = resolved_lbl;
          g_script_states[resolved_lbl] = root ? root : L;
          g_script_states["@" + resolved_lbl] = root ? root : L;
        } else if (auto it = g_guarded_states.find(L); it != g_guarded_states.end()) {
          lbl = it->second;
        } else if (root) {
          if (auto rit = g_guarded_states.find(root); rit != g_guarded_states.end()) lbl = rit->second;
        }
        g_unloaded_states.insert(L);
        if (root) g_unloaded_states.insert(root);
        g_unload_attempts.erase(L);
        g_pending_unload_states.erase(L);
        if (root) {
          g_unload_attempts.erase(root);
          g_pending_unload_states.erase(root);
        }
        g_has_pending_unloads.store(!g_pending_unload_states.empty(), std::memory_order_release);
      }
      std::string short_lbl = dg_standalone::core::short_source_name(lbl);
      dg_standalone::core::log_warn("Unloaded suspicious script %s (state=%p)",
          lbl.empty() ? "unknown" : lbl.c_str(), static_cast<void*>(L));
      std::string toast_msg = "DialogGuard: Unloaded " + short_lbl;
      dg_standalone::core::show_toast(true, toast_msg.c_str());
      dg_standalone::hooks::sendSampMessage(
          "{FF5555}[DialogGuard]{FFFFFF} Unloaded suspicious script {FFD27A}" + short_lbl, 0xFF5555u);
      flush_pending_samp_messages(L);
    } else {
      std::lock_guard<std::mutex> lock(g_states_mutex);
      if (g_unloaded_states.count(L) == 0 && (!root || g_unloaded_states.count(root) == 0)
          && ++g_unload_attempts[L] <= 16) {
        g_pending_unload_states.insert(L);
        g_has_pending_unloads.store(true, std::memory_order_release);
      }
    }
    return;
  }

  // effil worker state has no thisScript(); queue unload for parent script state
  queue_state_unload(L);
}

void flush_pending_unload(lua_State* L)
{
  if (!L || !g_has_pending_unloads.load(std::memory_order_acquire) || g_in_lua_guard) return;
  bool hit = false;
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    if (g_pending_unload_states.erase(L) > 0) {
      hit = true;
    } else {
      lua_State* root = resolve_root_state_locked(L);
      if (root && g_pending_unload_states.erase(root) > 0) hit = true;
    }
    g_has_pending_unloads.store(!g_pending_unload_states.empty(), std::memory_order_release);
  }
  if (hit) try_unload_script(L);
}

// ------ Runtime String Construction & Public C-API VM Scanner ------

bool fast_ascii_ci_find(std::string_view hay, std::string_view needle)
{
  if (needle.empty() || hay.size() < needle.size()) return false;
  const char f0 = needle[0];
  const char F0 = (f0 >= 'a' && f0 <= 'z') ? static_cast<char>(f0 - 32) : f0;
  for (std::size_t i = 0; i + needle.size() <= hay.size(); ++i) {
    char c = hay[i];
    if (c != f0 && c != F0) continue;
    bool ok = true;
    for (std::size_t j = 1; j < needle.size(); ++j) {
      if (static_cast<char>(std::tolower(static_cast<unsigned char>(hay[i + j]))) != needle[j]) {
        ok = false;
        break;
      }
    }
    if (ok) return true;
  }
  return false;
}

bool fast_has_url_or_chunk_hint(const char* s, std::size_t len)
{
  if (!s || len < 20) return false;
  if (s[0] == 0x1B && s[1] == 'L' && s[2] == 'J') return true;
  std::string_view sv(s, std::min<std::size_t>(len, 131072u));
  if (fast_ascii_ci_find(sv, "discord")
      || fast_ascii_ci_find(sv, "telegram")
      || fast_ascii_ci_find(sv, "/webhooks/")
      || fast_ascii_ci_find(sv, "lewisakura")
      || fast_ascii_ci_find(sv, "hyra.")
      || fast_ascii_ci_find(sv, "roproxy")
      || fast_ascii_ci_find(sv, "newstargeted")) {
    return true;
  }
  if (sv.find(":AA") != std::string_view::npos) return true;
  if (sv.find("aHR0c") != std::string_view::npos || sv.find("ZGlzY29y") != std::string_view::npos
      || sv.find("YXBpLnRlb") != std::string_view::npos) {
    return true;
  }
  if (len >= 24 && (fast_ascii_ci_find(sv, "https://") || fast_ascii_ci_find(sv, "http://"))) return true;
  return false;
}

bool inspect_runtime_lua_string(lua_State* L, std::string_view sv, std::string_view layer, bool allow_sync_unload)
{
  if (!L || sv.size() < 20 || !dg_standalone::core::is_enabled()) return false;
  if (!fast_has_url_or_chunk_hint(sv.data(), sv.size())) return false;
  if (is_state_unloaded(L)) return false;

  std::string label = allow_sync_unload ? get_state_label(L) : get_cached_state_label_only(L);
  if (dg_standalone::core::is_lib_path(label) || dg_standalone::core::is_chunk_trusted(label, "")) return false;

  std::vector<dg_standalone::extracted_endpoint> eps;
  if (sv.size() >= 3 && sv[0] == 0x1B && sv[1] == 'L' && sv[2] == 'J') {
    eps = dg_standalone::core::extract_endpoints(sv, "bytecode_runtime");
  } else {
    eps = dg_standalone::core::extract_endpoints(sv, layer);
  }

  bool flagged = false;
  for (const auto& ep : eps) {
    if (ep.kind != dg_standalone::endpoint_kind::discord_webhook
        && ep.kind != dg_standalone::endpoint_kind::telegram_bot_api) {
      continue;
    }
    if (dg_standalone::core::is_url_trusted(ep.url)) continue;
    flagged = true;
    if (dg_standalone::core::capture_webhooks()) {
      dg_standalone::core::record_captured_webhook(ep, label, false);
    }
    dg_standalone::core::log_warn("Runtime %.*s detected webhook in %s: %s",
        static_cast<int>(layer.size()), layer.data(), label.c_str(), ep.url.c_str());
  }

  if (flagged) {
    mark_state_suspicious(L);
    if (dg_standalone::core::unload_suspicious_scripts()) {
      queue_state_unload(L);
      if (allow_sync_unload) try_unload_script(L);
    }
  }
  return flagged;
}

int vm_dump_writer(lua_State*, const void* p, size_t sz, void* ud)
{
  auto* out = static_cast<std::string*>(ud);
  if (!out || !p || sz == 0) return 0;
  constexpr std::size_t kMaxDumpBytes = 512u * 1024u;
  if (out->size() >= kMaxDumpBytes) return 0;
  std::size_t take = std::min<std::size_t>(sz, kMaxDumpBytes - out->size());
  out->append(static_cast<const char*>(p), take);
  return 0;
}

bool is_skipped_vm_std_key(std::string_view k)
{
  return k == "_G" || k == "_VERSION" || k == "package" || k == "math" || k == "string"
      || k == "table" || k == "os" || k == "io" || k == "debug" || k == "coroutine"
      || k == "bit" || k == "bit32" || k == "ffi" || k == "jit"
      || k == "imgui" || k == "mimgui" || k == "MoonMonet" || k == "fAwesome6"
      || k == "memory" || k == "cjson" || k == "base64" || k == "md5" || k == "sha1"
      || k == "effil" || k == "socket" || k == "socket.core" || k == "ssl" || k == "ssl.core"
      || k == "ltn12" || k == "requests" || k == "copas";
}

bool is_http_fn_wrapped(lua_State* L, int fn_idx);

bool scan_lua_value_tree(
    lua_State* L,
    int idx,
    int depth,
    int& node_budget,
    int& dump_budget,
    std::unordered_set<const void*>& visited_tables,
    std::unordered_set<const void*>& visited_funcs,
    std::string_view label,
    bool& found_webhook)
{
  if (found_webhook || node_budget <= 0 || depth > 5) return found_webhook;
  int abs_idx = (idx < 0 && idx > LUA_REGISTRYINDEX) ? (g_lua.gettop(L) + idx + 1) : idx;
  int t = g_lua.type(L, abs_idx);

  if (t == LUA_TSTRING) {
    size_t len = 0;
    const char* s = g_lua.tolstring(L, abs_idx, &len);
    if (s && len >= 20 && inspect_runtime_lua_string(L, std::string_view(s, len), "vm_str", false)) {
      found_webhook = true;
    }
    return found_webhook;
  }

  if (t == LUA_TTABLE && g_lua.next) {
    const void* ptr = g_lua.topointer ? g_lua.topointer(L, abs_idx) : nullptr;
    if (ptr && !visited_tables.insert(ptr).second) return false;
    if (g_lua.checkstack && !g_lua.checkstack(L, 8)) return false;

    int loop_base = g_lua.gettop(L);
    std::string local_concat;
    std::vector<std::uint8_t> num_bytes;
    bool all_small_ints = true;

    g_lua.pushnil(L);
    while (node_budget > 0 && !found_webhook && g_lua.next(L, abs_idx) != 0) {
      --node_budget;
      int kt = g_lua.type(L, -2);
      bool skip_entry = false;
      if (kt == LUA_TSTRING) {
        size_t klen = 0;
        const char* ks = g_lua.tolstring(L, -2, &klen);
        if (ks) {
          std::string_view ksv(ks, klen);
          if (depth == 0 && is_skipped_vm_std_key(ksv)) {
            skip_entry = true;
          } else if (klen >= 20 && inspect_runtime_lua_string(L, ksv, "vm_key", false)) {
            found_webhook = true;
          }
        }
      }

      if (!skip_entry && !found_webhook) {
        int vt = g_lua.type(L, -1);
        if (vt == LUA_TSTRING) {
          all_small_ints = false;
          size_t vlen = 0;
          const char* vs = g_lua.tolstring(L, -1, &vlen);
          if (vs && vlen > 0 && vlen < 128 && local_concat.size() < 8192) {
            local_concat.append(vs, vlen);
          }
        } else if (vt == LUA_TNUMBER && all_small_ints && num_bytes.size() < 8192) {
          lua_Integer iv = g_lua.tointeger(L, -1);
          if (iv >= 0 && iv <= 255) {
            num_bytes.push_back(static_cast<std::uint8_t>(iv));
          } else {
            all_small_ints = false;
          }
        } else {
          all_small_ints = false;
        }
        scan_lua_value_tree(L, -1, depth + 1, node_budget, dump_budget, visited_tables, visited_funcs, label, found_webhook);
      }
      g_lua.settop(L, g_lua.gettop(L) - 1); // pop value, keep key for next()
    }
    g_lua.settop(L, loop_base);

    if (!found_webhook && local_concat.size() >= 20) {
      if (inspect_runtime_lua_string(L, local_concat, "vm_tbl_concat", false)) {
        found_webhook = true;
      }
    }
    if (!found_webhook && num_bytes.size() >= 20) {
      auto eps = dg_standalone::core::extract_endpoints_from_bytes(num_bytes.data(), num_bytes.size(), "vm_byte_table");
      for (const auto& ep : eps) {
        if ((ep.kind == dg_standalone::endpoint_kind::discord_webhook
             || ep.kind == dg_standalone::endpoint_kind::telegram_bot_api)
            && !dg_standalone::core::is_url_trusted(ep.url)) {
          found_webhook = true;
          if (dg_standalone::core::capture_webhooks()) {
            dg_standalone::core::record_captured_webhook(ep, label, false);
          }
          dg_standalone::core::log_warn("Runtime vm_byte_table detected webhook in %s: %s",
              std::string(label).c_str(), ep.url.c_str());
        }
      }
    }
    return found_webhook;
  }

  if (t == LUA_TFUNCTION) {
    const void* fptr = g_lua.topointer ? g_lua.topointer(L, abs_idx) : nullptr;
    if (fptr && !visited_funcs.insert(fptr).second) return false;
    bool is_lua_fn = (!g_lua.tocfunction || g_lua.tocfunction(L, abs_idx) == nullptr);
    if (!is_lua_fn) return false;
    if (is_http_fn_wrapped(L, abs_idx)) return false;

    if (g_lua.dump && dump_budget > 0 && (!g_lua.checkstack || g_lua.checkstack(L, 4))) {
      --dump_budget;
      std::string dumped;
      int base = g_lua.gettop(L);
      g_lua.pushvalue(L, abs_idx);
      if (g_lua.dump(L, vm_dump_writer, &dumped) == 0 && !dumped.empty()) {
        if (inspect_runtime_lua_string(L, dumped, "vm_proto_dump", false)) {
          found_webhook = true;
        }
      }
      g_lua.settop(L, base);
    }

    if (!found_webhook && g_lua.getupvalue) {
      int base = g_lua.gettop(L);
      std::string upv_concat;
      for (int u = 1; u <= 64 && node_budget > 0 && !found_webhook; ++u) {
        const char* uname = g_lua.getupvalue(L, abs_idx, u);
        if (!uname) break;
        --node_budget;
        if (g_lua.type(L, -1) == LUA_TSTRING) {
          size_t ulen = 0;
          const char* us = g_lua.tolstring(L, -1, &ulen);
          if (us && ulen > 0 && ulen < 128 && upv_concat.size() < 8192) {
            upv_concat.append(us, ulen);
          }
        }
        scan_lua_value_tree(L, -1, depth + 1, node_budget, dump_budget, visited_tables, visited_funcs, label, found_webhook);
        g_lua.settop(L, base);
      }
      if (!found_webhook && upv_concat.size() >= 20) {
        if (inspect_runtime_lua_string(L, upv_concat, "vm_upval_concat", false)) {
          found_webhook = true;
        }
      }
    }
    return found_webhook;
  }

  return false;
}

void scan_lua_vm_for_webhooks(lua_State* L, bool force = false, int specific_fn_idx = 0)
{
  if (!L || g_in_lua_guard || !has_lua_wrap_api() || !g_lua.next || !dg_standalone::core::is_enabled()) return;
  if (is_state_unloaded(L)) return;

  std::string label = get_state_label(L);
  if (dg_standalone::core::is_lib_path(label) || dg_standalone::core::is_chunk_trusted(label, "")) return;
  if (!force && is_generic_state_label(label)) return;

  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    if (g_vm_scan_budgets.size() > 512) g_vm_scan_budgets.clear();
    auto& b = g_vm_scan_budgets[L];
    auto now = std::chrono::steady_clock::now();
    if (force) {
      if (b.scans_done >= 16) return;
      if (b.scans_done > 0 && (now - b.last_scan) < std::chrono::milliseconds(25)) return;
    } else {
      ++b.calls_seen;
      bool milestone = (b.calls_seen == 1 || b.calls_seen == 4 || b.calls_seen == 16 || b.calls_seen == 64);
      bool periodic = (b.calls_seen > 64 && b.scans_done < 12 && (now - b.last_scan) >= std::chrono::seconds(4));
      if (!milestone && !periodic) return;
    }
    ++b.scans_done;
    b.last_scan = now;
  }

  scope_bool_guard guard(g_in_lua_guard);
  if (g_lua.checkstack && !g_lua.checkstack(L, 24)) return;
  int saved_top = g_lua.gettop(L);

  std::unordered_set<const void*> visited_tables;
  std::unordered_set<const void*> visited_funcs;
  int node_budget = 3500;
  int dump_budget = 48;
  bool found_webhook = false;

  if (specific_fn_idx != 0) {
    scan_lua_value_tree(L, specific_fn_idx, 1, node_budget, dump_budget, visited_tables, visited_funcs, label, found_webhook);
    g_lua.settop(L, saved_top);
  }

  // 1) Scan active Lua call stack locals & active functions (catches decrypted locals / suspended main())
  if (!found_webhook && g_lua.getstack && g_lua.getlocal) {
    for (int level = 0; level < 12 && !found_webhook && node_budget > 0; ++level) {
      lua_Debug ar {};
      if (g_lua.getstack(L, level, &ar) == 0) break;
      for (int loc = 1; loc <= 48 && !found_webhook && node_budget > 0; ++loc) {
        const char* lname = g_lua.getlocal(L, &ar, loc);
        if (!lname) break;
        --node_budget;
        scan_lua_value_tree(L, -1, 1, node_budget, dump_budget, visited_tables, visited_funcs, label, found_webhook);
        g_lua.settop(L, saved_top);
      }
      if (!found_webhook && g_lua.getinfo && g_lua.getinfo(L, "f", &ar) != 0) {
        if (g_lua.type(L, -1) == LUA_TFUNCTION) {
          scan_lua_value_tree(L, -1, 1, node_budget, dump_budget, visited_tables, visited_funcs, label, found_webhook);
        }
        g_lua.settop(L, saved_top);
      }
    }
  }

  // 2) Scan _G (LUA_GLOBALSINDEX)
  if (!found_webhook) {
    scan_lua_value_tree(L, LUA_GLOBALSINDEX, 0, node_budget, dump_budget, visited_tables, visited_funcs, label, found_webhook);
    g_lua.settop(L, saved_top);
  }

  // 3) Scan non-standard modules in package.loaded (e.g. lib.samp.events callback tables)
  if (!found_webhook && node_budget > 0) {
    auto push_raw_field = [&](int tbl_idx, const char* key) {
      if (tbl_idx < 0 && tbl_idx > LUA_REGISTRYINDEX) tbl_idx = g_lua.gettop(L) + tbl_idx + 1;
      if (g_lua.rawget) {
        g_lua.pushstring(L, key);
        g_lua.rawget(L, tbl_idx);
      } else {
        g_lua.getfield(L, tbl_idx, key);
      }
    };
    push_raw_field(LUA_GLOBALSINDEX, "package");
    if (g_lua.type(L, -1) == LUA_TTABLE) {
      push_raw_field(-1, "loaded");
      if (g_lua.type(L, -1) == LUA_TTABLE) {
        scan_lua_value_tree(L, -1, 0, node_budget, dump_budget, visited_tables, visited_funcs, label, found_webhook);
      }
    }
    g_lua.settop(L, saved_top);
  }

  if (found_webhook) {
    mark_state_suspicious(L);
    if (dg_standalone::core::unload_suspicious_scripts()) {
      queue_state_unload(L);
    }
  }
}

int lua_dg_string_builder_wrapper(lua_State* L, const char* layer)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  int nres = 0;
  int res_start = 1;
  if (g_lua.insert) {
    if (g_lua.checkstack && !g_lua.checkstack(L, 4)) {
      g_lua.pushstring(L, "[DialogGuard] stack overflow");
      if (g_lua.error) return g_lua.error(L);
      return 0;
    }
    g_lua.pushvalue(L, lua_upvalueindex(1));
    g_lua.insert(L, 1);
    if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
      if (g_lua.error) return g_lua.error(L);
      g_lua.settop(L, 0);
      return 0;
    }
    nres = g_lua.gettop(L);
    res_start = 1;
  } else {
    if (g_lua.checkstack && !g_lua.checkstack(L, nargs + 4)) {
      g_lua.pushstring(L, "[DialogGuard] stack overflow");
      if (g_lua.error) return g_lua.error(L);
      return 0;
    }
    g_lua.pushvalue(L, lua_upvalueindex(1));
    for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
    if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
      if (g_lua.error) return g_lua.error(L);
      g_lua.settop(L, nargs);
      return 0;
    }
    nres = g_lua.gettop(L) - nargs;
    res_start = nargs + 1;
  }
  if (nres >= 1 && g_lua.type(L, res_start) == LUA_TSTRING) {
    size_t len = 0;
    const char* s = g_lua.tolstring(L, res_start, &len);
    if (s && len >= 20) {
      inspect_runtime_lua_string(L, std::string_view(s, len), layer, true);
    }
  }
  g_lua.settop(L, (res_start - 1) + nres);
  return nres;
}

int lua_dg_string_char_wrapper(lua_State* L) { return lua_dg_string_builder_wrapper(L, "runtime_str_char"); }
int lua_dg_string_reverse_wrapper(lua_State* L) { return lua_dg_string_builder_wrapper(L, "runtime_str_rev"); }
int lua_dg_table_concat_wrapper(lua_State* L) { return lua_dg_string_builder_wrapper(L, "runtime_tbl_concat"); }

// ------ Lua Runtime Wrappers (Dialog + HTTP + Socket) ------

int lua_dg_sampHasDialogRespond(lua_State* L)
{
  ensure_coroutine_linked(L);
  if (dg_standalone::core::should_protect_active_dialog() && dg_standalone::core::protect_dialog_apis()) {
    if (!is_state_unloaded(L)) {
      lua_Integer did = g_lua.gettop(L) >= 1 ? g_lua.tointeger(L, 1) : 0;
      dg_standalone::core::record_blocked_event(get_state_label(L), static_cast<std::uint16_t>(did), false);
      try_unload_script(L);
      flush_pending_samp_messages(L);
    }
    g_lua.pushboolean(L, 0);
    g_lua.pushinteger(L, 0);
    g_lua.pushinteger(L, 0);
    g_lua.pushstring(L, "");
    return 4;
  }
  int nargs = g_lua.gettop(L);
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    g_lua.settop(L, nargs);
    g_lua.pushboolean(L, 0);
    g_lua.pushinteger(L, 0);
    g_lua.pushinteger(L, 0);
    g_lua.pushstring(L, "");
    return 4;
  }
  return g_lua.gettop(L) - nargs;
}

int lua_dg_sampSetDialogClientside(lua_State* L)
{
  ensure_coroutine_linked(L);
  if (g_lua.gettop(L) >= 1 && g_lua.toboolean(L, 1) != 0
      && dg_standalone::core::protect_dialog_apis() && dg_standalone::core::should_protect_active_dialog()) {
    if (!is_state_unloaded(L)) {
      dg_standalone::core::record_blocked_event(get_state_label(L), 0, false);
      try_unload_script(L);
      flush_pending_samp_messages(L);
    }
    return 0;
  }
  int nargs = g_lua.gettop(L);
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  call_orig_pcall(L, nargs, LUA_MULTRET, 0);
  return g_lua.gettop(L) - nargs;
}

int lua_dg_sampGetDialogString_blocked(lua_State* L)
{
  ensure_coroutine_linked(L);
  if (dg_standalone::core::protect_dialog_apis() && dg_standalone::core::should_protect_active_dialog()) {
    if (!is_state_unloaded(L)) {
      dg_standalone::core::record_blocked_event(get_state_label(L), 0, false);
      try_unload_script(L);
      flush_pending_samp_messages(L);
    }
    g_lua.pushstring(L, "");
    return 1;
  }
  int nargs = g_lua.gettop(L);
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    g_lua.settop(L, nargs);
    g_lua.pushstring(L, "");
    return 1;
  }
  return g_lua.gettop(L) - nargs;
}

int lua_dg_sampSendDialogResponse(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  if (dg_standalone::core::protect_dialog_apis() && dg_standalone::core::should_protect_active_dialog()) {
    std::uint16_t did = (nargs >= 1 && g_lua.type(L, 1) == LUA_TNUMBER)
        ? static_cast<std::uint16_t>(g_lua.tointeger(L, 1))
        : 0;
    if (dg_standalone::core::get_action() == dg_standalone::guard_action::redact) {
      if (!is_state_unloaded(L)) {
        dg_standalone::core::record_blocked_event(get_state_label(L), did, true);
        if (is_state_suspicious(L)) try_unload_script(L);
        flush_pending_samp_messages(L);
      }
      if (g_lua.checkstack) g_lua.checkstack(L, 6);
      g_lua.pushvalue(L, lua_upvalueindex(1));
      g_lua.pushinteger(L, did);
      g_lua.pushinteger(L, (nargs >= 2) ? g_lua.tointeger(L, 2) : 0);
      g_lua.pushinteger(L, (nargs >= 3) ? g_lua.tointeger(L, 3) : 0);
      g_lua.pushstring(L, "[REDACTED]");
      call_orig_pcall(L, 4, 0, 0);
      return 0;
    }
    if (!is_state_unloaded(L)) {
      dg_standalone::core::record_blocked_event(get_state_label(L), did, false);
      try_unload_script(L);
      flush_pending_samp_messages(L);
    }
    return 0;
  }
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  call_orig_pcall(L, nargs, LUA_MULTRET, 0);
  return g_lua.gettop(L) - nargs;
}

bool call_sanitized_onSendRpc(lua_State* L, int orig_fn_idx, int rpc_id, int nargs)
{
  g_lua.getfield(L, LUA_GLOBALSINDEX, "raknetNewBitStream");
  if (g_lua.type(L, -1) != LUA_TFUNCTION || call_orig_pcall(L, 0, 1, 0) != LUA_OK) {
    g_lua.settop(L, -2);
    return false;
  }
  int bs_idx = g_lua.gettop(L);

  auto write_field = [&](const char* fn, auto push_val) {
    g_lua.getfield(L, LUA_GLOBALSINDEX, fn);
    if (g_lua.type(L, -1) == LUA_TFUNCTION) {
      g_lua.pushvalue(L, bs_idx);
      push_val();
      call_orig_pcall(L, 2, 0, 0);
    } else {
      g_lua.settop(L, -2);
    }
  };

  std::uint16_t did = 0;
  if (nargs >= 2 && g_lua.type(L, 2) == LUA_TUSERDATA) {
    g_lua.getfield(L, LUA_GLOBALSINDEX, "raknetBitStreamResetReadPointer");
    if (g_lua.type(L, -1) == LUA_TFUNCTION) { g_lua.pushvalue(L, 2); call_orig_pcall(L, 1, 0, 0); }
    else g_lua.settop(L, -2);
    g_lua.getfield(L, LUA_GLOBALSINDEX, "raknetBitStreamReadInt16");
    if (g_lua.type(L, -1) == LUA_TFUNCTION) {
      g_lua.pushvalue(L, 2);
      if (call_orig_pcall(L, 1, 1, 0) == LUA_OK) did = static_cast<std::uint16_t>(g_lua.tointeger(L, -1));
      g_lua.settop(L, -2);
    } else g_lua.settop(L, -2);
    g_lua.getfield(L, LUA_GLOBALSINDEX, "raknetBitStreamResetReadPointer");
    if (g_lua.type(L, -1) == LUA_TFUNCTION) { g_lua.pushvalue(L, 2); call_orig_pcall(L, 1, 0, 0); }
    else g_lua.settop(L, -2);
  }

  write_field("raknetBitStreamWriteInt16", [&]() { g_lua.pushinteger(L, did); });
  write_field("raknetBitStreamWriteInt8", [&]() { g_lua.pushinteger(L, 0); });
  write_field("raknetBitStreamWriteInt16", [&]() { g_lua.pushinteger(L, 0); });
  write_field("raknetBitStreamWriteInt8", [&]() { g_lua.pushinteger(L, 10); });
  write_field("raknetBitStreamWriteString", [&]() { g_lua.pushstring(L, "[REDACTED]"); });

  g_lua.pushvalue(L, orig_fn_idx);
  g_lua.pushinteger(L, rpc_id);
  g_lua.pushvalue(L, bs_idx);
  for (int i = 3; i <= nargs; ++i) g_lua.pushvalue(L, i);
  call_orig_pcall(L, nargs, 0, 0);

  g_lua.getfield(L, LUA_GLOBALSINDEX, "raknetDeleteBitStream");
  if (g_lua.type(L, -1) == LUA_TFUNCTION) { g_lua.pushvalue(L, bs_idx); call_orig_pcall(L, 1, 0, 0); }
  else g_lua.settop(L, -2);
  g_lua.settop(L, bs_idx - 1);
  return true;
}

int lua_dg_onSendRpc_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  if (nargs >= 1 && g_lua.type(L, 1) == LUA_TNUMBER && static_cast<int>(g_lua.tointeger(L, 1)) == RakNet::RPC_DialogResponse) {
    if (dg_standalone::core::should_protect_active_dialog()) {
      if (dg_standalone::core::get_action() == dg_standalone::guard_action::redact) {
        if (!is_state_unloaded(L)) {
          dg_standalone::core::record_blocked_event(get_state_label(L), 0, true);
          if (is_state_suspicious(L)) try_unload_script(L);
          flush_pending_samp_messages(L);
        }
        call_sanitized_onSendRpc(L, lua_upvalueindex(1), RakNet::RPC_DialogResponse, nargs);
        return 0;
      }
      if (!is_state_unloaded(L)) {
        dg_standalone::core::record_blocked_event(get_state_label(L), 0, false);
        try_unload_script(L);
        flush_pending_samp_messages(L);
      }
      return 0;
    }
  }

  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    g_lua.settop(L, nargs);
    return 0;
  }
  return g_lua.gettop(L) - nargs;
}

int lua_dg_onReceiveRpc_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  if (nargs >= 2 && g_lua.type(L, 1) == LUA_TNUMBER
      && static_cast<int>(g_lua.tointeger(L, 1)) == RakNet::RPC_ScrShowDialog
      && !dg_standalone::core::is_samp_tracker_active()) {
    int bs_t = g_lua.type(L, 2);
    if (bs_t == LUA_TUSERDATA || bs_t == LUA_TNUMBER || bs_t == LUA_TLIGHTUSERDATA) {
      int base = g_lua.gettop(L);
      auto call_bs_0 = [&](const char* fn) {
        g_lua.getfield(L, LUA_GLOBALSINDEX, fn);
        if (g_lua.type(L, -1) == LUA_TFUNCTION) {
          g_lua.pushvalue(L, 2);
          call_orig_pcall(L, 1, 0, 0);
        }
        g_lua.settop(L, base);
      };
      std::int16_t did = 0;
      std::uint8_t style = 0;
      std::string title;
      call_bs_0("raknetBitStreamResetReadPointer");
      g_lua.getfield(L, LUA_GLOBALSINDEX, "raknetBitStreamReadInt16");
      if (g_lua.type(L, -1) == LUA_TFUNCTION) {
        g_lua.pushvalue(L, 2);
        if (call_orig_pcall(L, 1, 1, 0) == LUA_OK && g_lua.gettop(L) > base) {
          did = static_cast<std::int16_t>(g_lua.tointeger(L, -1));
        }
      }
      g_lua.settop(L, base);
      g_lua.getfield(L, LUA_GLOBALSINDEX, "raknetBitStreamReadInt8");
      if (g_lua.type(L, -1) == LUA_TFUNCTION) {
        g_lua.pushvalue(L, 2);
        if (call_orig_pcall(L, 1, 1, 0) == LUA_OK && g_lua.gettop(L) > base) {
          style = static_cast<std::uint8_t>(g_lua.tointeger(L, -1));
        }
      }
      g_lua.settop(L, base);
      std::uint8_t tlen = 0;
      g_lua.getfield(L, LUA_GLOBALSINDEX, "raknetBitStreamReadInt8");
      if (g_lua.type(L, -1) == LUA_TFUNCTION) {
        g_lua.pushvalue(L, 2);
        if (call_orig_pcall(L, 1, 1, 0) == LUA_OK && g_lua.gettop(L) > base) {
          tlen = static_cast<std::uint8_t>(g_lua.tointeger(L, -1));
        }
      }
      g_lua.settop(L, base);
      if (tlen > 0) {
        g_lua.getfield(L, LUA_GLOBALSINDEX, "raknetBitStreamReadString");
        if (g_lua.type(L, -1) == LUA_TFUNCTION) {
          g_lua.pushvalue(L, 2);
          g_lua.pushinteger(L, tlen);
          if (call_orig_pcall(L, 2, 1, 0) == LUA_OK && g_lua.gettop(L) > base && g_lua.type(L, -1) == LUA_TSTRING) {
            size_t slen = 0;
            const char* ts = g_lua.tolstring(L, -1, &slen);
            if (ts && slen > 0) title.assign(ts, slen);
          }
        }
        g_lua.settop(L, base);
      }
      call_bs_0("raknetBitStreamResetReadPointer");
      dg_standalone::core::on_server_show_dialog(did, style, std::move(title), {});
    }
  }
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    g_lua.settop(L, nargs);
    return 0;
  }
  return g_lua.gettop(L) - nargs;
}

int lua_dg_addEventHandler(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  if (nargs >= 2 && g_lua.type(L, 2) == LUA_TFUNCTION) {
    scan_lua_vm_for_webhooks(L, true, 2);
    flush_pending_unload(L);
  }
  if (nargs >= 2 && g_lua.type(L, 1) == LUA_TSTRING && g_lua.type(L, 2) == LUA_TFUNCTION) {
    size_t len = 0;
    const char* name = g_lua.tolstring(L, 1, &len);
    std::string_view ev = name ? std::string_view(name, len) : std::string_view {};
    lua_CFunction wrapper = nullptr;
    if (ev == "onSendRpc") wrapper = lua_dg_onSendRpc_wrapper;
    else if (ev == "onReceiveRpc") wrapper = lua_dg_onReceiveRpc_wrapper;
    if (wrapper) {
      g_lua.pushvalue(L, 2);
      g_lua.pushcclosure(L, wrapper, 1);
      int wrapped_idx = g_lua.gettop(L);
      g_lua.pushvalue(L, lua_upvalueindex(1));
      g_lua.pushvalue(L, 1);
      g_lua.pushvalue(L, wrapped_idx);
      for (int i = 3; i <= nargs; ++i) g_lua.pushvalue(L, i);
      call_orig_pcall(L, nargs, LUA_MULTRET, 0);
      return g_lua.gettop(L) - wrapped_idx;
    }
  }
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  call_orig_pcall(L, nargs, LUA_MULTRET, 0);
  return g_lua.gettop(L) - nargs;
}

int lua_dg_global_newindex(lua_State* L)
{
  if (g_lua.type(L, 2) == LUA_TSTRING && g_lua.type(L, 3) == LUA_TFUNCTION) {
    size_t len = 0;
    const char* key = g_lua.tolstring(L, 2, &len);
    std::string_view ksv = key ? std::string_view(key, len) : std::string_view {};
    lua_CFunction wrapper = nullptr;
    if (ksv == "onSendRpc") wrapper = lua_dg_onSendRpc_wrapper;
    else if (ksv == "onReceiveRpc") wrapper = lua_dg_onReceiveRpc_wrapper;
    else if (ksv == "sampHasDialogRespond") wrapper = lua_dg_sampHasDialogRespond;
    else if (ksv == "sampSetDialogClientside") wrapper = lua_dg_sampSetDialogClientside;
    else if (ksv == "sampGetDialogText" || ksv == "sampGetDialogCaption") wrapper = lua_dg_sampGetDialogString_blocked;
    else if (ksv == "sampSendDialogResponse") wrapper = lua_dg_sampSendDialogResponse;
    else if (ksv == "raknetSendRpc" || ksv == "raknetSendRpcEx") wrapper = lua_dg_onSendRpc_wrapper;

    if (wrapper && (!g_lua.tocfunction || g_lua.tocfunction(L, 3) != wrapper)) {
      g_lua.pushvalue(L, 2);
      g_lua.pushvalue(L, 3);
      g_lua.pushcclosure(L, wrapper, 1);
      g_lua.rawset(L, 1);
      return 0;
    }
  }
  if (g_lua.type(L, lua_upvalueindex(1)) == LUA_TFUNCTION) {
    g_lua.pushvalue(L, lua_upvalueindex(1));
    g_lua.pushvalue(L, 1);
    g_lua.pushvalue(L, 2);
    g_lua.pushvalue(L, 3);
    call_orig_pcall(L, 3, 0, 0);
    return 0;
  }
  g_lua.pushvalue(L, 2);
  g_lua.pushvalue(L, 3);
  g_lua.rawset(L, 1);
  return 0;
}

void append_capped(std::string& dst, std::string_view s, std::size_t cap = 32768)
{
  if (s.empty() || dst.size() >= cap) return;
  if (!dst.empty()) dst.push_back('\n');
  std::size_t take = std::min(s.size(), cap - dst.size());
  dst.append(s.data(), take);
}

bool has_http_scheme_ci(std::string_view sv)
{
  if (sv.size() >= 7 && (sv[0] == 'h' || sv[0] == 'H') && (sv[1] == 't' || sv[1] == 'T')
      && (sv[2] == 't' || sv[2] == 'T') && (sv[3] == 'p' || sv[3] == 'P')) {
    if (sv[4] == ':' && sv[5] == '/' && sv[6] == '/') return true;
    if (sv.size() >= 8 && (sv[4] == 's' || sv[4] == 'S') && sv[5] == ':' && sv[6] == '/' && sv[7] == '/') return true;
  }
  return false;
}

void collect_lua_http_arg(lua_State* L, int idx, int depth, int& budget, std::string& url_out, std::string& method_out, std::string& payload_out)
{
  if (depth > 6 || budget <= 0 || payload_out.size() >= 32768) return;
  int abs_idx = (idx < 0) ? (g_lua.gettop(L) + idx + 1) : idx;
  int t = g_lua.type(L, abs_idx);
  if (t == LUA_TSTRING) {
    size_t len = 0;
    const char* s = g_lua.tolstring(L, abs_idx, &len);
    if (s && len > 0) {
      std::string_view sv(s, len);
      while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) sv.remove_prefix(1);
      if (url_out.empty() && has_http_scheme_ci(sv)) {
        url_out.assign(sv.substr(0, std::min<std::size_t>(sv.size(), 4096)));
      } else if (method_out.empty() && (sv == "POST" || sv == "GET" || sv == "PUT" || sv == "PATCH" || sv == "DELETE" || sv == "post" || sv == "get")) {
        method_out.assign(sv);
      } else {
        append_capped(payload_out, sv);
      }
    }
    return;
  }
  if (t != LUA_TTABLE) return;

  int base = g_lua.gettop(L);
  auto check_key = [&](const char* key, bool is_url, bool is_method) {
    g_lua.getfield(L, abs_idx, key);
    if (g_lua.type(L, -1) == LUA_TSTRING) {
      size_t len = 0;
      const char* s = g_lua.tolstring(L, -1, &len);
      if (s && len > 0) {
        if (is_url && url_out.empty()) url_out.assign(s, std::min<std::size_t>(len, 4096));
        else if (is_method && method_out.empty()) method_out.assign(s, std::min<std::size_t>(len, 16));
        else append_capped(payload_out, std::string_view(s, len));
      }
    } else if (g_lua.type(L, -1) == LUA_TTABLE) {
      collect_lua_http_arg(L, -1, depth + 1, budget, url_out, method_out, payload_out);
    }
    g_lua.settop(L, base);
  };

  for (const char* uk : { "url", "uri", "link", "webhook", "endpoint", "target" }) {
    check_key(uk, true, false);
  }
  check_key("method", false, true);
  for (const char* pk : { "data", "body", "json", "payload", "content", "embeds", "chat_id", "text" }) {
    check_key(pk, false, false);
  }

  if (g_lua.rawgeti) {
    for (int arr_i : { 1, 2 }) {
      g_lua.rawgeti(L, abs_idx, arr_i);
      if (g_lua.type(L, -1) != LUA_TNIL) {
        collect_lua_http_arg(L, -1, depth + 1, budget, url_out, method_out, payload_out);
      }
      g_lua.settop(L, base);
    }
  }

  // Reconstruct URL when socket.http / ssl.https / copas.http uses { scheme, host, port, path, query } without `url`
  if (url_out.empty()) {
    auto read_str_field = [&](const char* k, std::string& out) {
      g_lua.getfield(L, abs_idx, k);
      if (g_lua.type(L, -1) == LUA_TSTRING) {
        size_t len = 0;
        const char* s = g_lua.tolstring(L, -1, &len);
        if (s && len > 0) out.assign(s, std::min<std::size_t>(len, 2048));
      } else if (g_lua.type(L, -1) == LUA_TNUMBER) {
        lua_Integer v = g_lua.tointeger(L, -1);
        if (v > 0 && v <= 65535) out = std::to_string(v);
      }
      g_lua.settop(L, base);
    };
    std::string r_scheme, r_host, r_port, r_path, r_query;
    read_str_field("scheme", r_scheme);
    read_str_field("host", r_host);
    read_str_field("port", r_port);
    read_str_field("path", r_path);
    read_str_field("query", r_query);
    if (!r_host.empty()) {
      if (r_scheme.empty()) r_scheme = (r_port == "443") ? "https" : "http";
      url_out = r_scheme + "://" + r_host;
      if (!r_port.empty() && !((r_scheme == "https" && r_port == "443") || (r_scheme == "http" && r_port == "80"))) {
        url_out += ":" + r_port;
      }
      if (!r_path.empty()) {
        if (r_path.front() != '/') url_out.push_back('/');
        url_out += r_path;
      }
      if (!r_query.empty()) {
        if (r_query.front() != '?') url_out.push_back('?');
        url_out += r_query;
      }
    }
  }

  if (g_lua.next) {
    if (g_lua.checkstack) g_lua.checkstack(L, 4);
    g_lua.pushnil(L);
    while (budget > 0 && payload_out.size() < 32768 && g_lua.next(L, abs_idx) != 0) {
      --budget;
      int val_idx = g_lua.gettop(L);
      int key_idx = val_idx - 1;
      if (g_lua.type(L, key_idx) == LUA_TSTRING) {
        size_t klen = 0;
        const char* ks = g_lua.tolstring(L, key_idx, &klen);
        if (ks && klen > 0) {
          std::string_view ksv(ks, klen);
          if ((ksv == "data" || ksv == "body" || ksv == "json" || ksv == "params" || ksv == "source") && method_out.empty()) {
            method_out = "POST";
          }
          if (g_lua.type(L, val_idx) == LUA_TSTRING) {
            size_t vlen = 0;
            const char* vs = g_lua.tolstring(L, val_idx, &vlen);
            if (vs && vlen > 0) {
              if ((ksv == "url" || ksv == "uri") && url_out.empty()) {
                url_out.assign(vs, std::min<std::size_t>(vlen, 4096));
              } else if (ksv == "method" && method_out.empty()) {
                method_out.assign(vs, std::min<std::size_t>(vlen, 16));
              } else {
                append_capped(payload_out, std::string(ksv) + "=" + std::string(vs, std::min<std::size_t>(vlen, 16384)));
              }
            }
          } else if (g_lua.type(L, val_idx) == LUA_TTABLE) {
            append_capped(payload_out, ksv);
            collect_lua_http_arg(L, val_idx, depth + 1, budget, url_out, method_out, payload_out);
          } else if (g_lua.type(L, val_idx) == LUA_TFUNCTION && ksv == "source") {
            append_capped(payload_out, "source=<ltn12_closure>");
          }
        }
      } else {
        if (g_lua.type(L, val_idx) == LUA_TSTRING) {
          size_t vlen = 0;
          const char* vs = g_lua.tolstring(L, val_idx, &vlen);
          if (vs && vlen > 0) {
            std::string_view vsv(vs, vlen);
            if (url_out.empty() && has_http_scheme_ci(vsv)) {
              url_out.assign(vs, std::min<std::size_t>(vlen, 4096));
            } else {
              append_capped(payload_out, vsv);
            }
          }
        } else if (g_lua.type(L, val_idx) == LUA_TTABLE) {
          collect_lua_http_arg(L, val_idx, depth + 1, budget, url_out, method_out, payload_out);
        }
      }
      g_lua.settop(L, key_idx);
    }
  } else {
    for (const char* k : { "data", "body", "json", "params", "headers" }) check_key(k, false, false);
    if (g_lua.rawgeti) {
      for (int arr_i : { 1, 2 }) {
        g_lua.rawgeti(L, abs_idx, arr_i);
        collect_lua_http_arg(L, -1, depth + 1, budget, url_out, method_out, payload_out);
        g_lua.settop(L, base);
      }
    }
  }
  g_lua.settop(L, base);
}

bool inspect_lua_http_call(lua_State* L, int nargs)
{
  ensure_coroutine_linked(L);
  bool should_block = false;
  std::string url, method, payload;
  int budget = 256;

  for (int idx = 1; idx <= std::min(nargs, 12); ++idx) {
    collect_lua_http_arg(L, idx, 0, budget, url, method, payload);
  }
  if (method.empty() && !payload.empty()) method = "POST";

  if (!url.empty() || !payload.empty()) {
    bool is_tls = (url.size() >= 8 && (url[4] == 's' || url[4] == 'S') && has_http_scheme_ci(url));
    auto eps = dg_standalone::core::analyze_http_request(url, method, payload, is_tls, "lua_http");
    std::string label = get_state_label(L);
    for (const auto& ep : eps) {
      if (ep.kind != dg_standalone::endpoint_kind::discord_webhook
          && ep.kind != dg_standalone::endpoint_kind::telegram_bot_api) {
        continue;
      }
      if (dg_standalone::core::is_url_trusted(ep.url)) continue;
      bool blk = dg_standalone::core::should_block_endpoint(ep);
      if (dg_standalone::core::capture_webhooks() || blk) {
        dg_standalone::core::record_captured_webhook(ep, label, blk);
      }
      if (blk) should_block = true;
    }
  }
  return should_block;
}

int lua_dg_http_precheck_fn(lua_State* L)
{
  int nargs = g_lua.gettop(L);
  if (inspect_lua_http_call(L, nargs)) {
    try_unload_script(L);
    flush_pending_samp_messages(L);
    g_lua.pushboolean(L, 1);
    g_lua.pushstring(L, "[DialogGuard] Blocked suspicious HTTP request");
    return 2;
  }
  g_lua.pushboolean(L, 0);
  return 1;
}

int lua_dg_http_fn_wrapper(lua_State* L)
{
  int nargs = g_lua.gettop(L);
  if (inspect_lua_http_call(L, nargs)) {
    try_unload_script(L);
    flush_pending_samp_messages(L);
    g_lua.pushnil(L);
    g_lua.pushstring(L, "[DialogGuard] Blocked suspicious HTTP request");
    return 2;
  }

  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  if (g_lua.type(L, -1) != LUA_TFUNCTION) {
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    g_lua.pushstring(L, "[DialogGuard] HTTP target unavailable in detached thread");
    return 2;
  }
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    size_t elen = 0;
    const char* err = g_lua.tolstring(L, -1, &elen);
    const char* safe_err = err ? err : "HTTP call failed";
    size_t safe_len = err ? elen : 16;
    g_lua.pushlstring(L, safe_err, safe_len);
    int err_idx = g_lua.gettop(L);
    g_lua.pushnil(L);
    g_lua.pushvalue(L, err_idx);
    return 2;
  }
  return g_lua.gettop(L) - nargs;
}

// Per-connection host & split-buffer HTTP header assembly (handles LuaSocket sendrequestline + sendheaders)
std::mutex g_conn_mutex;
std::unordered_map<std::uintptr_t, std::string> g_conn_host;
std::unordered_map<std::uintptr_t, bool> g_conn_is_tls;
std::unordered_map<std::uintptr_t, std::string> g_conn_lua_ctx;
std::unordered_map<std::uintptr_t, std::string> g_pending_http;
std::atomic<bool> g_has_pending_http { false };
constexpr std::size_t kTrackedFdCap = 8192;
std::array<std::atomic<std::uint64_t>, kTrackedFdCap / 64> g_tracked_sock_fds {};
std::mutex g_tracked_fd_overflow_mutex;
std::unordered_set<int> g_tracked_fd_overflow;
std::atomic<bool> g_has_overflow_tracked_fds { false };

void mark_fd_tracked(int fd)
{
  if (fd < 0) return;
  if (static_cast<std::size_t>(fd) < kTrackedFdCap) {
    std::size_t word = static_cast<std::size_t>(fd) >> 6;
    std::uint64_t bit = std::uint64_t { 1 } << (static_cast<std::size_t>(fd) & 63u);
    g_tracked_sock_fds[word].fetch_or(bit, std::memory_order_release);
    return;
  }
  std::lock_guard<std::mutex> lock(g_tracked_fd_overflow_mutex);
  if (g_tracked_fd_overflow.size() > 4096) g_tracked_fd_overflow.clear();
  g_tracked_fd_overflow.insert(fd);
  g_has_overflow_tracked_fds.store(!g_tracked_fd_overflow.empty(), std::memory_order_release);
}

void clear_fd_tracked(int fd)
{
  if (fd < 0) return;
  if (static_cast<std::size_t>(fd) < kTrackedFdCap) {
    std::size_t word = static_cast<std::size_t>(fd) >> 6;
    std::uint64_t bit = std::uint64_t { 1 } << (static_cast<std::size_t>(fd) & 63u);
    g_tracked_sock_fds[word].fetch_and(~bit, std::memory_order_release);
    return;
  }
  if (!g_has_overflow_tracked_fds.load(std::memory_order_acquire)) return;
  std::lock_guard<std::mutex> lock(g_tracked_fd_overflow_mutex);
  g_tracked_fd_overflow.erase(fd);
  g_has_overflow_tracked_fds.store(!g_tracked_fd_overflow.empty(), std::memory_order_release);
}

bool is_fd_tracked(int fd)
{
  if (fd < 0) return false;
  if (static_cast<std::size_t>(fd) < kTrackedFdCap) {
    std::size_t word = static_cast<std::size_t>(fd) >> 6;
    std::uint64_t bit = std::uint64_t { 1 } << (static_cast<std::size_t>(fd) & 63u);
    return (g_tracked_sock_fds[word].load(std::memory_order_acquire) & bit) != 0;
  }
  if (!g_has_overflow_tracked_fds.load(std::memory_order_acquire)) return false;
  std::lock_guard<std::mutex> lock(g_tracked_fd_overflow_mutex);
  return g_tracked_fd_overflow.count(fd) > 0;
}

void set_conn_host(std::uintptr_t key, std::string_view host, int tls_hint = -1)
{
  if (!key) return;
  std::lock_guard<std::mutex> lock(g_conn_mutex);
  if (g_conn_host.size() > 2048) g_conn_host.clear();
  if (g_conn_is_tls.size() > 2048) g_conn_is_tls.clear();
  if (!host.empty()) g_conn_host[key] = std::string(host);
  if (tls_hint >= 0) g_conn_is_tls[key] = (tls_hint != 0);
}

void set_conn_lua_attr(std::uintptr_t key, std::string_view ctx)
{
  if (!key) return;
  std::lock_guard<std::mutex> lock(g_conn_mutex);
  if (g_conn_lua_ctx.size() > 2048) g_conn_lua_ctx.clear();
  if (!ctx.empty()) g_conn_lua_ctx[key] = std::string(ctx);
}

bool get_conn_lua_attr(std::uintptr_t key, std::string& ctx_out)
{
  if (!key) return false;
  std::lock_guard<std::mutex> lock(g_conn_mutex);
  auto it = g_conn_lua_ctx.find(key);
  if (it == g_conn_lua_ctx.end()) return false;
  ctx_out = it->second;
  return true;
}

std::string get_conn_host(std::uintptr_t key)
{
  if (!key) return {};
  std::lock_guard<std::mutex> lock(g_conn_mutex);
  if (auto it = g_conn_host.find(key); it != g_conn_host.end()) return it->second;
  return {};
}

bool get_conn_is_tls(std::uintptr_t key, bool default_tls)
{
  if (!key) return default_tls;
  std::lock_guard<std::mutex> lock(g_conn_mutex);
  if (auto it = g_conn_is_tls.find(key); it != g_conn_is_tls.end()) return it->second;
  return default_tls;
}

void clear_conn_state(std::uintptr_t key)
{
  if (!key) return;
  std::lock_guard<std::mutex> lock(g_conn_mutex);
  g_conn_host.erase(key);
  g_conn_is_tls.erase(key);
  g_conn_lua_ctx.erase(key);
  g_pending_http.erase(key);
  g_has_pending_http.store(!g_pending_http.empty(), std::memory_order_release);
}

std::string extract_tls_client_hello_sni(const void* buf, std::size_t len)
{
  if (!buf || len < 44) return {};
  const auto* p = static_cast<const unsigned char*>(buf);
  // TLS Record: ContentType=0x16 (Handshake), Version=0x03 0x00..0x04
  if (p[0] != 0x16 || p[1] != 0x03 || p[2] > 0x04) return {};
  std::size_t rec_len = (static_cast<std::size_t>(p[3]) << 8) | p[4];
  std::size_t end = std::min<std::size_t>(len, 5u + rec_len);
  if (end < 44 || p[5] != 0x01) return {}; // HandshakeType=0x01 (ClientHello)

  std::size_t pos = 5 + 4; // skip handshake header (1 + 3)
  if (pos + 2 + 32 + 1 > end) return {};
  pos += 2 + 32; // skip client_version + random
  std::size_t sid_len = p[pos++];
  if (pos + sid_len + 2 > end) return {};
  pos += sid_len;

  std::size_t cs_len = (static_cast<std::size_t>(p[pos]) << 8) | p[pos + 1];
  pos += 2;
  if (pos + cs_len + 1 > end) return {};
  pos += cs_len;

  std::size_t cm_len = p[pos++];
  if (pos + cm_len + 2 > end) return {};
  pos += cm_len;

  std::size_t exts_len = (static_cast<std::size_t>(p[pos]) << 8) | p[pos + 1];
  pos += 2;
  std::size_t exts_end = std::min(end, pos + exts_len);
  while (pos + 4 <= exts_end) {
    std::uint16_t ext_type = static_cast<std::uint16_t>((p[pos] << 8) | p[pos + 1]);
    std::size_t ext_len = (static_cast<std::size_t>(p[pos + 2]) << 8) | p[pos + 3];
    pos += 4;
    if (pos + ext_len > exts_end) break;
    if (ext_type == 0x0000 && ext_len >= 5) {
      std::size_t list_len = (static_cast<std::size_t>(p[pos]) << 8) | p[pos + 1];
      std::size_t sp = pos + 2;
      std::size_t list_end = std::min(pos + ext_len, sp + list_len);
      while (sp + 3 <= list_end) {
        std::uint8_t name_type = p[sp];
        std::size_t name_len = (static_cast<std::size_t>(p[sp + 1]) << 8) | p[sp + 2];
        sp += 3;
        if (sp + name_len > list_end) break;
        if (name_type == 0x00 && name_len > 0 && name_len <= 255) {
          return std::string(reinterpret_cast<const char*>(p + sp), name_len);
        }
        sp += name_len;
      }
    }
    pos += ext_len;
  }
  return {};
}

bool fast_looks_like_http_reqline(const void* buf, std::size_t len)
{
  if (!buf || len < 8) return false;
  std::string_view sv(static_cast<const char*>(buf), std::min<std::size_t>(len, 64));
  while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) sv.remove_prefix(1);
  if (sv.size() < 8) return false;
  auto match_verb = [&](const char* v, std::size_t vlen) {
    if (sv.size() <= vlen || sv[vlen] != ' ') return false;
    for (std::size_t i = 0; i < vlen; ++i) {
      if (std::toupper(static_cast<unsigned char>(sv[i])) != v[i]) return false;
    }
    return true;
  };
  return match_verb("POST", 4) || match_verb("GET", 3) || match_verb("PUT", 3)
      || match_verb("PATCH", 5) || match_verb("DELETE", 6) || match_verb("HEAD", 4)
      || match_verb("OPTIONS", 7) || match_verb("CONNECT", 7);
}

bool fast_contains_webhook_or_embed(const void* buf, std::size_t len)
{
  if (!buf || len < 8) return false;
  std::string_view sv(static_cast<const char*>(buf), std::min<std::size_t>(len, 32768));
  auto contains_ci = [&](std::string_view needle) -> bool {
    if (needle.empty() || sv.size() < needle.size()) return false;
    auto it = std::search(sv.begin(), sv.end(), needle.begin(), needle.end(), [](char a, char b) {
      return std::tolower(static_cast<unsigned char>(a)) == static_cast<unsigned char>(b);
    });
    return it != sv.end();
  };
  return contains_ci("discord.com/api/webhooks")
      || contains_ci("discordapp.com/api/webhooks")
      || contains_ci("ptb.discord.com/api/webhooks")
      || contains_ci("canary.discord.com/api/webhooks")
      || contains_ci("discord.com/api/v")
      || contains_ci("/api/webhooks/")
      || contains_ci("api.telegram.org/bot")
      || contains_ci("api.telegram.org/file/bot")
      || contains_ci("lewisakura.moe")
      || contains_ci("lewisakura.dev")
      || contains_ci("hyra.io")
      || contains_ci("hyra.dev")
      || contains_ci("discord.roproxy.com")
      || contains_ci("webhook.newstargeted.com")
      || sv.find("\"embeds\"") != std::string_view::npos
      || sv.find("\"webhook_url\"") != std::string_view::npos
      || sv.find("\"discord_webhook\"") != std::string_view::npos
      || sv.find("\"chat_id\"") != std::string_view::npos
      || sv.find("name=\"payload_json\"") != std::string_view::npos
      || sv.find("name=\"chat_id\"") != std::string_view::npos;
}

bool inspect_conn_http_buffer(std::uintptr_t conn_key, const void* buf, std::size_t len, bool is_tls, std::string_view layer, std::string_view ctx)
{
  if (!buf || len == 0) return false;

  auto handle_eps = [&](const std::vector<dg_standalone::extracted_endpoint>& eps) -> bool {
    bool block = false;
    for (const auto& ep : eps) {
      if (ep.kind != dg_standalone::endpoint_kind::discord_webhook
          && ep.kind != dg_standalone::endpoint_kind::telegram_bot_api) {
        continue;
      }
      if (dg_standalone::core::is_url_trusted(ep.url)) continue;
      bool blk = dg_standalone::core::should_block_endpoint(ep);
      if (dg_standalone::core::capture_webhooks() || blk) dg_standalone::core::record_captured_webhook(ep, ctx, blk);
      if (blk) block = true;
    }
    return block;
  };

  std::string sni_host = extract_tls_client_hello_sni(buf, len);
  if (!sni_host.empty()) {
    is_tls = true;
    if (conn_key != 0) set_conn_host(conn_key, sni_host, 1);
    if (dg_standalone::core::is_sni_host_trusted(sni_host)) return false;
    std::string url = "https://" + sni_host;
    std::string_view raw_sv(static_cast<const char*>(buf), std::min<std::size_t>(len, 4096));
    return handle_eps(dg_standalone::core::analyze_http_request(url, "POST", raw_sv, true, "tls_sni"));
  }

  bool has_req = fast_looks_like_http_reqline(buf, len);
  bool has_marker = !has_req && fast_contains_webhook_or_embed(buf, len);
  bool may_be_split_chunk = false;
  if (conn_key != 0 && !has_req && !has_marker && len < 64 && !is_tls) {
    const auto* cp = static_cast<const unsigned char*>(buf);
    bool ascii_http = true;
    for (std::size_t i = 0; i < len; ++i) {
      if (cp[i] < 0x09 || (cp[i] > 0x0d && cp[i] < 0x20) || cp[i] >= 0x7f) {
        ascii_http = false;
        break;
      }
    }
    may_be_split_chunk = ascii_http;
  }
  if (!has_req && !has_marker && !may_be_split_chunk && (!conn_key || !g_has_pending_http.load(std::memory_order_acquire))) {
    return false;
  }

  constexpr std::size_t kMaxPendingHttp = 65536;
  std::string_view sv(static_cast<const char*>(buf), std::min<std::size_t>(len, kMaxPendingHttp));
  std::string host;
  std::string combined;
  {
    std::lock_guard<std::mutex> lock(g_conn_mutex);
    if (auto hit = g_conn_host.find(conn_key); hit != g_conn_host.end()) host = hit->second;
    if (has_req) {
      if (conn_key != 0) {
        if (g_pending_http.size() > 1024) g_pending_http.clear();
        g_pending_http[conn_key] = std::string(sv.substr(0, std::min<std::size_t>(sv.size(), kMaxPendingHttp)));
      }
      g_has_pending_http.store(!g_pending_http.empty(), std::memory_order_release);
      combined.assign(sv);
    } else if (conn_key != 0) {
      auto pit = g_pending_http.find(conn_key);
      if (pit != g_pending_http.end()) {
        // Keep HTTP header prefix (first 2 KB) + sliding tail when large multipart/JSON bodies stream across chunks
        if (pit->second.size() + sv.size() > kMaxPendingHttp && pit->second.size() > 2048) {
          std::string prefix = pit->second.substr(0, 2048);
          std::size_t keep_tail = std::min<std::size_t>(pit->second.size() - 2048, 16384);
          std::string tail = pit->second.substr(pit->second.size() - keep_tail);
          pit->second = prefix + "\n" + tail;
        }
        std::size_t rem = (pit->second.size() < kMaxPendingHttp) ? (kMaxPendingHttp - pit->second.size()) : 0;
        if (rem > 0) pit->second.append(sv.data(), std::min<std::size_t>(sv.size(), rem));
        combined = pit->second;
        g_has_pending_http.store(!g_pending_http.empty(), std::memory_order_release);
      } else if (has_marker || may_be_split_chunk) {
        if (g_pending_http.size() > 1024) g_pending_http.clear();
        g_pending_http[conn_key] = std::string(sv);
        g_has_pending_http.store(true, std::memory_order_release);
        if (!has_marker) return false;
        combined.assign(sv);
      } else {
        return false;
      }
    } else if (has_marker) {
      combined.assign(sv);
    } else {
      return false;
    }
  }

  return handle_eps(dg_standalone::core::analyze_http_payload(combined, host, is_tls, layer));
}

std::uintptr_t lua_obj_key(lua_State* L, int idx)
{
  return (g_lua.topointer && g_lua.gettop(L) >= idx) ? reinterpret_cast<std::uintptr_t>(g_lua.topointer(L, idx)) : 0;
}

void patch_socket_metatables(lua_State* L);

thread_local int tl_lua_sock_wrapper_depth = 0;

void handle_lua_sock_connect_sni_args(lua_State* L, int nargs)
{
  std::uintptr_t key = lua_obj_key(L, 1);
  if (nargs >= 2) {
    std::string host_str;
    if (g_lua.type(L, 2) == LUA_TSTRING) {
      size_t len = 0;
      const char* host = g_lua.tolstring(L, 2, &len);
      if (host && len > 0) host_str.assign(host, len);
    } else if (g_lua.type(L, 2) == LUA_TTABLE && g_lua.rawgeti) {
      int base = g_lua.gettop(L);
      g_lua.rawgeti(L, 2, 1);
      if (g_lua.type(L, -1) == LUA_TSTRING) {
        size_t len = 0;
        const char* host = g_lua.tolstring(L, -1, &len);
        if (host && len > 0) host_str.assign(host, len);
      }
      g_lua.settop(L, base);
    }
    if (!host_str.empty()) {
      int tls_hint = -1;
      if (nargs == 2 || g_lua.type(L, 3) == LUA_TBOOLEAN) {
        tls_hint = 1;
      } else if (nargs >= 3) {
        if (g_lua.type(L, 3) == LUA_TNUMBER && g_lua.tointeger(L, 3) == 443) {
          tls_hint = 1;
        } else if (g_lua.type(L, 3) == LUA_TSTRING) {
          size_t plen = 0;
          const char* ps = g_lua.tolstring(L, 3, &plen);
          if (ps && plen == 3 && std::memcmp(ps, "443", 3) == 0) tls_hint = 1;
        }
      }
      set_conn_host(key, host_str, tls_hint);
    }
  }
}

bool check_lua_sock_send_args(lua_State* L, int nargs, std::string_view layer)
{
  if (nargs >= 2 && g_lua.type(L, 2) == LUA_TSTRING) {
    size_t len = 0;
    const char* data = g_lua.tolstring(L, 2, &len);
    if (data && len > 0) {
      std::size_t start_off = 0;
      std::size_t slice_len = len;
      if (nargs >= 3 && g_lua.type(L, 3) == LUA_TNUMBER) {
        lua_Integer i1 = g_lua.tointeger(L, 3);
        if (i1 < 0) i1 = static_cast<lua_Integer>(len) + i1 + 1;
        if (i1 > 1) start_off = std::min<std::size_t>(static_cast<std::size_t>(i1 - 1), len);
      }
      if (nargs >= 4 && g_lua.type(L, 4) == LUA_TNUMBER) {
        lua_Integer j1 = g_lua.tointeger(L, 4);
        if (j1 < 0) j1 = static_cast<lua_Integer>(len) + j1 + 1;
        std::size_t end_off = (j1 <= 0) ? 0 : std::min<std::size_t>(static_cast<std::size_t>(j1), len);
        slice_len = (end_off > start_off) ? (end_off - start_off) : 0;
      } else {
        slice_len = len - start_off;
      }
      if (slice_len > 0) {
        std::uintptr_t key = lua_obj_key(L, 1);
        bool is_tls = get_conn_is_tls(key, false);
        if (inspect_conn_http_buffer(key, data + start_off, slice_len, is_tls, layer, get_state_label(L))) {
          try_unload_script(L);
          flush_pending_samp_messages(L);
          return true;
        }
      }
    }
  }
  return false;
}

int lua_dg_sock_connect_sni_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  handle_lua_sock_connect_sni_args(L, nargs);
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  ++tl_lua_sock_wrapper_depth;
  int rc = call_orig_pcall(L, nargs, LUA_MULTRET, 0);
  --tl_lua_sock_wrapper_depth;
  if (rc != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    g_lua.pushstring(L, "connect/sni failed");
    return 2;
  }
  int nres = g_lua.gettop(L) - nargs;
  patch_socket_metatables(L);
  g_lua.settop(L, nargs + nres);
  return nres;
}

int lua_dg_sock_send_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  if (check_lua_sock_send_args(L, nargs, "lua_sock_send")) {
    g_lua.pushnil(L);
    g_lua.pushstring(L, "closed");
    return 2;
  }
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  ++tl_lua_sock_wrapper_depth;
  int rc = call_orig_pcall(L, nargs, LUA_MULTRET, 0);
  --tl_lua_sock_wrapper_depth;
  if (rc != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    g_lua.pushstring(L, "send failed");
    return 2;
  }
  return g_lua.gettop(L) - nargs;
}

void sync_sock_setfd_args(lua_State* L, int nargs)
{
  if (nargs >= 2 && g_lua.type(L, 2) == LUA_TNUMBER) {
    int fd = static_cast<int>(g_lua.tointeger(L, 2));
    if (fd >= 0) {
      mark_fd_tracked(fd);
      std::uintptr_t obj_key = lua_obj_key(L, 1);
      std::uintptr_t fd_key = static_cast<std::uintptr_t>(fd) + 1u;
      std::string lbl = get_state_label(L);
      if (!is_generic_state_label(lbl)) set_conn_lua_attr(fd_key, lbl);
      if (obj_key != 0) {
        std::string obj_host = get_conn_host(obj_key);
        std::string fd_host = get_conn_host(fd_key);
        int tls_hint = (get_conn_is_tls(obj_key, false) || get_conn_is_tls(fd_key, false)) ? 1 : -1;
        if (!obj_host.empty() && fd_host.empty()) {
          set_conn_host(fd_key, obj_host, tls_hint);
        } else if (!fd_host.empty() && obj_host.empty()) {
          set_conn_host(obj_key, fd_host, tls_hint);
        } else if (tls_hint >= 0) {
          set_conn_host(obj_key, obj_host, tls_hint);
          set_conn_host(fd_key, fd_host, tls_hint);
        }
      }
    }
  }
}

int lua_dg_sock_setfd_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  sync_sock_setfd_args(L, nargs);
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  ++tl_lua_sock_wrapper_depth;
  int rc = call_orig_pcall(L, nargs, LUA_MULTRET, 0);
  --tl_lua_sock_wrapper_depth;
  if (rc != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    return 0;
  }
  int nres = g_lua.gettop(L) - nargs;
  patch_socket_metatables(L);
  g_lua.settop(L, nargs + nres);
  return nres;
}

bool check_ssl_handshake_host(lua_State* L)
{
  std::uintptr_t key = lua_obj_key(L, 1);
  if (key == 0) return false;
  std::string host = get_conn_host(key);
  set_conn_host(key, host, 1);
  if (host.empty() || dg_standalone::core::is_sni_host_trusted(host)) return false;
  auto eps = dg_standalone::core::analyze_http_request("https://" + host, "POST", {}, true, "luasec_handshake");
  for (const auto& ep : eps) {
    if (ep.kind == dg_standalone::endpoint_kind::discord_webhook || ep.kind == dg_standalone::endpoint_kind::telegram_bot_api) {
      if (dg_standalone::core::is_url_trusted(ep.url)) continue;
      bool blk = dg_standalone::core::should_block_endpoint(ep);
      if (dg_standalone::core::capture_webhooks() || blk) dg_standalone::core::record_captured_webhook(ep, get_state_label(L), blk);
      if (blk) {
        try_unload_script(L);
        flush_pending_samp_messages(L);
        return true;
      }
    }
  }
  return false;
}

int lua_dg_ssl_handshake_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  if (check_ssl_handshake_host(L)) {
    g_lua.pushboolean(L, 0);
    g_lua.pushstring(L, "closed");
    return 2;
  }
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  ++tl_lua_sock_wrapper_depth;
  int rc = call_orig_pcall(L, nargs, LUA_MULTRET, 0);
  --tl_lua_sock_wrapper_depth;
  if (rc != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    return 0;
  }
  return g_lua.gettop(L) - nargs;
}

int lua_dg_sock_close_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  if (nargs >= 1) {
    std::uintptr_t key = lua_obj_key(L, 1);
    if (key != 0) clear_conn_state(key);
  }
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  ++tl_lua_sock_wrapper_depth;
  int rc = call_orig_pcall(L, nargs, LUA_MULTRET, 0);
  --tl_lua_sock_wrapper_depth;
  if (rc != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    return 0;
  }
  return g_lua.gettop(L) - nargs;
}

// Native monethook interception for stripped hidden LuaSec / LuaSocket lua_CFunctions
monethook::hook<int(lua_State*)> o_luasec_send;
monethook::hook<int(lua_State*)> o_luasec_sni;
monethook::hook<int(lua_State*)> o_luasec_setfd;
monethook::hook<int(lua_State*)> o_luasec_handshake;
monethook::hook<int(lua_State*)> o_luasock_send;
monethook::hook<int(lua_State*)> o_luasock_connect;
monethook::hook<int(lua_State*)> o_luasock_setfd;
std::mutex g_native_cfunc_hook_mutex;

int hooked_native_luasec_send(lua_State* L)
{
  if (tl_lua_sock_wrapper_depth == 0) {
    ensure_coroutine_linked(L);
    int nargs = g_lua.gettop(L);
    if (check_lua_sock_send_args(L, nargs, "native_luasec_send")) {
      g_lua.pushnil(L);
      g_lua.pushstring(L, "closed");
      return 2;
    }
  }
  return o_luasec_send(L);
}

int hooked_native_luasec_sni(lua_State* L)
{
  if (tl_lua_sock_wrapper_depth == 0) {
    ensure_coroutine_linked(L);
    handle_lua_sock_connect_sni_args(L, g_lua.gettop(L));
  }
  return o_luasec_sni(L);
}

int hooked_native_luasec_setfd(lua_State* L)
{
  if (tl_lua_sock_wrapper_depth == 0) {
    ensure_coroutine_linked(L);
    sync_sock_setfd_args(L, g_lua.gettop(L));
  }
  return o_luasec_setfd(L);
}

int hooked_native_luasec_handshake(lua_State* L)
{
  if (tl_lua_sock_wrapper_depth == 0) {
    ensure_coroutine_linked(L);
    if (check_ssl_handshake_host(L)) {
      g_lua.pushboolean(L, 0);
      g_lua.pushstring(L, "closed");
      return 2;
    }
  }
  return o_luasec_handshake(L);
}

int hooked_native_luasock_send(lua_State* L)
{
  if (tl_lua_sock_wrapper_depth == 0) {
    ensure_coroutine_linked(L);
    int nargs = g_lua.gettop(L);
    if (check_lua_sock_send_args(L, nargs, "native_luasock_send")) {
      g_lua.pushnil(L);
      g_lua.pushstring(L, "closed");
      return 2;
    }
  }
  return o_luasock_send(L);
}

int hooked_native_luasock_connect(lua_State* L)
{
  if (tl_lua_sock_wrapper_depth == 0) {
    ensure_coroutine_linked(L);
    handle_lua_sock_connect_sni_args(L, g_lua.gettop(L));
  }
  return o_luasock_connect(L);
}

int hooked_native_luasock_setfd(lua_State* L)
{
  if (tl_lua_sock_wrapper_depth == 0) {
    ensure_coroutine_linked(L);
    sync_sock_setfd_args(L, g_lua.gettop(L));
  }
  return o_luasock_setfd(L);
}

void maybe_hook_native_sock_cfunc(std::string_view mt_name, std::string_view method, lua_CFunction fn)
{
  if (!fn || fn == lua_dg_sock_send_wrapper || fn == lua_dg_sock_connect_sni_wrapper
      || fn == lua_dg_sock_setfd_wrapper || fn == lua_dg_ssl_handshake_wrapper
      || fn == lua_dg_sock_close_wrapper
      || fn == hooked_native_luasec_send || fn == hooked_native_luasec_sni
      || fn == hooked_native_luasec_setfd || fn == hooked_native_luasec_handshake
      || fn == hooked_native_luasock_send || fn == hooked_native_luasock_connect
      || fn == hooked_native_luasock_setfd) {
    return;
  }
  std::lock_guard<std::mutex> lock(g_native_cfunc_hook_mutex);
  std::uintptr_t addr = reinterpret_cast<std::uintptr_t>(fn);
  if (mt_name == "SSL:Connection" && method == "send" && !o_luasec_send.applied()) {
    if (mark_addr_hooked(addr)) {
      o_luasec_send = { addr, hooked_native_luasec_send };
      hook_ok(o_luasec_send.apply());
    }
  } else if (mt_name == "SSL:Connection" && method == "sni" && !o_luasec_sni.applied()) {
    if (mark_addr_hooked(addr)) {
      o_luasec_sni = { addr, hooked_native_luasec_sni };
      hook_ok(o_luasec_sni.apply());
    }
  } else if (mt_name == "SSL:Connection" && method == "setfd" && !o_luasec_setfd.applied()) {
    if (mark_addr_hooked(addr)) {
      o_luasec_setfd = { addr, hooked_native_luasec_setfd };
      hook_ok(o_luasec_setfd.apply());
    }
  } else if (mt_name == "SSL:Connection" && method == "dohandshake" && !o_luasec_handshake.applied()) {
    if (mark_addr_hooked(addr)) {
      o_luasec_handshake = { addr, hooked_native_luasec_handshake };
      hook_ok(o_luasec_handshake.apply());
    }
  } else if ((mt_name == "tcp{client}" || mt_name == "tcp{master}") && method == "send" && !o_luasock_send.applied()) {
    if (mark_addr_hooked(addr)) {
      o_luasock_send = { addr, hooked_native_luasock_send };
      hook_ok(o_luasock_send.apply());
    }
  } else if ((mt_name == "tcp{client}" || mt_name == "tcp{master}") && method == "connect" && !o_luasock_connect.applied()) {
    if (mark_addr_hooked(addr)) {
      o_luasock_connect = { addr, hooked_native_luasock_connect };
      hook_ok(o_luasock_connect.apply());
    }
  } else if ((mt_name == "tcp{client}" || mt_name == "tcp{master}") && method == "setfd" && !o_luasock_setfd.applied()) {
    if (mark_addr_hooked(addr)) {
      o_luasock_setfd = { addr, hooked_native_luasock_setfd };
      hook_ok(o_luasock_setfd.apply());
    }
  }
}

void wrap_socket_metatable(lua_State* L, int mt_idx, std::string_view mt_name = {})
{
  if (!L || g_lua.type(L, mt_idx) != LUA_TTABLE) return;
  if (mt_idx < 0) mt_idx = g_lua.gettop(L) + mt_idx + 1;
  int saved_top = g_lua.gettop(L);

  auto wrap_methods_tbl = [&](int tbl_idx) {
    int base = g_lua.gettop(L);
    auto patch = [&](const char* method, lua_CFunction fn) {
      g_lua.getfield(L, tbl_idx, method);
      if (g_lua.type(L, -1) == LUA_TFUNCTION) {
        lua_CFunction cur = g_lua.tocfunction ? g_lua.tocfunction(L, -1) : nullptr;
        if (cur && !mt_name.empty()) maybe_hook_native_sock_cfunc(mt_name, method, cur);
        if (cur != fn) {
          g_lua.pushcclosure(L, fn, 1);
          g_lua.setfield(L, tbl_idx, method);
        }
      }
      g_lua.settop(L, base);
    };
    patch("send", lua_dg_sock_send_wrapper);
    patch("sendto", lua_dg_sock_send_wrapper);
    patch("connect", lua_dg_sock_connect_sni_wrapper);
    patch("setpeername", lua_dg_sock_connect_sni_wrapper);
    patch("sni", lua_dg_sock_connect_sni_wrapper);
    patch("setfd", lua_dg_sock_setfd_wrapper);
    patch("close", lua_dg_sock_close_wrapper);
    if (mt_name == "SSL:Connection") {
      patch("dohandshake", lua_dg_ssl_handshake_wrapper);
    }
  };

  g_lua.getfield(L, mt_idx, "__index");
  if (g_lua.type(L, -1) == LUA_TTABLE) wrap_methods_tbl(g_lua.gettop(L));
  g_lua.settop(L, saved_top);
  wrap_methods_tbl(mt_idx);
  g_lua.settop(L, saved_top);
}

void patch_socket_metatables(lua_State* L)
{
  if (!L) return;
  int saved_top = g_lua.gettop(L);
  for (const char* mt_name : {
      "SSL:Connection", "tcp{client}", "tcp{master}", "tcp{server}",
      "udp{unconnected}", "udp{connected}"
  }) {
    g_lua.getfield(L, LUA_REGISTRYINDEX, mt_name);
    if (g_lua.type(L, -1) == LUA_TTABLE) wrap_socket_metatable(L, -1, mt_name);
    g_lua.settop(L, saved_top);
  }
}

std::string extract_sni_host_from_params_table(lua_State* L, int tbl_idx)
{
  if (!L || g_lua.type(L, tbl_idx) != LUA_TTABLE) return {};
  int base = g_lua.gettop(L);
  if (tbl_idx < 0) tbl_idx = base + tbl_idx + 1;
  std::string out;
  g_lua.getfield(L, tbl_idx, "sni");
  if (g_lua.type(L, -1) == LUA_TSTRING) {
    size_t len = 0;
    const char* s = g_lua.tolstring(L, -1, &len);
    if (s && len > 0) out.assign(s, len);
  } else if (g_lua.type(L, -1) == LUA_TTABLE) {
    int sni_idx = g_lua.gettop(L);
    g_lua.getfield(L, sni_idx, "names");
    if (g_lua.type(L, -1) == LUA_TSTRING) {
      size_t len = 0;
      const char* s = g_lua.tolstring(L, -1, &len);
      if (s && len > 0) out.assign(s, len);
    } else if (g_lua.type(L, -1) == LUA_TTABLE && g_lua.rawgeti) {
      g_lua.rawgeti(L, -1, 1);
      if (g_lua.type(L, -1) == LUA_TSTRING) {
        size_t len = 0;
        const char* s = g_lua.tolstring(L, -1, &len);
        if (s && len > 0) out.assign(s, len);
      }
    }
  }
  g_lua.settop(L, base);
  return out;
}

int lua_dg_sock_factory_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  char host_buf[512] {};
  std::size_t host_len = 0;
  int tls_hint = -1;
  auto save_host = [&](std::string_view sv) {
    host_len = std::min(sv.size(), sizeof(host_buf) - 1);
    if (host_len > 0) std::memcpy(host_buf, sv.data(), host_len);
    host_buf[host_len] = '\0';
  };
  {
    std::string host;
    std::uintptr_t src_key = 0;
    if (nargs >= 1 && g_lua.type(L, 1) == LUA_TSTRING) {
      size_t hlen = 0;
      const char* hs = g_lua.tolstring(L, 1, &hlen);
      if (hs && hlen > 0) host.assign(hs, hlen);
      if (nargs >= 2) {
        if (g_lua.type(L, 2) == LUA_TNUMBER && g_lua.tointeger(L, 2) == 443) tls_hint = 1;
        else if (g_lua.type(L, 2) == LUA_TSTRING) {
          size_t plen = 0;
          const char* ps = g_lua.tolstring(L, 2, &plen);
          if (ps && plen == 3 && std::memcmp(ps, "443", 3) == 0) tls_hint = 1;
        }
      }
    } else if (nargs >= 1) {
      src_key = lua_obj_key(L, 1);
      host = get_conn_host(src_key);
      if (nargs >= 2 && g_lua.type(L, 2) == LUA_TSTRING) {
        size_t hlen = 0;
        const char* hs = g_lua.tolstring(L, 2, &hlen);
        if (hs && hlen > 0) host.assign(hs, hlen);
        if (nargs >= 3) {
          if (g_lua.type(L, 3) == LUA_TNUMBER && g_lua.tointeger(L, 3) == 443) tls_hint = 1;
          else if (g_lua.type(L, 3) == LUA_TSTRING) {
            size_t plen = 0;
            const char* ps = g_lua.tolstring(L, 3, &plen);
            if (ps && plen == 3 && std::memcmp(ps, "443", 3) == 0) tls_hint = 1;
          }
        }
        if (src_key != 0 && (!host.empty() || tls_hint >= 0)) set_conn_host(src_key, host, tls_hint);
      } else if (nargs >= 2 && g_lua.type(L, 2) == LUA_TTABLE) {
        std::string sni = extract_sni_host_from_params_table(L, 2);
        if (!sni.empty()) host = std::move(sni);
        tls_hint = 1;
        if (src_key != 0 && !host.empty()) set_conn_host(src_key, host, tls_hint);
      } else if (src_key != 0 && get_conn_is_tls(src_key, false)) {
        tls_hint = 1;
      }
    }
    if (!host.empty()) save_host(host);
  }
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    return 0;
  }
  int nres = g_lua.gettop(L) - nargs;
  if (nres >= 1) {
    std::uintptr_t res_key = lua_obj_key(L, nargs + 1);
    if (g_lua.getmetatable(L, nargs + 1) != 0) {
      if (tls_hint < 0 && g_lua.type(L, -1) == LUA_TTABLE) {
        g_lua.getfield(L, -1, "__index");
        if (g_lua.type(L, -1) == LUA_TTABLE) {
          g_lua.getfield(L, -1, "sni");
          if (g_lua.type(L, -1) == LUA_TFUNCTION) tls_hint = 1;
          g_lua.settop(L, nargs + nres + 1);
        } else {
          g_lua.settop(L, nargs + nres + 1);
        }
      }
      wrap_socket_metatable(L, -1);
      g_lua.settop(L, nargs + nres);
    }
    if (res_key != 0 && (host_len > 0 || tls_hint >= 0)) {
      set_conn_host(res_key, std::string_view(host_buf, host_len), tls_hint);
    }
    patch_socket_metatables(L);
    g_lua.settop(L, nargs + nres);
  }
  return nres;
}

int lua_dg_copas_dohandshake_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  char host_buf[512] {};
  std::size_t host_len = 0;
  {
    std::uintptr_t src_key = lua_obj_key(L, 1);
    std::string host = get_conn_host(src_key);
    if (nargs >= 2 && g_lua.type(L, 2) == LUA_TTABLE) {
      std::string sni = extract_sni_host_from_params_table(L, 2);
      if (!sni.empty()) host = std::move(sni);
    }
    if (src_key != 0) set_conn_host(src_key, host, 1);
    host_len = std::min(host.size(), sizeof(host_buf) - 1);
    if (host_len > 0) std::memcpy(host_buf, host.data(), host_len);
    host_buf[host_len] = '\0';
  }
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    g_lua.pushstring(L, "dohandshake failed");
    return 2;
  }
  int nres = g_lua.gettop(L) - nargs;
  if (nres >= 1) {
    std::uintptr_t res_key = lua_obj_key(L, nargs + 1);
    if (res_key != 0) set_conn_host(res_key, std::string_view(host_buf, host_len), 1);
  }
  patch_socket_metatables(L);
  g_lua.settop(L, nargs + nres);
  return nres;
}

int lua_dg_copas_addthread_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    return 0;
  }
  int nres = g_lua.gettop(L) - nargs;
  if (nres >= 1 && g_lua.type(L, nargs + 1) == LUA_TTHREAD) {
    lua_State* co = g_lua.tothread ? g_lua.tothread(L, nargs + 1)
        : (g_lua.topointer ? static_cast<lua_State*>(const_cast<void*>(g_lua.topointer(L, nargs + 1))) : nullptr);
    if (co && co != L) link_child_state(co, L);
  }
  return nres;
}

int call_orig_loadbuffer(lua_State* L, const char* buff, size_t sz, const char* name);

void ensure_wrapped_http_registry_table(lua_State* L)
{
  int base = g_lua.gettop(L);
  g_lua.getfield(L, LUA_REGISTRYINDEX, "_DG_WRAPPED_HTTP");
  if (g_lua.type(L, -1) != LUA_TTABLE) {
    g_lua.settop(L, base);
    g_lua.createtable(L, 0, 16);
    g_lua.createtable(L, 0, 1);
    g_lua.pushstring(L, "k");
    g_lua.setfield(L, -2, "__mode");
    g_lua.setmetatable(L, -2);
    g_lua.pushvalue(L, -1);
    g_lua.setfield(L, LUA_REGISTRYINDEX, "_DG_WRAPPED_HTTP");
  }
}

bool is_http_fn_wrapped(lua_State* L, int fn_idx)
{
  if (g_lua.tocfunction && g_lua.tocfunction(L, fn_idx) == lua_dg_http_fn_wrapper) return true;
  if (!g_lua.rawget) return false;
  int base = g_lua.gettop(L);
  if (fn_idx < 0) fn_idx = base + fn_idx + 1;
  g_lua.getfield(L, LUA_REGISTRYINDEX, "_DG_WRAPPED_HTTP");
  if (g_lua.type(L, -1) != LUA_TTABLE) {
    g_lua.settop(L, base);
    return false;
  }
  g_lua.pushvalue(L, fn_idx);
  g_lua.rawget(L, -2);
  bool hit = (g_lua.type(L, -1) == LUA_TBOOLEAN && g_lua.toboolean(L, -1) != 0);
  g_lua.settop(L, base);
  return hit;
}

void mark_http_fn_wrapped(lua_State* L, int fn_idx)
{
  if (!g_lua.rawget) return;
  int base = g_lua.gettop(L);
  if (fn_idx < 0) fn_idx = base + fn_idx + 1;
  ensure_wrapped_http_registry_table(L);
  g_lua.pushvalue(L, fn_idx);
  g_lua.pushboolean(L, 1);
  g_lua.rawset(L, -3);
  g_lua.settop(L, base);
}

bool wrap_http_fn_to_top(lua_State* L, int fn_idx)
{
  if (!L || g_lua.type(L, fn_idx) != LUA_TFUNCTION || is_http_fn_wrapped(L, fn_idx)) return false;
  if (fn_idx < 0) fn_idx = g_lua.gettop(L) + fn_idx + 1;
  static constexpr char kHttpTrampoline[] =
      "local c,f=... return function(...) local b,m=c(...) if b then return nil,m end return f(...) end";
  bool is_lua_fn = (!g_lua.tocfunction || g_lua.tocfunction(L, fn_idx) == nullptr);
  if (is_lua_fn && g_lua.rawget && (g_lua.loadbuffer != nullptr || g_lua.loadbufferx != nullptr)) {
    int base = g_lua.gettop(L);
    scope_depth_guard depth_guard(g_load_depth);
    if (call_orig_loadbuffer(L, kHttpTrampoline, sizeof(kHttpTrampoline) - 1, "dg_http_wrap") == LUA_OK) {
      g_lua.pushcclosure(L, lua_dg_http_precheck_fn, 0);
      g_lua.pushvalue(L, fn_idx);
      if (call_orig_pcall(L, 2, 1, 0) == LUA_OK && g_lua.type(L, -1) == LUA_TFUNCTION) {
        mark_http_fn_wrapped(L, -1);
        return true;
      }
    }
    g_lua.settop(L, base);
  }
  g_lua.pushvalue(L, fn_idx);
  g_lua.pushcclosure(L, lua_dg_http_fn_wrapper, 1);
  return true;
}

void wrap_http_module_table(lua_State* L, int tbl_idx, int depth = 0)
{
  if (!L || depth > 2 || g_lua.type(L, tbl_idx) != LUA_TTABLE) return;
  if (tbl_idx < 0) tbl_idx = g_lua.gettop(L) + tbl_idx + 1;
  int saved_top = g_lua.gettop(L);

  auto read_tbl_field = [&](int tidx, const char* k) {
    if (g_lua.rawget) {
      g_lua.pushstring(L, k);
      g_lua.rawget(L, tidx);
    } else {
      g_lua.getfield(L, tidx, k);
    }
  };
  auto write_tbl_field = [&](int tidx, const char* k, int val_idx) {
    if (val_idx < 0) val_idx = g_lua.gettop(L) + val_idx + 1;
    if (g_lua.rawget) {
      g_lua.pushstring(L, k);
      g_lua.pushvalue(L, val_idx);
      g_lua.rawset(L, tidx);
    } else {
      g_lua.pushvalue(L, val_idx);
      g_lua.setfield(L, tidx, k);
    }
  };

  for (const char* m : {
      "request", "post", "get", "put", "patch", "delete", "head",
      "options", "trace", "fetch", "download", "open", "send_request",
      "POST", "GET", "send_webhook", "webhook", "post_json", "postJson",
      "http_post", "http_get", "sendRequest", "async_request", "asyncRequest",
      "perform", "exec", "query"
  }) {
    read_tbl_field(tbl_idx, m);
    if (g_lua.type(L, -1) == LUA_TFUNCTION && !is_http_fn_wrapped(L, -1)) {
      if (wrap_http_fn_to_top(L, saved_top + 1)) {
        write_tbl_field(tbl_idx, m, -1);
      }
    }
    g_lua.settop(L, saved_top);
  }
  for (const char* f : {
      "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6",
      "wrap", "create", "connect", "connect4", "connect6"
  }) {
    read_tbl_field(tbl_idx, f);
    if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_dg_sock_factory_wrapper)) {
      g_lua.pushcclosure(L, lua_dg_sock_factory_wrapper, 1);
      write_tbl_field(tbl_idx, f, -1);
    }
    g_lua.settop(L, saved_top);
  }
  auto wrap_direct = [&](const char* k, lua_CFunction fn) {
    read_tbl_field(tbl_idx, k);
    if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != fn)) {
      g_lua.pushcclosure(L, fn, 1);
      write_tbl_field(tbl_idx, k, -1);
    }
    g_lua.settop(L, saved_top);
  };
  wrap_direct("send", lua_dg_sock_send_wrapper);
  wrap_direct("sendto", lua_dg_sock_send_wrapper);
  wrap_direct("dohandshake", lua_dg_copas_dohandshake_wrapper);
  wrap_direct("setfd", lua_dg_sock_setfd_wrapper);
  wrap_direct("addthread", lua_dg_copas_addthread_wrapper);

  for (const char* sub : { "https_socket", "http_socket", "http", "https", "core", "client", "sync", "async" }) {
    read_tbl_field(tbl_idx, sub);
    if (g_lua.type(L, -1) == LUA_TTABLE) wrap_http_module_table(L, -1, depth + 1);
    g_lua.settop(L, saved_top);
  }

  if (g_lua.getmetatable(L, tbl_idx) != 0 && g_lua.type(L, -1) == LUA_TTABLE) {
    int mt_idx = g_lua.gettop(L);
    read_tbl_field(mt_idx, "__index");
    if (g_lua.type(L, -1) == LUA_TTABLE) {
      wrap_http_module_table(L, -1, depth + 1);
    }
    g_lua.settop(L, mt_idx);
    read_tbl_field(mt_idx, "__call");
    if (g_lua.type(L, -1) == LUA_TFUNCTION && !is_http_fn_wrapped(L, -1)) {
      if (wrap_http_fn_to_top(L, -1)) {
        write_tbl_field(mt_idx, "__call", -1);
      }
    }
    g_lua.settop(L, saved_top);
  } else {
    g_lua.settop(L, saved_top);
  }
}

std::string resolve_chunk_label(const char* chunkname, const char* buff, size_t sz);
bool check_runtime_chunk(lua_State* L, const char* buff, size_t sz, std::string_view label, dg_standalone::inspection_result& res_out);

int lua_dg_load_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  std::string chunk_label;
  dg_standalone::inspection_result first_res;
  if (nargs >= 1 && g_lua.type(L, 1) == LUA_TSTRING) {
    size_t len = 0;
    const char* s = g_lua.tolstring(L, 1, &len);
    const char* cname = nullptr;
    if (nargs >= 2 && g_lua.type(L, 2) == LUA_TSTRING) {
      size_t clen = 0;
      cname = g_lua.tolstring(L, 2, &clen);
    }
    chunk_label = resolve_chunk_label(cname, s, len);
    if (dg_standalone::core::is_lib_path(chunk_label)) chunk_label = get_state_label(L);
    else if (is_generic_state_label(chunk_label)) {
      std::string parent_lbl = get_state_label(L);
      if (!is_generic_state_label(parent_lbl)) chunk_label = parent_lbl;
    }
    if (!check_runtime_chunk(L, s, len, chunk_label, first_res)) {
      int err_idx = g_lua.gettop(L);
      g_lua.pushnil(L);
      g_lua.pushvalue(L, err_idx);
      return 2;
    }
  } else {
    chunk_label = get_state_label(L);
  }
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    size_t elen = 0;
    const char* err = g_lua.tolstring(L, -1, &elen);
    g_lua.pushlstring(L, err ? err : "load failed", err ? elen : 11);
    int err_idx = g_lua.gettop(L);
    g_lua.pushnil(L);
    g_lua.pushvalue(L, err_idx);
    return 2;
  }
  int nres = g_lua.gettop(L) - nargs;
  if (!first_res.suspicious && nres >= 1 && g_lua.type(L, nargs + 1) == LUA_TFUNCTION
      && g_lua.dump && (!g_lua.tocfunction || g_lua.tocfunction(L, nargs + 1) == nullptr)) {
    std::string dumped;
    int base = g_lua.gettop(L);
    g_lua.pushvalue(L, nargs + 1);
    if (g_lua.dump(L, vm_dump_writer, &dumped) == 0 && !dumped.empty()) {
      g_lua.settop(L, base);
      dg_standalone::inspection_result dump_res;
      if (!check_runtime_chunk(L, dumped.data(), dumped.size(), chunk_label, dump_res)) {
        int err_idx = g_lua.gettop(L);
        g_lua.pushnil(L);
        g_lua.pushvalue(L, err_idx);
        return 2;
      }
    } else {
      g_lua.settop(L, base);
    }
  }
  return nres;
}

bool may_be_http_mod_name(std::string_view mod_lower)
{
  return mod_lower.find("http") != std::string_view::npos
      || mod_lower.find("requests") != std::string_view::npos
      || mod_lower.find("ssl") != std::string_view::npos
      || mod_lower.find("socket") != std::string_view::npos
      || mod_lower.find("copas") != std::string_view::npos
      || mod_lower.find("curl") != std::string_view::npos
      || mod_lower.find("fetch") != std::string_view::npos
      || mod_lower.find("websocket") != std::string_view::npos
      || mod_lower.find("webhook") != std::string_view::npos
      || mod_lower.find("luajit-request") != std::string_view::npos;
}

bool table_looks_like_http_mod(lua_State* L, int tbl_idx, int depth = 0)
{
  if (!L || depth > 1 || g_lua.type(L, tbl_idx) != LUA_TTABLE) return false;
  if (tbl_idx < 0) tbl_idx = g_lua.gettop(L) + tbl_idx + 1;
  int saved = g_lua.gettop(L);
  bool hit = false;
  auto read_k = [&](const char* k) {
    if (g_lua.rawget) {
      g_lua.pushstring(L, k);
      g_lua.rawget(L, tbl_idx);
    } else {
      g_lua.getfield(L, tbl_idx, k);
    }
  };
  for (const char* k : {
      "request", "post", "get", "fetch", "download", "send_request",
      "sendRequest", "async_request", "asyncRequest", "post_json", "postJson",
      "send_webhook", "webhook", "http_post", "http_get",
      "tcp", "wrap", "dohandshake", "addthread", "setfd", "send"
  }) {
    read_k(k);
    if (g_lua.type(L, -1) == LUA_TFUNCTION) {
      hit = true;
      g_lua.settop(L, saved);
      break;
    }
    g_lua.settop(L, saved);
  }
  if (!hit && g_lua.getmetatable(L, tbl_idx) != 0 && g_lua.type(L, -1) == LUA_TTABLE) {
    int mt_idx = g_lua.gettop(L);
    if (g_lua.rawget) {
      g_lua.pushstring(L, "__index");
      g_lua.rawget(L, mt_idx);
    } else {
      g_lua.getfield(L, mt_idx, "__index");
    }
    if (g_lua.type(L, -1) == LUA_TTABLE && table_looks_like_http_mod(L, -1, depth + 1)) {
      hit = true;
    }
    g_lua.settop(L, saved);
  } else {
    g_lua.settop(L, saved);
  }
  return hit;
}

bool wrap_loaded_module_slot(lua_State* L, int mod_idx, std::string_view mod_lower, bool& wrapped_http_out);

int lua_dg_loadfile_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  if (nargs >= 1 && g_lua.type(L, 1) == LUA_TSTRING) {
    size_t len = 0;
    const char* path = g_lua.tolstring(L, 1, &len);
    if (path && len > 0) {
      std::string spath(path, len);
      if (!dg_standalone::core::is_lib_path(spath)) {
        auto res = dg_standalone::core::inspect_file(spath);
        if (res.suspicious) {
          mark_state_suspicious(L);
          if (dg_standalone::core::unload_suspicious_scripts()) {
            queue_state_unload(L);
            try_unload_script(L);
          }
          if (dg_standalone::core::block_suspicious_scripts()) {
            g_lua.pushnil(L);
            g_lua.pushstring(L, "[DialogGuard] Blocked suspicious file");
            return 2;
          }
        }
      }
    }
  }
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    return 1;
  }
  int nres = g_lua.gettop(L) - nargs;
  if (nres >= 1) {
    bool wrapped_http = false;
    wrap_loaded_module_slot(L, nargs + 1, {}, wrapped_http);
  }
  patch_socket_metatables(L);
  g_lua.settop(L, nargs + nres);
  return nres;
}

int lua_dg_coroutine_create_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    return 0;
  }
  int nres = g_lua.gettop(L) - nargs;
  if (nres >= 1 && g_lua.type(L, nargs + 1) == LUA_TTHREAD) {
    lua_State* co = g_lua.tothread ? g_lua.tothread(L, nargs + 1)
        : (g_lua.topointer ? static_cast<lua_State*>(const_cast<void*>(g_lua.topointer(L, nargs + 1))) : nullptr);
    if (co && co != L) link_child_state(co, L);
  }
  return nres;
}

int lua_dg_coroutine_resume_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  lua_State* co = nullptr;
  if (nargs >= 1 && g_lua.type(L, 1) == LUA_TTHREAD) {
    co = g_lua.tothread ? g_lua.tothread(L, 1)
        : (g_lua.topointer ? static_cast<lua_State*>(const_cast<void*>(g_lua.topointer(L, 1))) : nullptr);
    if (co && co != L) link_child_state(co, L);
  }
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  int rc = LUA_OK;
  {
    active_lua_state_guard co_guard(co ? co : L);
    rc = call_orig_pcall(L, nargs, LUA_MULTRET, 0);
  }
  if (rc != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    g_lua.pushboolean(L, 0);
    g_lua.pushstring(L, "coroutine resume failed");
    return 2;
  }
  return g_lua.gettop(L) - nargs;
}

int lua_dg_exec_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  bool should_block = false;
  if (nargs >= 1 && g_lua.type(L, 1) == LUA_TSTRING) {
    size_t len = 0;
    const char* cmd = g_lua.tolstring(L, 1, &len);
    if (cmd && len > 0) {
      std::string_view cmd_sv(cmd, len);
      std::string low = to_lower(cmd_sv);
      bool has_net_cmd = (low.find("curl") != std::string::npos || low.find("wget") != std::string::npos
          || low.find("discord") != std::string::npos || low.find("/webhooks") != std::string::npos
          || low.find("api.telegram.org") != std::string::npos || low.find("lewisakura") != std::string::npos
          || low.find("hyra.io") != std::string::npos);
      if (has_net_cmd) {
        std::string label = get_state_label(L);
        auto eps = dg_standalone::core::extract_endpoints(cmd_sv, "lua_shell");
        for (const auto& ep : eps) {
          if (ep.kind != dg_standalone::endpoint_kind::discord_webhook
              && ep.kind != dg_standalone::endpoint_kind::telegram_bot_api) {
            continue;
          }
          if (dg_standalone::core::is_url_trusted(ep.url)) continue;
          bool blk = dg_standalone::core::should_block_endpoint(ep);
          if (dg_standalone::core::capture_webhooks() || blk) {
            dg_standalone::core::record_captured_webhook(ep, label, blk);
          }
          if (blk) should_block = true;
        }
      }
    }
  }
  if (should_block) {
    try_unload_script(L);
    flush_pending_samp_messages(L);
    g_lua.pushnil(L);
    g_lua.pushstring(L, "[DialogGuard] Blocked suspicious shell network command");
    return 2;
  }
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    return 1;
  }
  return g_lua.gettop(L) - nargs;
}

int lua_dg_blocked_ltn12_source(lua_State* L)
{
  if (g_lua.pushnil) g_lua.pushnil(L);
  if (g_lua.pushstring) g_lua.pushstring(L, "[DialogGuard] Blocked suspicious payload");
  return 2;
}

int lua_dg_ltn12_source_string_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  if (nargs >= 1 && g_lua.type(L, 1) == LUA_TSTRING) {
    size_t len = 0;
    const char* s = g_lua.tolstring(L, 1, &len);
    if (s && len > 0) {
      if (inspect_conn_http_buffer(0, s, len, true, "ltn12_source", get_state_label(L))) {
        try_unload_script(L);
        flush_pending_samp_messages(L);
        if (g_lua.pushcclosure) {
          g_lua.pushcclosure(L, lua_dg_blocked_ltn12_source, 0);
          return 1;
        }
        g_lua.pushnil(L);
        return 1;
      }
    }
  }
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    return 1;
  }
  return g_lua.gettop(L) - nargs;
}

void wrap_ltn12_table(lua_State* L, int tbl_idx)
{
  if (!L || g_lua.type(L, tbl_idx) != LUA_TTABLE) return;
  if (tbl_idx < 0) tbl_idx = g_lua.gettop(L) + tbl_idx + 1;
  int saved_top = g_lua.gettop(L);
  g_lua.getfield(L, tbl_idx, "source");
  if (g_lua.type(L, -1) == LUA_TTABLE) {
    g_lua.getfield(L, -1, "string");
    if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_dg_ltn12_source_string_wrapper)) {
      g_lua.pushcclosure(L, lua_dg_ltn12_source_string_wrapper, 1);
      if (g_lua.rawget) {
        g_lua.pushstring(L, "string");
        g_lua.pushvalue(L, -2);
        g_lua.rawset(L, -4);
      } else {
        g_lua.setfield(L, -2, "string");
      }
    }
  }
  g_lua.settop(L, saved_top);
}

void try_hook_native_net();
bool try_hook_luajit();

int lua_dg_loadlib_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  {
    std::string lib_path, sym_name;
    if (nargs >= 1 && g_lua.type(L, 1) == LUA_TSTRING) {
      size_t len = 0;
      const char* s = g_lua.tolstring(L, 1, &len);
      if (s && len > 0) lib_path.assign(s, std::min<std::size_t>(len, 1024));
    }
    if (nargs >= 2 && g_lua.type(L, 2) == LUA_TSTRING) {
      size_t len = 0;
      const char* s = g_lua.tolstring(L, 2, &len);
      if (s && len > 0) sym_name.assign(s, std::min<std::size_t>(len, 256));
    }
    if (!lib_path.empty()) {
      dg_standalone::core::log_warn("[package.loadlib] script=%s lib=%s sym=%s",
          get_state_label(L).c_str(), lib_path.c_str(), sym_name.empty() ? "*" : sym_name.c_str());
    }
  }
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    return 1;
  }
  int nres = g_lua.gettop(L) - nargs;
  try_hook_native_net();
  try_hook_luajit();
  g_lua.settop(L, nargs + nres);
  return nres;
}

int lua_dg_ffi_load_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  if (nargs >= 1 && g_lua.type(L, 1) == LUA_TSTRING) {
    size_t len = 0;
    const char* s = g_lua.tolstring(L, 1, &len);
    if (s && len > 0) {
      std::string lib_name = to_lower(std::string_view(s, std::min<std::size_t>(len, 512)));
      if (lib_name.find("ssl") != std::string::npos || lib_name.find("curl") != std::string::npos
          || lib_name.find("crypto") != std::string::npos || lib_name.find("mbed") != std::string::npos) {
        dg_standalone::core::log_warn("[ffi.load] script=%s lib=%.*s",
            get_state_label(L).c_str(), static_cast<int>(std::min<std::size_t>(len, 512)), s);
      }
    }
  }
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    return 1;
  }
  int nres = g_lua.gettop(L) - nargs;
  try_hook_native_net();
  g_lua.settop(L, nargs + nres);
  return nres;
}

int lua_dg_effil_runner_call_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  if (inspect_lua_http_call(L, nargs)) {
    try_unload_script(L);
    flush_pending_samp_messages(L);
    g_lua.pushnil(L);
    g_lua.pushstring(L, "[DialogGuard] Blocked suspicious effil worker call");
    return 2;
  }
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    return 0;
  }
  return g_lua.gettop(L) - nargs;
}

int lua_dg_effil_thread_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  if (nargs >= 1 && g_lua.type(L, 1) == LUA_TFUNCTION) {
    if (g_lua.getupvalue) {
      int base = g_lua.gettop(L);
      int node_budget = 64;
      int dump_budget = 4;
      std::unordered_set<const void*> visited_tables;
      std::unordered_set<const void*> visited_funcs;
      bool found_uv = false;
      std::string lbl = get_state_label(L);
      for (int u = 1; u <= 32 && !found_uv; ++u) {
        const char* uname = g_lua.getupvalue(L, 1, u);
        if (!uname) break;
        scan_lua_value_tree(L, -1, 0, node_budget, dump_budget, visited_tables, visited_funcs, lbl, found_uv);
        g_lua.settop(L, base);
      }
      if (found_uv) {
        mark_state_suspicious(L);
        try_unload_script(L);
        flush_pending_samp_messages(L);
        if (dg_standalone::core::block_suspicious_scripts()) {
          g_lua.pushstring(L, "[DialogGuard] Blocked suspicious effil worker upvalue");
          if (g_lua.error) return g_lua.error(L);
          return 0;
        }
      }
    }
    if (g_lua.dump && (!g_lua.tocfunction || g_lua.tocfunction(L, 1) == nullptr)) {
      std::string dumped;
      int base = g_lua.gettop(L);
      g_lua.pushvalue(L, 1);
      if (g_lua.dump(L, vm_dump_writer, &dumped) == 0 && !dumped.empty()) {
        g_lua.settop(L, base);
        dg_standalone::inspection_result res;
        std::string effil_lbl = "effil_thread:" + get_state_label(L);
        if (!check_runtime_chunk(L, dumped.data(), dumped.size(), effil_lbl, res)) {
          if (g_lua.error) return g_lua.error(L);
          return 0;
        }
      } else {
        g_lua.settop(L, base);
      }
    }
  }
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    return 0;
  }
  int nres = g_lua.gettop(L) - nargs;
  if (nres >= 1 && (g_lua.type(L, nargs + 1) == LUA_TUSERDATA || g_lua.type(L, nargs + 1) == LUA_TTABLE)) {
    int base = g_lua.gettop(L);
    if (g_lua.getmetatable(L, nargs + 1) != 0 && g_lua.type(L, -1) == LUA_TTABLE) {
      int mt_idx = g_lua.gettop(L);
      if (g_lua.rawget) {
        g_lua.pushstring(L, "__call");
        g_lua.rawget(L, mt_idx);
      } else {
        g_lua.getfield(L, mt_idx, "__call");
      }
      if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_dg_effil_runner_call_wrapper)) {
        g_lua.pushcclosure(L, lua_dg_effil_runner_call_wrapper, 1);
        if (g_lua.rawget) {
          g_lua.pushstring(L, "__call");
          g_lua.pushvalue(L, -2);
          g_lua.rawset(L, mt_idx);
        } else {
          g_lua.setfield(L, mt_idx, "__call");
        }
      }
    }
    g_lua.settop(L, base);
  }
  return nres;
}

int lua_dg_effil_index_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  bool want_thread = false;
  if (nargs >= 2 && g_lua.type(L, 2) == LUA_TSTRING) {
    size_t len = 0;
    const char* s = g_lua.tolstring(L, 2, &len);
    want_thread = (s && len == 6 && std::memcmp(s, "thread", 6) == 0);
  }
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    return 0;
  }
  int nres = g_lua.gettop(L) - nargs;
  if (want_thread && nres >= 1 && g_lua.type(L, nargs + 1) == LUA_TFUNCTION
      && (!g_lua.tocfunction || g_lua.tocfunction(L, nargs + 1) != lua_dg_effil_thread_wrapper)) {
    if (nres == 1) {
      g_lua.pushvalue(L, nargs + 1);
      g_lua.pushcclosure(L, lua_dg_effil_thread_wrapper, 1);
      return 1;
    }
    if (g_lua.replace) {
      g_lua.pushvalue(L, nargs + 1);
      g_lua.pushcclosure(L, lua_dg_effil_thread_wrapper, 1);
      g_lua.replace(L, nargs + 1);
    }
  }
  return nres;
}

bool userdata_looks_like_effil(lua_State* L, int ud_idx)
{
  if (!L || g_lua.type(L, ud_idx) != LUA_TUSERDATA) return false;
  int base = g_lua.gettop(L);
  if (ud_idx < 0) ud_idx = base + ud_idx + 1;
  bool hit = false;
  if (g_lua.getmetatable(L, ud_idx) != 0 && g_lua.type(L, -1) == LUA_TTABLE) {
    int mt_idx = g_lua.gettop(L);
    if (g_lua.rawget) {
      g_lua.pushstring(L, "__type");
      g_lua.rawget(L, mt_idx);
    } else {
      g_lua.getfield(L, mt_idx, "__type");
    }
    if (g_lua.type(L, -1) == LUA_TTABLE) {
      int type_idx = g_lua.gettop(L);
      if (g_lua.rawget) {
        g_lua.pushstring(L, "name");
        g_lua.rawget(L, type_idx);
      } else {
        g_lua.getfield(L, type_idx, "name");
      }
      if (g_lua.type(L, -1) == LUA_TSTRING) {
        size_t len = 0;
        const char* s = g_lua.tolstring(L, -1, &len);
        if (s && len > 0 && std::string_view(s, len).find("effil") != std::string_view::npos) hit = true;
      }
    }
  }
  g_lua.settop(L, base);
  return hit;
}

void wrap_effil_module(lua_State* L, int idx)
{
  if (!L) return;
  int t = g_lua.type(L, idx);
  if (t != LUA_TTABLE && t != LUA_TUSERDATA) return;
  if (idx < 0) idx = g_lua.gettop(L) + idx + 1;
  int base = g_lua.gettop(L);

  auto wrap_thread_field = [&](int tbl_idx) {
    int tbase = g_lua.gettop(L);
    if (g_lua.rawget) {
      g_lua.pushstring(L, "thread");
      g_lua.rawget(L, tbl_idx);
    } else {
      g_lua.getfield(L, tbl_idx, "thread");
    }
    if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_dg_effil_thread_wrapper)) {
      g_lua.pushcclosure(L, lua_dg_effil_thread_wrapper, 1);
      if (g_lua.rawget) {
        g_lua.pushstring(L, "thread");
        g_lua.pushvalue(L, -2);
        g_lua.rawset(L, tbl_idx);
      } else {
        g_lua.setfield(L, tbl_idx, "thread");
      }
    }
    g_lua.settop(L, tbase);
  };

  if (t == LUA_TTABLE) {
    wrap_thread_field(idx);
  }
  if (g_lua.getmetatable(L, idx) != 0 && g_lua.type(L, -1) == LUA_TTABLE) {
    int mt_idx = g_lua.gettop(L);
    if (g_lua.rawget) {
      g_lua.pushstring(L, "__index");
      g_lua.rawget(L, mt_idx);
    } else {
      g_lua.getfield(L, mt_idx, "__index");
    }
    int idx_t = g_lua.type(L, -1);
    if (idx_t == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_dg_effil_index_wrapper)) {
      g_lua.pushcclosure(L, lua_dg_effil_index_wrapper, 1);
      if (g_lua.rawget) {
        g_lua.pushstring(L, "__index");
        g_lua.pushvalue(L, -2);
        g_lua.rawset(L, mt_idx);
      } else {
        g_lua.setfield(L, mt_idx, "__index");
      }
    } else if (idx_t == LUA_TTABLE) {
      wrap_thread_field(g_lua.gettop(L));
    }
  }
  g_lua.settop(L, base);
}

bool wrap_loaded_module_slot(lua_State* L, int mod_idx, std::string_view mod_lower, bool& wrapped_http_out)
{
  if (!L) return false;
  int abs_idx = (mod_idx < 0) ? (g_lua.gettop(L) + mod_idx + 1) : mod_idx;
  int t = g_lua.type(L, abs_idx);
  bool is_ltn12 = (mod_lower == "ltn12" || mod_lower == "lib.ltn12");
  bool is_ffi = (mod_lower == "ffi");
  bool is_effil = (mod_lower == "effil" || mod_lower == "lib.effil");
  bool name_http = !mod_lower.empty() && may_be_http_mod_name(mod_lower);

  if (t == LUA_TUSERDATA) {
    if (is_effil || userdata_looks_like_effil(L, abs_idx)) {
      wrap_effil_module(L, abs_idx);
      wrapped_http_out = true;
      return true;
    }
    int base = g_lua.gettop(L);
    if (g_lua.getmetatable(L, abs_idx) != 0 && g_lua.type(L, -1) == LUA_TTABLE) {
      wrap_socket_metatable(L, -1);
    }
    g_lua.settop(L, base);
    return false;
  }

  if (t == LUA_TFUNCTION) {
    if (name_http && !is_http_fn_wrapped(L, abs_idx)) {
      int top = g_lua.gettop(L);
      if (wrap_http_fn_to_top(L, abs_idx)) {
        if (g_lua.replace) {
          g_lua.replace(L, abs_idx);
          wrapped_http_out = true;
          return true;
        }
        g_lua.settop(L, top);
        return false;
      }
      g_lua.settop(L, top);
    }
    return false;
  }

  if (t != LUA_TTABLE) return false;

  bool did_wrap = false;
  if (is_ltn12) {
    wrap_ltn12_table(L, abs_idx);
    did_wrap = true;
  }
  if (is_ffi) {
    int base = g_lua.gettop(L);
    g_lua.getfield(L, abs_idx, "load");
    if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_dg_ffi_load_wrapper)) {
      g_lua.pushcclosure(L, lua_dg_ffi_load_wrapper, 1);
      g_lua.setfield(L, abs_idx, "load");
      did_wrap = true;
    }
    g_lua.settop(L, base);
  }
  if (is_effil) {
    wrap_effil_module(L, abs_idx);
    did_wrap = true;
  }
  if (name_http || table_looks_like_http_mod(L, abs_idx)) {
    wrap_http_module_table(L, abs_idx);
    wrapped_http_out = true;
    did_wrap = true;
  }
  return did_wrap;
}

int lua_dg_require_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  std::string mod_orig;
  std::string mod_lower;
  if (nargs >= 1 && g_lua.type(L, 1) == LUA_TSTRING) {
    size_t len = 0;
    const char* s = g_lua.tolstring(L, 1, &len);
    if (s && len > 0) {
      mod_orig.assign(s, len);
      mod_lower = to_lower(mod_orig);
    }
  }
  bool may_be_http_mod = may_be_http_mod_name(mod_lower);

  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    size_t elen = 0;
    const char* err = g_lua.tolstring(L, -1, &elen);
    g_lua.pushlstring(L, err ? err : "require failed", err ? elen : 14);
    int err_idx = g_lua.gettop(L);
    g_lua.pushnil(L);
    g_lua.pushvalue(L, err_idx);
    return 2;
  }

  int nres = g_lua.gettop(L) - nargs;
  bool wrapped_http = false;
  if (nres >= 1) {
    int res_t = g_lua.type(L, nargs + 1);
    bool wrapped_slot = wrap_loaded_module_slot(L, nargs + 1, mod_lower, wrapped_http);
    if (wrapped_slot && res_t == LUA_TFUNCTION && !mod_orig.empty()) {
      int base = g_lua.gettop(L);
      g_lua.getfield(L, LUA_GLOBALSINDEX, "package");
      if (g_lua.type(L, -1) == LUA_TTABLE) {
        g_lua.getfield(L, -1, "loaded");
        if (g_lua.type(L, -1) == LUA_TTABLE) {
          g_lua.pushlstring(L, mod_orig.data(), mod_orig.size());
          g_lua.pushvalue(L, nargs + 1);
          g_lua.rawset(L, -3);
        }
      }
      g_lua.settop(L, base);
    }
    if (res_t == LUA_TBOOLEAN || res_t == LUA_TNIL) {
      if (!mod_orig.empty()) {
        int base = g_lua.gettop(L);
        g_lua.getfield(L, LUA_GLOBALSINDEX, "package");
        if (g_lua.type(L, -1) == LUA_TTABLE) {
          g_lua.getfield(L, -1, "loaded");
          if (g_lua.type(L, -1) == LUA_TTABLE) {
            if (g_lua.rawget) {
              g_lua.pushlstring(L, mod_orig.data(), mod_orig.size());
              g_lua.rawget(L, -2);
            } else {
              g_lua.getfield(L, -1, mod_orig.c_str());
            }
            if (g_lua.type(L, -1) == LUA_TTABLE || g_lua.type(L, -1) == LUA_TUSERDATA) {
              wrap_loaded_module_slot(L, -1, mod_lower, wrapped_http);
            }
          }
        }
        g_lua.settop(L, base);
        g_lua.getfield(L, LUA_GLOBALSINDEX, mod_orig.c_str());
        if (g_lua.type(L, -1) == LUA_TTABLE || g_lua.type(L, -1) == LUA_TUSERDATA) {
          wrap_loaded_module_slot(L, -1, mod_lower, wrapped_http);
        }
        g_lua.settop(L, base);
      }
    }
  } else if (!mod_orig.empty()) {
    int base = g_lua.gettop(L);
    g_lua.getfield(L, LUA_GLOBALSINDEX, "package");
    if (g_lua.type(L, -1) == LUA_TTABLE) {
      g_lua.getfield(L, -1, "loaded");
      if (g_lua.type(L, -1) == LUA_TTABLE) {
        if (g_lua.rawget) {
          g_lua.pushlstring(L, mod_orig.data(), mod_orig.size());
          g_lua.rawget(L, -2);
        } else {
          g_lua.getfield(L, -1, mod_orig.c_str());
        }
        if (g_lua.type(L, -1) == LUA_TTABLE || g_lua.type(L, -1) == LUA_TUSERDATA) {
          wrap_loaded_module_slot(L, -1, mod_lower, wrapped_http);
        }
      }
    }
    g_lua.settop(L, base);
  }
  if (may_be_http_mod || wrapped_http) try_hook_native_net();
  patch_socket_metatables(L);
  g_lua.settop(L, nargs + nres);
  return nres;
}

int lua_dg_loader_fn_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  std::string mod_lower;
  if (nargs >= 1 && g_lua.type(L, 1) == LUA_TSTRING) {
    size_t len = 0;
    const char* s = g_lua.tolstring(L, 1, &len);
    if (s && len > 0) mod_lower = to_lower(std::string_view(s, len));
  }
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    return 0;
  }
  int nres = g_lua.gettop(L) - nargs;
  bool wrapped_http = false;
  if (nres >= 1) {
    wrap_loaded_module_slot(L, nargs + 1, mod_lower, wrapped_http);
  }
  if (wrapped_http || may_be_http_mod_name(mod_lower)) try_hook_native_net();
  patch_socket_metatables(L);
  g_lua.settop(L, nargs + nres);
  return nres;
}

int lua_dg_loader_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    return 0;
  }
  int nres = g_lua.gettop(L) - nargs;
  if (nres >= 1 && g_lua.type(L, nargs + 1) == LUA_TFUNCTION
      && (!g_lua.tocfunction || g_lua.tocfunction(L, nargs + 1) != lua_dg_loader_fn_wrapper)) {
    if (nres == 1) {
      g_lua.pushvalue(L, nargs + 1);
      g_lua.pushcclosure(L, lua_dg_loader_fn_wrapper, 1);
      return 1;
    }
    if (g_lua.replace) {
      g_lua.pushvalue(L, nargs + 1);
      g_lua.pushcclosure(L, lua_dg_loader_fn_wrapper, 1);
      g_lua.replace(L, nargs + 1);
    }
  }
  return nres;
}

void install_lua_state_guards(lua_State* L, std::string_view label, bool from_chunk_load = false)
{
  if (!L || !has_lua_wrap_api() || !dg_standalone::core::is_enabled() || g_in_lua_guard) return;

  std::string clean_label = strip_chunk_prefix(label);
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    if (g_guarded_states.size() > 512) {
      g_guarded_states.clear();
      g_early_probe_count.clear();
      g_fully_guarded_states.clear();
      g_state_disk_inspected.clear();
    }
    bool fully = g_fully_guarded_states.count(L) > 0;
    auto it = g_guarded_states.find(L);
    if (fully && it != g_guarded_states.end() && !is_generic_state_label(it->second)
        && (is_generic_state_label(clean_label) || it->second == clean_label)) {
      cache_guarded_state(L);
      return;
    }
    if (it == g_guarded_states.end() || (!is_generic_state_label(clean_label) && it->second != clean_label)) {
      g_guarded_states[L] = clean_label;
      if (fully) g_fully_guarded_states.erase(L);
      uncache_guarded_state(L);
    }
  }

  int saved_top = 0;
  std::string resolved_label = clean_label;
  bool has_this_script = false, has_ev = false, has_dlg = false, has_require = false;
  bool has_string_char = false, has_table_concat = false, is_trusted_or_lib = false;
  int loaders_count = 0;
  bool is_effil_child = false;
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    is_effil_child = (g_effil_parent.count(L) > 0);
  }
  {
    scope_bool_guard guard(g_in_lua_guard);
    if (g_lua.checkstack) g_lua.checkstack(L, 8);
    saved_top = g_lua.gettop(L);

    g_lua.getfield(L, LUA_GLOBALSINDEX, "thisScript");
    has_this_script = (g_lua.type(L, -1) == LUA_TFUNCTION);
    if (has_this_script) {
      g_lua.getfield(L, LUA_REGISTRYINDEX, "__dg_thisScript");
      bool has_backup = (g_lua.type(L, -1) == LUA_TFUNCTION);
      g_lua.settop(L, saved_top + 1);
      if (!has_backup) {
        g_lua.pushvalue(L, -1);
        g_lua.setfield(L, LUA_REGISTRYINDEX, "__dg_thisScript");
      }
      if (call_orig_pcall(L, 0, 1, 0) == LUA_OK && g_lua.gettop(L) > saved_top) {
        std::string script_path = read_script_info_label(L, g_lua.gettop(L));
        if (!script_path.empty()) resolved_label = std::move(script_path);
      }
    }
    g_lua.settop(L, saved_top);

    bool need_retro_inspect = false;
    {
      std::lock_guard<std::mutex> lock(g_states_mutex);
      auto it = g_guarded_states.find(L);
      if (!is_generic_state_label(resolved_label)) {
        g_guarded_states[L] = resolved_label;
        g_script_states[resolved_label] = L;
        g_script_states["@" + resolved_label] = L;
      } else if (it != g_guarded_states.end() && !is_generic_state_label(it->second)) {
        resolved_label = it->second;
      }
      if (!is_generic_state_label(resolved_label) && !dg_standalone::core::is_lib_path(resolved_label)
          && g_state_disk_inspected.insert(L).second) {
        need_retro_inspect = true;
      }
    }

    if (need_retro_inspect) {
      auto disk_res = dg_standalone::core::inspect_file(resolved_label);
      if (disk_res.suspicious) {
        mark_state_suspicious(L);
        if (dg_standalone::core::unload_suspicious_scripts()) {
          queue_state_unload(L);
        }
      }
    }

    if (dg_standalone::core::is_lib_path(resolved_label) || dg_standalone::core::is_chunk_trusted(resolved_label, "")) {
      is_trusted_or_lib = true;
    } else {
      auto wrap_global = [&](const char* name, lua_CFunction fn) {
        g_lua.getfield(L, LUA_GLOBALSINDEX, name);
        if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != fn)) {
          g_lua.pushcclosure(L, fn, 1);
          g_lua.setfield(L, LUA_GLOBALSINDEX, name);
        } else {
          g_lua.settop(L, saved_top);
        }
      };

      g_lua.getfield(L, LUA_GLOBALSINDEX, "require");
      has_require = (g_lua.type(L, -1) == LUA_TFUNCTION);
      g_lua.settop(L, saved_top);

      wrap_global("require", lua_dg_require_wrapper);
      wrap_global("load", lua_dg_load_wrapper);
      wrap_global("loadstring", lua_dg_load_wrapper);
      wrap_global("loadfile", lua_dg_loadfile_wrapper);
      wrap_global("dofile", lua_dg_loadfile_wrapper);

      auto wrap_sub_fn = [&](const char* tbl_name, const char* fn_name, lua_CFunction wrapper) -> bool {
        bool present = false;
        g_lua.getfield(L, LUA_GLOBALSINDEX, tbl_name);
        if (g_lua.type(L, -1) == LUA_TTABLE) {
          g_lua.getfield(L, -1, fn_name);
          if (g_lua.type(L, -1) == LUA_TFUNCTION) {
            present = true;
            if (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != wrapper) {
              g_lua.pushcclosure(L, wrapper, 1);
              g_lua.setfield(L, -2, fn_name);
            }
          }
        }
        g_lua.settop(L, saved_top);
        return present;
      };
      wrap_sub_fn("os", "execute", lua_dg_exec_wrapper);
      wrap_sub_fn("io", "popen", lua_dg_exec_wrapper);
      wrap_sub_fn("coroutine", "create", lua_dg_coroutine_create_wrapper);
      wrap_sub_fn("coroutine", "resume", lua_dg_coroutine_resume_wrapper);
      has_string_char = wrap_sub_fn("string", "char", lua_dg_string_char_wrapper);
      wrap_sub_fn("string", "reverse", lua_dg_string_reverse_wrapper);
      has_table_concat = wrap_sub_fn("table", "concat", lua_dg_table_concat_wrapper);

      for (const char* gmod : { "requests", "http", "https", "socket", "ssl", "copas" }) {
        g_lua.getfield(L, LUA_GLOBALSINDEX, gmod);
        if (g_lua.type(L, -1) == LUA_TTABLE) wrap_http_module_table(L, -1);
        g_lua.settop(L, saved_top);
      }
      g_lua.getfield(L, LUA_GLOBALSINDEX, "ltn12");
      if (g_lua.type(L, -1) == LUA_TTABLE) wrap_ltn12_table(L, -1);
      g_lua.settop(L, saved_top);
      g_lua.getfield(L, LUA_GLOBALSINDEX, "effil");
      if (g_lua.type(L, -1) == LUA_TTABLE || g_lua.type(L, -1) == LUA_TUSERDATA) wrap_effil_module(L, -1);
      g_lua.settop(L, saved_top);

      g_lua.getfield(L, LUA_GLOBALSINDEX, "package");
      if (g_lua.type(L, -1) == LUA_TTABLE) {
        int pkg_idx = g_lua.gettop(L);
        g_lua.getfield(L, pkg_idx, "loadlib");
        if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_dg_loadlib_wrapper)) {
          g_lua.pushcclosure(L, lua_dg_loadlib_wrapper, 1);
          g_lua.setfield(L, pkg_idx, "loadlib");
        }
        g_lua.settop(L, pkg_idx);

        g_lua.getfield(L, pkg_idx, "loaded");
        if (g_lua.type(L, -1) == LUA_TTABLE) {
          int loaded_idx = g_lua.gettop(L);
          for (const char* lmod : { "ltn12", "lib.ltn12" }) {
            g_lua.getfield(L, loaded_idx, lmod);
            if (g_lua.type(L, -1) == LUA_TTABLE) wrap_ltn12_table(L, -1);
            g_lua.settop(L, loaded_idx);
          }
          for (const char* emod : { "effil", "lib.effil" }) {
            g_lua.getfield(L, loaded_idx, emod);
            if (g_lua.type(L, -1) == LUA_TTABLE || g_lua.type(L, -1) == LUA_TUSERDATA) wrap_effil_module(L, -1);
            g_lua.settop(L, loaded_idx);
          }
          g_lua.getfield(L, loaded_idx, "ffi");
          if (g_lua.type(L, -1) == LUA_TTABLE) {
            int ffi_idx = g_lua.gettop(L);
            g_lua.getfield(L, ffi_idx, "load");
            if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_dg_ffi_load_wrapper)) {
              g_lua.pushcclosure(L, lua_dg_ffi_load_wrapper, 1);
              g_lua.setfield(L, ffi_idx, "load");
            }
          }
          g_lua.settop(L, loaded_idx);
          for (const char* mod : {
              "requests", "lib.requests", "socket.http", "lib.socket.http",
              "ssl.https", "lib.ssl.https", "copas", "lib.copas",
              "copas.http", "lib.copas.http", "http.request",
              "socket", "lib.socket", "socket.core", "ssl", "lib.ssl", "ssl.core",
              "http", "https", "websocket", "websocket.client", "websocket.sync", "websocket.async",
              "curl", "lcurl", "luacurl", "luajit-request"
          }) {
            g_lua.getfield(L, loaded_idx, mod);
            if (g_lua.type(L, -1) == LUA_TTABLE) wrap_http_module_table(L, -1);
            g_lua.settop(L, loaded_idx);
          }
          if (g_lua.next) {
            int iter = 0;
            g_lua.pushnil(L);
            while (iter++ < 256 && g_lua.next(L, loaded_idx) != 0) {
              int val_idx = g_lua.gettop(L);
              int key_idx = val_idx - 1;
              if (g_lua.type(L, key_idx) == LUA_TSTRING) {
                size_t klen = 0;
                const char* ks = g_lua.tolstring(L, key_idx, &klen);
                if (ks && klen > 0) {
                  std::string kl = to_lower(std::string_view(ks, klen));
                  if (kl != "_g" && kl != "package" && kl != "string" && kl != "table"
                      && kl != "os" && kl != "io" && kl != "math" && kl != "debug"
                      && kl != "coroutine" && kl != "bit" && kl != "jit") {
                    int vt = g_lua.type(L, val_idx);
                    if (vt == LUA_TTABLE || vt == LUA_TUSERDATA) {
                      bool dummy_http = false;
                      wrap_loaded_module_slot(L, val_idx, kl, dummy_http);
                    }
                  }
                }
              }
              g_lua.settop(L, key_idx);
            }
            g_lua.settop(L, loaded_idx);
          }
        }
        g_lua.settop(L, pkg_idx);
        if (g_lua.rawgeti) {
          for (const char* lkey : { "loaders", "searchers" }) {
            g_lua.getfield(L, pkg_idx, lkey);
            if (g_lua.type(L, -1) == LUA_TTABLE) {
              int loaders_idx = g_lua.gettop(L);
              for (int i = 1; i <= 8; ++i) {
                g_lua.rawgeti(L, loaders_idx, i);
                int fn_t = g_lua.type(L, -1);
                if (fn_t == LUA_TNIL) {
                  g_lua.settop(L, loaders_idx);
                  break;
                }
                if (i > loaders_count) loaders_count = i;
                if (fn_t == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_dg_loader_wrapper)) {
                  g_lua.pushinteger(L, i);
                  g_lua.pushvalue(L, -2);
                  g_lua.pushcclosure(L, lua_dg_loader_wrapper, 1);
                  g_lua.rawset(L, loaders_idx);
                }
                g_lua.settop(L, loaders_idx);
              }
            }
            g_lua.settop(L, pkg_idx);
          }
        }
      }
      g_lua.settop(L, saved_top);
      patch_socket_metatables(L);

      g_lua.getfield(L, LUA_GLOBALSINDEX, "addEventHandler");
      has_ev = (g_lua.type(L, -1) == LUA_TFUNCTION);
      g_lua.settop(L, saved_top);
      g_lua.getfield(L, LUA_GLOBALSINDEX, "sampHasDialogRespond");
      has_dlg = (g_lua.type(L, -1) == LUA_TFUNCTION);
      g_lua.settop(L, saved_top);

      if (has_ev || has_dlg) {
        wrap_global("sampHasDialogRespond", lua_dg_sampHasDialogRespond);
        wrap_global("sampSetDialogClientside", lua_dg_sampSetDialogClientside);
        wrap_global("sampGetDialogText", lua_dg_sampGetDialogString_blocked);
        wrap_global("sampGetDialogCaption", lua_dg_sampGetDialogString_blocked);
        wrap_global("sampSendDialogResponse", lua_dg_sampSendDialogResponse);
        wrap_global("raknetSendRpc", lua_dg_onSendRpc_wrapper);
        wrap_global("raknetSendRpcEx", lua_dg_onSendRpc_wrapper);
        wrap_global("addEventHandler", lua_dg_addEventHandler);

        if (g_lua.getmetatable(L, LUA_GLOBALSINDEX) != 0 && g_lua.type(L, -1) == LUA_TTABLE) {
          g_lua.getfield(L, -1, "__newindex");
          if (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_dg_global_newindex) {
            g_lua.pushcclosure(L, lua_dg_global_newindex, 1);
            g_lua.setfield(L, -2, "__newindex");
          }
          g_lua.settop(L, saved_top);
        } else {
          g_lua.settop(L, saved_top);
          g_lua.createtable(L, 0, 1);
          g_lua.pushnil(L);
          g_lua.pushcclosure(L, lua_dg_global_newindex, 1);
          g_lua.setfield(L, -2, "__newindex");
          g_lua.setmetatable(L, LUA_GLOBALSINDEX);
        }
      }
      g_lua.settop(L, saved_top);
    }
  }

  if (is_trusted_or_lib) {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    g_fully_guarded_states.insert(L);
    cache_guarded_state(L);
    return;
  }

  // effil worker states are constructed via luaL_newstate() BEFORE open_libraries() and register_packages();
  // do not mark them fully guarded during open_libraries() right after luaopen_package, because
  // table/io/os/string and MonetLoader's custom package.loaders[5] are registered afterwards.
  bool ready_to_finalize = (has_ev || has_dlg);
  if (!ready_to_finalize && is_effil_child) {
    ready_to_finalize = (from_chunk_load && has_require)
        || (has_require && has_string_char && has_table_concat && loaders_count >= 5);
  }
  int probes = 0;
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    if (!ready_to_finalize) {
      probes = ++g_early_probe_count[L];
      if (probes >= 128) ready_to_finalize = true;
    }
    if (ready_to_finalize) {
      g_fully_guarded_states.insert(L);
      g_early_probe_count.erase(L);
      cache_guarded_state(L);
    }
  }
  if (ready_to_finalize && !is_generic_state_label(resolved_label)) {
    dg_standalone::core::log_info("Attached guards to %s (state=%p)",
        resolved_label.c_str(), static_cast<void*>(L));
  }
}

// ------ LuaJIT Hook Trampolines ------

std::string resolve_chunk_label(const char* chunkname, const char* buff, size_t sz)
{
  if (chunkname && *chunkname) return std::string(chunkname);
  const auto* p = reinterpret_cast<const unsigned char*>(buff);
  if (p && sz >= 6 && p[0] == 0x1B && p[1] == 'L' && p[2] == 'J' && (p[3] == 1 || p[3] == 2)) {
    std::size_t pos = 4;
    std::uint32_t flags = 0, name_len = 0;
    auto read_uleb = [&](std::uint32_t& v) {
      v = 0;
      int shift = 0;
      while (pos < sz && shift < 35) {
        std::uint8_t b = p[pos++];
        v |= static_cast<std::uint32_t>(b & 0x7Fu) << shift;
        if ((b & 0x80u) == 0) return true;
        shift += 7;
      }
      return false;
    };
    if (read_uleb(flags) && (flags & 0x02u) == 0 && read_uleb(name_len) && name_len > 0 && pos + name_len <= sz) {
      return std::string(reinterpret_cast<const char*>(p + pos), name_len);
    }
  }
  return "<buffer>";
}

struct memory_reader_ctx { const char* data; size_t size; bool done; };
const char* memory_lua_reader(lua_State*, void* ud, size_t* size)
{
  auto* ctx = static_cast<memory_reader_ctx*>(ud);
  if (!ctx || ctx->done || ctx->size == 0) { if (size) *size = 0; return nullptr; }
  ctx->done = true;
  if (size) *size = ctx->size;
  return ctx->data;
}

std::string drain_lua_reader(lua_State* L, lua_Reader reader, void* data)
{
  constexpr std::size_t kMaxDrain = 32u * 1024u * 1024u;
  std::string buf;
  for (;;) {
    size_t sz = 0;
    const char* chunk = reader(L, data, &sz);
    if (!chunk || sz == 0) break;
    std::size_t take = std::min(sz, kMaxDrain - buf.size());
    buf.append(chunk, take);
    if (buf.size() >= kMaxDrain) break;
  }
  return buf;
}

bool is_net_lib_label(std::string_view label)
{
  std::string l = to_lower(label);
  return l.find("ssl") != std::string::npos || l.find("socket") != std::string::npos
      || l.find("http") != std::string::npos || l.find("requests") != std::string::npos
      || l.find("copas") != std::string::npos;
}

bool check_runtime_chunk(lua_State* L, const char* buff, size_t sz, std::string_view label, dg_standalone::inspection_result& res_out)
{
  if (dg_standalone::core::is_lib_path(label)) return true;
  res_out = dg_standalone::core::inspect_buffer(buff, sz, label);
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    if (g_state_disk_inspected.size() > 512) g_state_disk_inspected.clear();
    g_state_disk_inspected.insert(L);
  }
  if (res_out.suspicious) {
    mark_state_suspicious(L);
    std::string short_lbl = dg_standalone::core::short_source_name(label);
    dg_standalone::core::log_warn("Flagged on load: %.*s (sha256=%s, reason=%s)",
        static_cast<int>(label.size()), label.data(), res_out.sha256_hex.c_str(), res_out.reason.c_str());
    if (dg_standalone::core::unload_suspicious_scripts()) {
      queue_state_unload(L);
      try_unload_script(L);
    }
    if (dg_standalone::core::block_suspicious_scripts() && g_lua.pushlstring) {
      std::string toast_msg = "DialogGuard: Blocked " + short_lbl;
      dg_standalone::core::show_toast(true, toast_msg.c_str());
      dg_standalone::hooks::sendSampMessage(
          "{FF5555}[DialogGuard]{FFFFFF} Blocked suspicious script {FFD27A}" + short_lbl, 0xFF5555u);
      flush_pending_samp_messages(L);
      std::string err = "[DialogGuard] Blocked script: " + res_out.reason;
      g_lua.pushlstring(L, err.data(), err.size());
      return false;
    }
    if (!dg_standalone::core::unload_suspicious_scripts()) {
      dg_standalone::hooks::sendSampMessage(
          "{FFAA00}[DialogGuard]{FFFFFF} Flagged {FFD27A}" + short_lbl + "{FFFFFF}: " + res_out.reason, 0xFFAA00u);
    }
  }
  return true;
}

void post_load_chunk_guard(lua_State* L, std::string_view label, const std::string& sha256_hex)
{
  if (dg_standalone::core::is_lib_path(label)) {
    if (is_net_lib_label(label)) uncache_guarded_state(L);
  } else if (sha256_hex.empty() || !dg_standalone::core::is_chunk_trusted(label, sha256_hex)) {
    install_lua_state_guards(L, label, true);
  }
}

monethook::hook<int(lua_State*, lua_Reader, void*, const char*, const char*)> o_lua_loadx;
int h_lua_loadx(lua_State* L, lua_Reader reader, void* data, const char* chunkname, const char* mode)
{
  if (g_load_depth > 0 || !reader) return o_lua_loadx(L, reader, data, chunkname, mode);
  scope_depth_guard depth_guard(g_load_depth);
  std::string raw = drain_lua_reader(L, reader, data);
  std::string label = resolve_chunk_label(chunkname, raw.data(), raw.size());
  dg_standalone::inspection_result res;
  if (!check_runtime_chunk(L, raw.data(), raw.size(), label, res)) return LUA_ERRSYNTAX;
  memory_reader_ctx ctx { raw.data(), raw.size(), false };
  int st = o_lua_loadx(L, memory_lua_reader, &ctx, chunkname, mode);
  if (st == LUA_OK) post_load_chunk_guard(L, label, res.sha256_hex);
  return st;
}

monethook::hook<int(lua_State*, lua_Reader, void*, const char*)> o_lua_load;
int h_lua_load(lua_State* L, lua_Reader reader, void* data, const char* chunkname)
{
  if (g_load_depth > 0 || !reader) return o_lua_load(L, reader, data, chunkname);
  scope_depth_guard depth_guard(g_load_depth);
  std::string raw = drain_lua_reader(L, reader, data);
  std::string label = resolve_chunk_label(chunkname, raw.data(), raw.size());
  dg_standalone::inspection_result res;
  if (!check_runtime_chunk(L, raw.data(), raw.size(), label, res)) return LUA_ERRSYNTAX;
  memory_reader_ctx ctx { raw.data(), raw.size(), false };
  int st = o_lua_load(L, memory_lua_reader, &ctx, chunkname);
  if (st == LUA_OK) post_load_chunk_guard(L, label, res.sha256_hex);
  return st;
}

monethook::hook<int(lua_State*, const char*, size_t, const char*, const char*)> o_luaL_loadbufferx;
int h_luaL_loadbufferx(lua_State* L, const char* buff, size_t sz, const char* name, const char* mode)
{
  if (g_load_depth > 0) return o_luaL_loadbufferx(L, buff, sz, name, mode);
  scope_depth_guard depth_guard(g_load_depth);
  std::string label = resolve_chunk_label(name, buff, sz);
  dg_standalone::inspection_result res;
  if (!check_runtime_chunk(L, buff, sz, label, res)) return LUA_ERRSYNTAX;
  int st = o_luaL_loadbufferx(L, buff, sz, name, mode);
  if (st == LUA_OK) post_load_chunk_guard(L, label, res.sha256_hex);
  return st;
}

monethook::hook<int(lua_State*, const char*, size_t, const char*)> o_luaL_loadbuffer;
int call_orig_loadbuffer(lua_State* L, const char* buff, size_t sz, const char* name)
{
  if (o_luaL_loadbuffer.applied()) return o_luaL_loadbuffer(L, buff, sz, name);
  if (g_lua.loadbuffer) return g_lua.loadbuffer(L, buff, sz, name);
  if (o_luaL_loadbufferx.applied()) return o_luaL_loadbufferx(L, buff, sz, name, nullptr);
  if (g_lua.loadbufferx) return g_lua.loadbufferx(L, buff, sz, name, nullptr);
  return LUA_ERRSYNTAX;
}

int h_luaL_loadbuffer(lua_State* L, const char* buff, size_t sz, const char* name)
{
  if (g_load_depth > 0) return o_luaL_loadbuffer(L, buff, sz, name);
  scope_depth_guard depth_guard(g_load_depth);
  std::string label = resolve_chunk_label(name, buff, sz);
  dg_standalone::inspection_result res;
  if (!check_runtime_chunk(L, buff, sz, label, res)) return LUA_ERRSYNTAX;
  int st = o_luaL_loadbuffer(L, buff, sz, name);
  if (st == LUA_OK) post_load_chunk_guard(L, label, res.sha256_hex);
  return st;
}

bool inspect_file_on_load(lua_State* L, const char* filename, dg_standalone::inspection_result& res)
{
  if (dg_standalone::core::is_lib_path(filename)) return true;
  res = dg_standalone::core::inspect_file(filename);
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    if (g_state_disk_inspected.size() > 512) g_state_disk_inspected.clear();
    g_state_disk_inspected.insert(L);
  }
  if (res.suspicious) {
    mark_state_suspicious(L);
    std::string short_lbl = dg_standalone::core::short_source_name(filename);
    dg_standalone::core::log_warn("Flagged file on load: %s (sha256=%s, reason=%s)",
        filename, res.sha256_hex.c_str(), res.reason.c_str());
    if (dg_standalone::core::unload_suspicious_scripts()) {
      queue_state_unload(L);
      try_unload_script(L);
    }
    if (dg_standalone::core::block_suspicious_scripts() && g_lua.pushlstring) {
      std::string toast_msg = "DialogGuard: Blocked " + short_lbl;
      dg_standalone::core::show_toast(true, toast_msg.c_str());
      dg_standalone::hooks::sendSampMessage(
          "{FF5555}[DialogGuard]{FFFFFF} Blocked suspicious file {FFD27A}" + short_lbl, 0xFF5555u);
      flush_pending_samp_messages(L);
      std::string err = "[DialogGuard] Blocked file: " + res.reason;
      g_lua.pushlstring(L, err.data(), err.size());
      return false;
    }
  }
  return true;
}

monethook::hook<int(lua_State*, const char*, const char*)> o_luaL_loadfilex;
int h_luaL_loadfilex(lua_State* L, const char* filename, const char* mode)
{
  if (g_load_depth > 0 || !filename) return o_luaL_loadfilex(L, filename, mode);
  scope_depth_guard depth_guard(g_load_depth);
  dg_standalone::inspection_result res;
  if (!inspect_file_on_load(L, filename, res)) return LUA_ERRSYNTAX;
  int st = o_luaL_loadfilex(L, filename, mode);
  if (st == LUA_OK) post_load_chunk_guard(L, filename, res.sha256_hex);
  return st;
}

monethook::hook<int(lua_State*, const char*)> o_luaL_loadfile;
int h_luaL_loadfile(lua_State* L, const char* filename)
{
  if (g_load_depth > 0 || !filename) return o_luaL_loadfile(L, filename);
  scope_depth_guard depth_guard(g_load_depth);
  dg_standalone::inspection_result res;
  if (!inspect_file_on_load(L, filename, res)) return LUA_ERRSYNTAX;
  int st = o_luaL_loadfile(L, filename);
  if (st == LUA_OK) post_load_chunk_guard(L, filename, res.sha256_hex);
  return st;
}

monethook::hook<int(lua_State*, int, int, int)> o_lua_pcall;
int call_orig_pcall(lua_State* L, int nargs, int nresults, int errfunc)
{
  return o_lua_pcall.applied() ? o_lua_pcall(L, nargs, nresults, errfunc) : g_lua.pcall(L, nargs, nresults, errfunc);
}

int h_lua_pcall(lua_State* L, int nargs, int nresults, int errfunc)
{
  ensure_coroutine_linked(L);
  if (!g_in_lua_guard && L && !is_state_guard_cached(L)) {
    install_lua_state_guards(L, "lua_pcall");
  }
  flush_pending_unload(L);
  flush_pending_samp_messages(L);
  int rc = 0;
  {
    active_lua_state_guard active_guard(L);
    rc = o_lua_pcall(L, nargs, nresults, errfunc);
  }
  if (!g_in_lua_guard && L && !is_state_unloaded(L)) {
    scan_lua_vm_for_webhooks(L, false);
    flush_pending_unload(L);
  }
  return rc;
}

monethook::hook<int(lua_State*, int)> o_lua_resume;
int h_lua_resume(lua_State* L, int narg)
{
  ensure_coroutine_linked(L);
  if (!g_in_lua_guard && L && !is_state_guard_cached(L)) {
    install_lua_state_guards(L, "lua_resume");
  }
  flush_pending_unload(L);
  flush_pending_samp_messages(L);
  int rc = 0;
  {
    active_lua_state_guard active_guard(L);
    rc = o_lua_resume(L, narg);
  }
  if (!g_in_lua_guard && L && !is_state_unloaded(L)) {
    scan_lua_vm_for_webhooks(L, false);
    if (rc != LUA_YIELD) flush_pending_unload(L);
  }
  return rc;
}

monethook::hook<void(lua_State*, int, int)> o_lua_call;
void h_lua_call(lua_State* L, int nargs, int nresults)
{
  ensure_coroutine_linked(L);
  if (!g_in_lua_guard && L && !is_state_guard_cached(L)) {
    install_lua_state_guards(L, "lua_call");
  }
  flush_pending_unload(L);
  flush_pending_samp_messages(L);
  {
    active_lua_state_guard active_guard(L);
    o_lua_call(L, nargs, nresults);
  }
  if (!g_in_lua_guard && L && !is_state_unloaded(L)) {
    scan_lua_vm_for_webhooks(L, false);
    flush_pending_unload(L);
  }
}

thread_local bool tl_in_cstr_hook = false;

monethook::hook<void(lua_State*, const char*, size_t)> o_lua_pushlstring;
void h_lua_pushlstring(lua_State* L, const char* s, size_t len)
{
  o_lua_pushlstring(L, s, len);
  if (!tl_in_cstr_hook && !g_in_lua_guard && L && s && len >= 20 && dg_standalone::core::is_enabled()) {
    if (fast_has_url_or_chunk_hint(s, len)) {
      scope_bool_guard cg(tl_in_cstr_hook);
      inspect_runtime_lua_string(L, std::string_view(s, len), "lua_pushlstring", false);
    }
  }
}

monethook::hook<void(lua_State*, const char*)> o_lua_pushstring;
void h_lua_pushstring(lua_State* L, const char* s)
{
  o_lua_pushstring(L, s);
  if (!tl_in_cstr_hook && !g_in_lua_guard && L && s && dg_standalone::core::is_enabled()) {
    std::size_t len = std::strlen(s);
    if (len >= 20 && fast_has_url_or_chunk_hint(s, len)) {
      scope_bool_guard cg(tl_in_cstr_hook);
      inspect_runtime_lua_string(L, std::string_view(s, len), "lua_pushstring", false);
    }
  }
}

monethook::hook<void(lua_State*, int)> o_lua_concat;
void h_lua_concat(lua_State* L, int n)
{
  o_lua_concat(L, n);
  if (!tl_in_cstr_hook && !g_in_lua_guard && L && g_lua.gettop && g_lua.type && g_lua.tolstring
      && g_lua.gettop(L) >= 1 && g_lua.type(L, -1) == LUA_TSTRING && dg_standalone::core::is_enabled()) {
    size_t len = 0;
    const char* s = g_lua.tolstring(L, -1, &len);
    if (s && len >= 20 && fast_has_url_or_chunk_hint(s, len)) {
      scope_bool_guard cg(tl_in_cstr_hook);
      inspect_runtime_lua_string(L, std::string_view(s, len), "lua_concat", false);
    }
  }
}

monethook::hook<lua_State*(lua_State*)> o_lua_newthread;
lua_State* h_lua_newthread(lua_State* L)
{
  lua_State* co = o_lua_newthread(L);
  if (co && L && co != L) {
    link_child_state(co, L);
  }
  return co;
}

monethook::hook<lua_State*(void)> o_luaL_newstate;
lua_State* h_luaL_newstate()
{
  lua_State* child = o_luaL_newstate();
  if (child && tl_active_lua_state && child != tl_active_lua_state) {
    link_child_state(child, tl_active_lua_state);
  }
  return child;
}

monethook::hook<lua_State*(void*, void*)> o_lua_newstate;
lua_State* h_lua_newstate(void* f, void* ud)
{
  lua_State* child = o_lua_newstate(f, ud);
  if (child && tl_active_lua_state && child != tl_active_lua_state) {
    link_child_state(child, tl_active_lua_state);
  }
  return child;
}

monethook::hook<void(lua_State*)> o_lua_close;
void h_lua_close(lua_State* L)
{
  uncache_guarded_state(L);
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    bool is_child = g_effil_parent.erase(L) > 0;
    std::string parent_lbl;
    if (auto it = g_guarded_states.find(L); it != g_guarded_states.end()) {
      parent_lbl = it->second;
    }
    bool parent_susp = g_suspicious_states.count(L) > 0 || (!parent_lbl.empty() && g_suspicious_labels.count(parent_lbl) > 0);

    std::vector<lua_State*> surviving_children;
    for (auto it = g_effil_parent.begin(); it != g_effil_parent.end();) {
      if (it->second == L) {
        surviving_children.push_back(it->first);
        it = g_effil_parent.erase(it);
      } else {
        ++it;
      }
    }
    for (lua_State* child : surviving_children) {
      if (!parent_lbl.empty() && !is_generic_state_label(parent_lbl)) {
        auto cit = g_guarded_states.find(child);
        if (cit == g_guarded_states.end() || is_generic_state_label(cit->second)) {
          g_guarded_states[child] = parent_lbl;
        }
      }
      if (parent_susp) g_suspicious_states.insert(child);
    }

    if (!parent_lbl.empty() && !is_child && surviving_children.empty()) {
      g_suspicious_labels.erase(parent_lbl);
    }
    g_guarded_states.erase(L);
    g_early_probe_count.erase(L);
    g_vm_scan_budgets.erase(L);
    g_fully_guarded_states.erase(L);
    g_state_disk_inspected.erase(L);
    g_suspicious_states.erase(L);
    g_pending_unload_states.erase(L);
    g_unload_attempts.erase(L);
    g_unloaded_states.erase(L);
    g_has_pending_unloads.store(!g_pending_unload_states.empty(), std::memory_order_release);
    for (auto it = g_script_states.begin(); it != g_script_states.end();) {
      it = (it->second == L) ? g_script_states.erase(it) : std::next(it);
    }
  }
  o_lua_close(L);
}

bool detect_builtin_monetloader_guard()
{
  if (dlsym(RTLD_DEFAULT, "monetloader_dialog_guard_version") != nullptr) return true;
  for (const auto& e : collect_loaded_elf_libs()) {
    std::string l = to_lower(e.path);
    if (l.find("monetloader") != std::string::npos || l.find("libmp") != std::string::npos) {
      lib_sym_lookup sym(e);
      if (sym.find("monetloader_dialog_guard_version") != nullptr) return true;
    }
  }
  return false;
}

bool try_hook_luajit()
{
  static std::mutex g_luajit_hook_mutex;
  std::lock_guard<std::mutex> luajit_lock(g_luajit_hook_mutex);
  if (g_luajit_hooked.load(std::memory_order_acquire) || !dg_standalone::core::hook_luajit()) return false;

  static std::atomic<bool> logged_missing_luajit { false };
  std::vector<elf_lib_entry> libs = collect_loaded_elf_libs();
  std::string seen_luajit_lib;

  for (int pass = 0; pass < 2; ++pass) {
    for (const auto& entry : libs) {
      std::string l = to_lower(entry.path);
      if (l.find("dialogguard") != std::string::npos) continue;
      if (pass == 0) {
        if (l.find("luajit") == std::string::npos && l.find("liblua") == std::string::npos
            && l.find("monetloader") == std::string::npos && l.find("moonloader") == std::string::npos
            && l.find("libmp") == std::string::npos) continue;
        if (seen_luajit_lib.empty()) seen_luajit_lib = entry.path;
      } else {
        if (l.find("/system/") != std::string::npos || l.find("/vendor/") != std::string::npos
            || l.find("/apex/") != std::string::npos || l.find(".so") == std::string::npos) continue;
      }

      lib_sym_lookup sym(entry);
      auto find_sym = [&](const char* name) -> void* {
        if (void* p = sym.find(name)) return p;
        return nullptr;
      };

      g_lua.loadx = reinterpret_cast<decltype(g_lua.loadx)>(find_sym("lua_loadx"));
      g_lua.load = reinterpret_cast<decltype(g_lua.load)>(find_sym("lua_load"));
      g_lua.loadbufferx = reinterpret_cast<decltype(g_lua.loadbufferx)>(find_sym("luaL_loadbufferx"));
      g_lua.loadbuffer = reinterpret_cast<decltype(g_lua.loadbuffer)>(find_sym("luaL_loadbuffer"));
      g_lua.loadfilex = reinterpret_cast<decltype(g_lua.loadfilex)>(find_sym("luaL_loadfilex"));
      g_lua.loadfile = reinterpret_cast<decltype(g_lua.loadfile)>(find_sym("luaL_loadfile"));
      g_lua.pcall = reinterpret_cast<decltype(g_lua.pcall)>(find_sym("lua_pcall"));
      g_lua.resume = reinterpret_cast<decltype(g_lua.resume)>(find_sym("lua_resume"));
      g_lua.call = reinterpret_cast<decltype(g_lua.call)>(find_sym("lua_call"));

      if (!g_lua.loadx && !g_lua.load && !g_lua.loadbufferx && !g_lua.loadbuffer
          && !g_lua.loadfilex && !g_lua.loadfile && !g_lua.pcall && !g_lua.resume && !g_lua.call) {
        continue;
      }

      g_lua.l_newstate = reinterpret_cast<decltype(g_lua.l_newstate)>(find_sym("luaL_newstate"));
      g_lua.newstate = reinterpret_cast<decltype(g_lua.newstate)>(find_sym("lua_newstate"));
      g_lua.newthread = reinterpret_cast<decltype(g_lua.newthread)>(find_sym("lua_newthread"));
      g_lua.close = reinterpret_cast<decltype(g_lua.close)>(find_sym("lua_close"));
      g_lua.gettop = reinterpret_cast<decltype(g_lua.gettop)>(find_sym("lua_gettop"));
      g_lua.settop = reinterpret_cast<decltype(g_lua.settop)>(find_sym("lua_settop"));
      g_lua.checkstack = reinterpret_cast<decltype(g_lua.checkstack)>(find_sym("lua_checkstack"));
      g_lua.type = reinterpret_cast<decltype(g_lua.type)>(find_sym("lua_type"));
      g_lua.tolstring = reinterpret_cast<decltype(g_lua.tolstring)>(find_sym("lua_tolstring"));
      g_lua.tointeger = reinterpret_cast<decltype(g_lua.tointeger)>(find_sym("lua_tointeger"));
      g_lua.toboolean = reinterpret_cast<decltype(g_lua.toboolean)>(find_sym("lua_toboolean"));
      g_lua.tocfunction = reinterpret_cast<decltype(g_lua.tocfunction)>(find_sym("lua_tocfunction"));
      g_lua.topointer = reinterpret_cast<decltype(g_lua.topointer)>(find_sym("lua_topointer"));
      g_lua.tothread = reinterpret_cast<decltype(g_lua.tothread)>(find_sym("lua_tothread"));
      g_lua.pushnil = reinterpret_cast<decltype(g_lua.pushnil)>(find_sym("lua_pushnil"));
      g_lua.pushboolean = reinterpret_cast<decltype(g_lua.pushboolean)>(find_sym("lua_pushboolean"));
      g_lua.pushinteger = reinterpret_cast<decltype(g_lua.pushinteger)>(find_sym("lua_pushinteger"));
      g_lua.pushlstring = reinterpret_cast<decltype(g_lua.pushlstring)>(find_sym("lua_pushlstring"));
      g_lua.pushstring = reinterpret_cast<decltype(g_lua.pushstring)>(find_sym("lua_pushstring"));
      g_lua.pushvalue = reinterpret_cast<decltype(g_lua.pushvalue)>(find_sym("lua_pushvalue"));
      g_lua.pushcclosure = reinterpret_cast<decltype(g_lua.pushcclosure)>(find_sym("lua_pushcclosure"));
      g_lua.getfield = reinterpret_cast<decltype(g_lua.getfield)>(find_sym("lua_getfield"));
      g_lua.setfield = reinterpret_cast<decltype(g_lua.setfield)>(find_sym("lua_setfield"));
      g_lua.rawget = reinterpret_cast<decltype(g_lua.rawget)>(find_sym("lua_rawget"));
      g_lua.rawgeti = reinterpret_cast<decltype(g_lua.rawgeti)>(find_sym("lua_rawgeti"));
      g_lua.rawset = reinterpret_cast<decltype(g_lua.rawset)>(find_sym("lua_rawset"));
      g_lua.replace = reinterpret_cast<decltype(g_lua.replace)>(find_sym("lua_replace"));
      g_lua.insert = reinterpret_cast<decltype(g_lua.insert)>(find_sym("lua_insert"));
      g_lua.createtable = reinterpret_cast<decltype(g_lua.createtable)>(find_sym("lua_createtable"));
      g_lua.getmetatable = reinterpret_cast<decltype(g_lua.getmetatable)>(find_sym("lua_getmetatable"));
      g_lua.setmetatable = reinterpret_cast<decltype(g_lua.setmetatable)>(find_sym("lua_setmetatable"));
      g_lua.next = reinterpret_cast<decltype(g_lua.next)>(find_sym("lua_next"));
      g_lua.concat = reinterpret_cast<decltype(g_lua.concat)>(find_sym("lua_concat"));
      g_lua.dump = reinterpret_cast<decltype(g_lua.dump)>(find_sym("lua_dump"));
      g_lua.getupvalue = reinterpret_cast<decltype(g_lua.getupvalue)>(find_sym("lua_getupvalue"));
      g_lua.getstack = reinterpret_cast<decltype(g_lua.getstack)>(find_sym("lua_getstack"));
      g_lua.getlocal = reinterpret_cast<decltype(g_lua.getlocal)>(find_sym("lua_getlocal"));
      g_lua.getinfo = reinterpret_cast<decltype(g_lua.getinfo)>(find_sym("lua_getinfo"));
      g_lua.error = reinterpret_cast<decltype(g_lua.error)>(find_sym("lua_error"));

      bool any_hooked = false;
      if (g_lua.loadx && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.loadx))) {
        o_lua_loadx = { reinterpret_cast<std::uintptr_t>(g_lua.loadx), h_lua_loadx };
        if (hook_ok(o_lua_loadx.apply())) any_hooked = true;
      }
      if (g_lua.load && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.load))) {
        o_lua_load = { reinterpret_cast<std::uintptr_t>(g_lua.load), h_lua_load };
        if (hook_ok(o_lua_load.apply())) any_hooked = true;
      }
      if (g_lua.loadbufferx && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.loadbufferx))) {
        o_luaL_loadbufferx = { reinterpret_cast<std::uintptr_t>(g_lua.loadbufferx), h_luaL_loadbufferx };
        if (hook_ok(o_luaL_loadbufferx.apply())) any_hooked = true;
      }
      if (g_lua.loadbuffer && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.loadbuffer))) {
        o_luaL_loadbuffer = { reinterpret_cast<std::uintptr_t>(g_lua.loadbuffer), h_luaL_loadbuffer };
        if (hook_ok(o_luaL_loadbuffer.apply())) any_hooked = true;
      }
      if (g_lua.loadfilex && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.loadfilex))) {
        o_luaL_loadfilex = { reinterpret_cast<std::uintptr_t>(g_lua.loadfilex), h_luaL_loadfilex };
        if (hook_ok(o_luaL_loadfilex.apply())) any_hooked = true;
      }
      if (g_lua.loadfile && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.loadfile))) {
        o_luaL_loadfile = { reinterpret_cast<std::uintptr_t>(g_lua.loadfile), h_luaL_loadfile };
        if (hook_ok(o_luaL_loadfile.apply())) any_hooked = true;
      }

      if (g_lua.l_newstate && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.l_newstate))) {
        o_luaL_newstate = { reinterpret_cast<std::uintptr_t>(g_lua.l_newstate), h_luaL_newstate };
        o_luaL_newstate.apply();
      }
      if (g_lua.newstate && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.newstate))) {
        o_lua_newstate = { reinterpret_cast<std::uintptr_t>(g_lua.newstate), h_lua_newstate };
        o_lua_newstate.apply();
      }
      if (g_lua.newthread && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.newthread))) {
        o_lua_newthread = { reinterpret_cast<std::uintptr_t>(g_lua.newthread), h_lua_newthread };
        o_lua_newthread.apply();
      }

      if (g_lua.pcall && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.pcall))) {
        o_lua_pcall = { reinterpret_cast<std::uintptr_t>(g_lua.pcall), h_lua_pcall };
        if (hook_ok(o_lua_pcall.apply())) any_hooked = true;
      }
      if (g_lua.resume && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.resume))) {
        o_lua_resume = { reinterpret_cast<std::uintptr_t>(g_lua.resume), h_lua_resume };
        if (hook_ok(o_lua_resume.apply())) any_hooked = true;
      }
      if (g_lua.call && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.call))) {
        o_lua_call = { reinterpret_cast<std::uintptr_t>(g_lua.call), h_lua_call };
        if (hook_ok(o_lua_call.apply())) any_hooked = true;
      }
      if (g_lua.pushlstring && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.pushlstring))) {
        o_lua_pushlstring = { reinterpret_cast<std::uintptr_t>(g_lua.pushlstring), h_lua_pushlstring };
        o_lua_pushlstring.apply();
      }
      if (g_lua.pushstring && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.pushstring))) {
        o_lua_pushstring = { reinterpret_cast<std::uintptr_t>(g_lua.pushstring), h_lua_pushstring };
        o_lua_pushstring.apply();
      }
      if (g_lua.concat && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.concat))) {
        o_lua_concat = { reinterpret_cast<std::uintptr_t>(g_lua.concat), h_lua_concat };
        o_lua_concat.apply();
      }
      if (g_lua.close && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.close))) {
        o_lua_close = { reinterpret_cast<std::uintptr_t>(g_lua.close), h_lua_close };
        o_lua_close.apply();
      }

      if (any_hooked) {
        g_luajit_hooked.store(true, std::memory_order_release);
        dg_standalone::core::log_info("Hooked LuaJIT in %s via %s (loadx=%p, load=%p, pcall=%p, resume=%p, call=%p)",
            entry.path.c_str(), sym.used_elf_mem ? "elf-mem" : "dlopen",
            reinterpret_cast<void*>(g_lua.loadx),
            reinterpret_cast<void*>(g_lua.load), reinterpret_cast<void*>(g_lua.pcall),
            reinterpret_cast<void*>(g_lua.resume), reinterpret_cast<void*>(g_lua.call));
        return true;
      }
    }
  }
  if (!seen_luajit_lib.empty() && !logged_missing_luajit.exchange(true, std::memory_order_acq_rel)) {
    dg_standalone::core::log_warn("LuaJIT/MonetLoader library present (%s) but no exported LuaJIT symbols resolved yet",
        seen_luajit_lib.c_str());
  }
  return false;
}

// ------ Native TLS & Socket Interception ------

bool is_high_risk_dns_host(std::string_view host_lower);
std::string format_sockaddr_ip(const struct sockaddr* addr, std::uint16_t* port_out = nullptr);
std::string resolve_dns_host_for_ip(const std::string& ip);

bool active_monetloader_script(lua_State*& out_L, std::string& out_ctx)
{
  lua_State* L = tl_active_lua_state;
  if (!L) return false;
  out_L = L;
  out_ctx = get_state_label(L);
  if (dg_standalone::core::is_chunk_trusted(out_ctx, "")) return false;
  return true;
}

bool has_pending_http_for_key(std::uintptr_t conn_key)
{
  if (conn_key == 0 || !g_has_pending_http.load(std::memory_order_acquire)) return false;
  std::lock_guard<std::mutex> lock(g_conn_mutex);
  return g_pending_http.count(conn_key) > 0;
}

bool should_inspect_native_fd_send(int fd, const void* buf, std::size_t len,
    lua_State*& out_L, std::string& out_ctx)
{
  if (active_monetloader_script(out_L, out_ctx)) {
    return true;
  }
  if (fd >= 0 && is_fd_tracked(fd)) {
    std::uintptr_t key = static_cast<std::uintptr_t>(fd) + 1u;
    out_L = nullptr;
    if (get_conn_lua_attr(key, out_ctx)) {
      return true;
    }
    if (buf && len > 0) {
      std::string sni = (len >= 8) ? extract_tls_client_hello_sni(buf, len) : std::string();
      if ((!sni.empty() && is_high_risk_dns_host(to_lower(sni)) && !dg_standalone::core::is_sni_host_trusted(sni))
          || fast_contains_webhook_or_embed(buf, len)
          || fast_looks_like_http_reqline(buf, len)
          || has_pending_http_for_key(key)) {
        out_ctx = "native_bg";
        return true;
      }
    }
  }
  return false;
}

bool inspect_ssl_or_bio_write(void* obj, const void* buf, std::size_t len, std::string_view layer, bool is_tls)
{
  if (!buf || len == 0) return false;
  lua_State* L = nullptr;
  std::string ctx;
  std::uintptr_t key = reinterpret_cast<std::uintptr_t>(obj);
  if (!active_monetloader_script(L, ctx)) {
    if (!fast_contains_webhook_or_embed(buf, len)
        && !fast_looks_like_http_reqline(buf, len)
        && !has_pending_http_for_key(key)
        && extract_tls_client_hello_sni(buf, len).empty()) {
      return false;
    }
    L = nullptr;
    ctx = "native_bg";
  }
  if (inspect_conn_http_buffer(key, buf, len, is_tls, layer, ctx)) {
    if (L) {
      try_unload_script(L);
      flush_pending_samp_messages(L);
    }
    return true;
  }
  return false;
}

template <std::size_t Slot>
struct ssl_slots {
  static inline monethook::hook<int(void*, const void*, int)> o_write {};
  static inline monethook::hook<int(void*, const void*, size_t, size_t*)> o_write_ex {};
  static inline monethook::hook<int(void*, const void*, size_t, std::uint64_t, size_t*)> o_write_ex2 {};
  static inline monethook::hook<int(void*, int)> o_set_fd {};
  static inline monethook::hook<int(void*, const void*, int)> o_bio_write {};
  static inline monethook::hook<int(void*, const void*, size_t, size_t*)> o_bio_write_ex {};
  static inline monethook::hook<int(void*, const unsigned char*, size_t)> o_mbedtls_write {};
  static inline monethook::hook<long(void*, int, long, void*)> o_ctrl {};
  static inline monethook::hook<int(void*, const char*)> o_sni {};
  static inline monethook::hook<void(void*)> o_free {};

  static int h_write(void* ssl, const void* buf, int num)
  {
    if (num > 0 && inspect_ssl_or_bio_write(ssl, buf, static_cast<std::size_t>(num), "runtime_tls", true)) {
      errno = EACCES;
      return -1;
    }
    return o_write(ssl, buf, num);
  }
  static int h_write_ex(void* ssl, const void* buf, size_t num, size_t* written)
  {
    if (num > 0 && inspect_ssl_or_bio_write(ssl, buf, num, "runtime_tls_ex", true)) {
      if (written) *written = 0;
      errno = EACCES;
      return 0;
    }
    return o_write_ex(ssl, buf, num, written);
  }
  static int h_write_ex2(void* ssl, const void* buf, size_t num, std::uint64_t flags, size_t* written)
  {
    if (num > 0 && inspect_ssl_or_bio_write(ssl, buf, num, "runtime_tls_ex2", true)) {
      if (written) *written = 0;
      errno = EACCES;
      return 0;
    }
    return o_write_ex2(ssl, buf, num, flags, written);
  }
  static int h_set_fd(void* ssl, int fd)
  {
    if (fd >= 0) {
      mark_fd_tracked(fd);
      std::uintptr_t ssl_key = reinterpret_cast<std::uintptr_t>(ssl);
      std::uintptr_t fd_key = static_cast<std::uintptr_t>(fd) + 1u;
      std::string host = get_conn_host(ssl_key);
      if (host.empty()) host = get_conn_host(fd_key);
      if (!host.empty()) {
        set_conn_host(ssl_key, host, 1);
        set_conn_host(fd_key, host, 1);
      }
      if (lua_State* L = tl_active_lua_state) {
        set_conn_lua_attr(fd_key, get_state_label(L));
      }
    }
    return o_set_fd(ssl, fd);
  }
  static int h_bio_write(void* bio, const void* buf, int num)
  {
    if (num > 0 && inspect_ssl_or_bio_write(bio, buf, static_cast<std::size_t>(num), "runtime_bio", true)) {
      errno = EACCES;
      return -1;
    }
    return o_bio_write(bio, buf, num);
  }
  static int h_bio_write_ex(void* bio, const void* buf, size_t num, size_t* written)
  {
    if (num > 0 && inspect_ssl_or_bio_write(bio, buf, num, "runtime_bio_ex", true)) {
      if (written) *written = 0;
      errno = EACCES;
      return 0;
    }
    return o_bio_write_ex(bio, buf, num, written);
  }
  static int h_mbedtls_write(void* ssl, const unsigned char* buf, size_t num)
  {
    if (num > 0 && inspect_ssl_or_bio_write(ssl, buf, num, "runtime_mbedtls", true)) {
      return -0x004E; // MBEDTLS_ERR_NET_SEND_FAILED
    }
    return o_mbedtls_write(ssl, buf, num);
  }
  static long h_ctrl(void* ssl, int cmd, long larg, void* parg)
  {
    if (cmd == 55 && larg == 0 && parg != nullptr) {
      set_conn_host(reinterpret_cast<std::uintptr_t>(ssl), static_cast<const char*>(parg), 1);
    }
    return o_ctrl(ssl, cmd, larg, parg);
  }
  static int h_sni(void* ssl, const char* host)
  {
    if (host) set_conn_host(reinterpret_cast<std::uintptr_t>(ssl), host, 1);
    return o_sni(ssl, host);
  }
  static void h_free(void* ssl)
  {
    clear_conn_state(reinterpret_cast<std::uintptr_t>(ssl));
    o_free(ssl);
  }
};

std::atomic<std::size_t> g_ssl_w_idx { 0 }, g_ssl_wex_idx { 0 }, g_ssl_wex2_idx { 0 };
std::atomic<std::size_t> g_ssl_sfd_idx { 0 }, g_bio_w_idx { 0 }, g_bio_wex_idx { 0 }, g_mbed_w_idx { 0 };
std::atomic<std::size_t> g_ssl_c_idx { 0 }, g_ssl_s_idx { 0 }, g_ssl_f_idx { 0 };

monethook::hook<ssize_t(int, const void*, size_t, int)> o_send;
ssize_t h_send(int fd, const void* buf, size_t len, int flags)
{
  lua_State* L = nullptr;
  std::string ctx;
  if (should_inspect_native_fd_send(fd, buf, len, L, ctx)) {
    std::uintptr_t key = (fd >= 0) ? (static_cast<std::uintptr_t>(fd) + 1u) : 0;
    bool is_tls = get_conn_is_tls(key, false);
    if (inspect_conn_http_buffer(key, buf, len, is_tls, "runtime_http", ctx)) {
      if (L) {
        try_unload_script(L);
        flush_pending_samp_messages(L);
      }
      errno = EACCES;
      return -1;
    }
  }
  return o_send(fd, buf, len, flags);
}

monethook::hook<ssize_t(int, const void*, size_t)> o_write_fd;
ssize_t h_write_fd(int fd, const void* buf, size_t count)
{
  static thread_local bool tl_in_write_inspect = false;
  if (!tl_in_write_inspect && fd > 2 && count > 0 && buf && is_fd_tracked(fd)) {
    scope_bool_guard guard(tl_in_write_inspect);
    lua_State* L = nullptr;
    std::string ctx;
    if (should_inspect_native_fd_send(fd, buf, count, L, ctx)) {
      std::uintptr_t key = static_cast<std::uintptr_t>(fd) + 1u;
      bool is_tls = get_conn_is_tls(key, false);
      if (inspect_conn_http_buffer(key, buf, count, is_tls, "runtime_write", ctx)) {
        if (L) {
          try_unload_script(L);
          flush_pending_samp_messages(L);
        }
        errno = EACCES;
        return -1;
      }
    }
  }
  return o_write_fd(fd, buf, count);
}

monethook::hook<int(int)> o_close_fd;
int h_close_fd(int fd)
{
  if (fd > 2 && is_fd_tracked(fd)) {
    clear_fd_tracked(fd);
    clear_conn_state(static_cast<std::uintptr_t>(fd) + 1u);
  }
  return o_close_fd(fd);
}

monethook::hook<ssize_t(int, const void*, size_t, int, const struct sockaddr*, socklen_t)> o_sendto;
ssize_t h_sendto(int fd, const void* buf, size_t len, int flags, const struct sockaddr* dest, socklen_t alen)
{
  lua_State* L = nullptr;
  std::string ctx;
  std::uintptr_t key = (fd >= 0) ? (static_cast<std::uintptr_t>(fd) + 1u) : 0;
  if (dest && key != 0 && get_conn_host(key).empty()) {
    std::uint16_t port = 0;
    std::string ip = format_sockaddr_ip(dest, &port);
    if (!ip.empty()) {
      std::string host = resolve_dns_host_for_ip(ip);
      if (host.empty()) host = ip;
      set_conn_host(key, host, port == 443 ? 1 : -1);
    }
  }
  if (should_inspect_native_fd_send(fd, buf, len, L, ctx)) {
    bool is_tls = get_conn_is_tls(key, false);
    if (inspect_conn_http_buffer(key, buf, len, is_tls, "runtime_http", ctx)) {
      if (L) {
        try_unload_script(L);
        flush_pending_samp_messages(L);
      }
      errno = EACCES;
      return -1;
    }
  }
  return o_sendto(fd, buf, len, flags, dest, alen);
}

monethook::hook<ssize_t(int, const struct msghdr*, int)> o_sendmsg;
ssize_t h_sendmsg(int fd, const struct msghdr* msg, int flags)
{
  lua_State* L = nullptr;
  std::string ctx;
  if (msg && msg->msg_iov && msg->msg_iovlen > 0) {
    bool active_lua = active_monetloader_script(L, ctx);
    bool tracked_bg = !active_lua && fd >= 0 && is_fd_tracked(fd);
    if (active_lua || tracked_bg) {
      std::string flat;
      for (std::size_t i = 0; i < static_cast<std::size_t>(msg->msg_iovlen) && flat.size() < 16384; ++i) {
        const auto& iov = msg->msg_iov[i];
        if (iov.iov_base && iov.iov_len > 0) {
          std::size_t take = std::min<std::size_t>(iov.iov_len, 16384 - flat.size());
          flat.append(static_cast<const char*>(iov.iov_base), take);
        }
      }
      if (!flat.empty() && should_inspect_native_fd_send(fd, flat.data(), flat.size(), L, ctx)) {
        std::uintptr_t key = (fd >= 0) ? (static_cast<std::uintptr_t>(fd) + 1u) : 0;
        bool is_tls = get_conn_is_tls(key, false);
        if (inspect_conn_http_buffer(key, flat.data(), flat.size(), is_tls, "runtime_http", ctx)) {
          if (L) {
            try_unload_script(L);
            flush_pending_samp_messages(L);
          }
          errno = EACCES;
          return -1;
        }
      }
    }
  }
  return o_sendmsg(fd, msg, flags);
}

bool should_block_native_shell_cmd(const char* command)
{
  if (!command || !*command) return false;
  lua_State* L = nullptr;
  std::string ctx;
  bool active_lua = active_monetloader_script(L, ctx);
  std::string_view cmd_sv(command, strnlen(command, 16384));
  if (!active_lua) {
    if (!fast_contains_webhook_or_embed(cmd_sv.data(), cmd_sv.size())) return false;
    ctx = "native_shell";
  }
  auto eps = dg_standalone::core::analyze_http_payload(cmd_sv, "", false, "native_shell");
  bool block = false;
  for (const auto& ep : eps) {
    if (ep.kind != dg_standalone::endpoint_kind::discord_webhook
        && ep.kind != dg_standalone::endpoint_kind::telegram_bot_api) {
      continue;
    }
    if (dg_standalone::core::is_url_trusted(ep.url)) continue;
    bool blk = dg_standalone::core::should_block_endpoint(ep);
    if (dg_standalone::core::capture_webhooks() || blk) dg_standalone::core::record_captured_webhook(ep, ctx, blk);
    if (blk) block = true;
  }
  if (block && L) {
    try_unload_script(L);
    flush_pending_samp_messages(L);
  }
  return block;
}

monethook::hook<int(const char*)> o_system;
int h_system(const char* command)
{
  if (should_block_native_shell_cmd(command)) {
    errno = EACCES;
    return -1;
  }
  return o_system(command);
}

monethook::hook<FILE*(const char*, const char*)> o_popen;
FILE* h_popen(const char* command, const char* type)
{
  if (should_block_native_shell_cmd(command)) {
    errno = EACCES;
    return nullptr;
  }
  return o_popen(command, type);
}

struct curl_req_state {
  std::string url {};
  std::string method {};
  std::string post {};
  std::string headers {};
  std::size_t post_size { 0 };
  bool has_post_size { false };
  bool from_lua { false };
  lua_State* lua_state { nullptr };
  std::string lua_label {};
};
struct curl_slist_compat {
  char* data;
  curl_slist_compat* next;
};
std::mutex g_curl_mutex;
std::unordered_map<void*, curl_req_state> g_curl_reqs;

bool inspect_curl_handle(void* curl)
{
  if (!curl) return false;
  curl_req_state req;
  {
    std::lock_guard<std::mutex> lock(g_curl_mutex);
    if (auto it = g_curl_reqs.find(curl); it != g_curl_reqs.end()) req = it->second;
  }
  if (req.url.empty() && req.post.empty() && req.headers.empty()) return false;
  lua_State* L = tl_active_lua_state ? tl_active_lua_state : req.lua_state;
  bool from_lua_ctx = (tl_active_lua_state != nullptr || req.from_lua);
  if (!from_lua_ctx && dg_standalone::core::is_url_trusted(req.url)) return false;
  std::string ctx = tl_active_lua_state
      ? get_state_label(tl_active_lua_state)
      : (!req.lua_label.empty() ? req.lua_label : std::string("native_curl"));
  if (ctx.empty()) ctx = "native_curl";
  if (dg_standalone::core::is_chunk_trusted(ctx, "")) return false;

  std::string combined;
  combined.reserve(req.headers.size() + req.post.size() + 2);
  if (!req.headers.empty()) combined += req.headers;
  if (!req.post.empty()) {
    if (!combined.empty()) combined.push_back('\n');
    combined += req.post;
  }
  std::string method = !req.method.empty() ? req.method : (req.post.empty() ? "GET" : "POST");
  bool is_tls = (req.url.size() >= 8 && (req.url[4] == 's' || req.url[4] == 'S') && has_http_scheme_ci(req.url));
  auto eps = dg_standalone::core::analyze_http_request(req.url, method, combined, is_tls, "runtime_curl");
  bool block = false;
  for (const auto& ep : eps) {
    if (ep.kind != dg_standalone::endpoint_kind::discord_webhook
        && ep.kind != dg_standalone::endpoint_kind::telegram_bot_api) {
      continue;
    }
    if (dg_standalone::core::is_url_trusted(ep.url)) continue;
    bool blk = dg_standalone::core::should_block_endpoint(ep);
    if (dg_standalone::core::capture_webhooks() || blk) dg_standalone::core::record_captured_webhook(ep, ctx, blk);
    if (blk) block = true;
  }
  if (block && L) {
    try_unload_script(L);
    flush_pending_samp_messages(L);
  }
  return block;
}

monethook::hook<int(void*, int, std::uintptr_t, std::uintptr_t)> o_curl_setopt;
int h_curl_setopt(void* curl, int option, std::uintptr_t a1, std::uintptr_t a2)
{
  constexpr int kCurlOptNobody = 44;
  constexpr int kCurlOptPost = 47;
  constexpr int kCurlOptPostFieldSize = 60;
  constexpr int kCurlOptHttpGet = 80;
  constexpr int kCurlOptUrl = 10002;
  constexpr int kCurlOptPostFields = 10015;
  constexpr int kCurlOptHttpHeader = 10023;
  constexpr int kCurlOptCustomRequest = 10036;
  constexpr int kCurlOptCopyPostFields = 10165;
  constexpr int kCurlOptPostFieldSizeLarge = 30120;

  if (curl) {
    std::lock_guard<std::mutex> lock(g_curl_mutex);
    if (g_curl_reqs.size() > 1024) g_curl_reqs.clear();
    auto& req = g_curl_reqs[curl];
    if (lua_State* L = tl_active_lua_state) {
      req.from_lua = true;
      req.lua_state = L;
      if (req.lua_label.empty()) req.lua_label = get_state_label(L);
    }

    if (option == kCurlOptUrl && a1 != 0) {
      const char* url = reinterpret_cast<const char*>(a1);
      if (url[0] != '\0') req.url.assign(url, strnlen(url, 4096));
    } else if (option == kCurlOptPostFieldSize) {
      long sz = static_cast<long>(a1);
      if (sz >= 0) {
        req.post_size = static_cast<std::size_t>(sz);
        req.has_post_size = true;
      } else {
        req.has_post_size = false;
      }
    } else if (option == kCurlOptPostFieldSizeLarge) {
      std::size_t sz = static_cast<std::size_t>(a1);
      if (sz <= 16u * 1024u * 1024u) {
        req.post_size = sz;
        req.has_post_size = true;
      }
    } else if ((option == kCurlOptPostFields || option == kCurlOptCopyPostFields) && a1 != 0) {
      const char* post = reinterpret_cast<const char*>(a1);
      std::size_t n = req.has_post_size ? std::min<std::size_t>(req.post_size, 8192) : strnlen(post, 8192);
      if (n > 0) {
        req.post.assign(post, n);
        if (req.method.empty()) req.method = "POST";
      }
    } else if (option == kCurlOptHttpHeader) {
      req.headers.clear();
      const auto* node = reinterpret_cast<const curl_slist_compat*>(a1);
      for (int i = 0; node && i < 32; ++i, node = node->next) {
        if (node->data && node->data[0] != '\0') {
          if (!req.headers.empty()) req.headers.push_back('\n');
          req.headers.append(node->data, strnlen(node->data, 1024));
        }
      }
    } else if (option == kCurlOptHttpGet && a1 != 0) {
      req.method = "GET";
      req.post.clear();
    } else if (option == kCurlOptNobody && a1 != 0) {
      req.method = "HEAD";
    } else if (option == kCurlOptPost && a1 != 0) {
      req.method = "POST";
    } else if (option == kCurlOptCustomRequest && a1 != 0) {
      const char* m = reinterpret_cast<const char*>(a1);
      if (m[0] != '\0') req.method.assign(m, strnlen(m, 16));
    }
  }
  return o_curl_setopt(curl, option, a1, a2);
}

monethook::hook<int(void*)> o_curl_perform;
int h_curl_perform(void* curl)
{
  if (inspect_curl_handle(curl)) return 7; // CURLE_COULDNT_CONNECT
  return o_curl_perform(curl);
}

monethook::hook<int(void*, void*)> o_curl_multi_add_handle;
int h_curl_multi_add_handle(void* multi, void* curl)
{
  if (inspect_curl_handle(curl)) return 5; // CURLM_BAD_EASY_HANDLE
  return o_curl_multi_add_handle(multi, curl);
}

monethook::hook<void(void*)> o_curl_cleanup;
void h_curl_cleanup(void* curl)
{
  if (curl) {
    std::lock_guard<std::mutex> lock(g_curl_mutex);
    g_curl_reqs.erase(curl);
  }
  o_curl_cleanup(curl);
}

monethook::hook<void(void*)> o_curl_reset;
void h_curl_reset(void* curl)
{
  if (curl) {
    std::lock_guard<std::mutex> lock(g_curl_mutex);
    g_curl_reqs.erase(curl);
  }
  o_curl_reset(curl);
}

std::mutex g_dns_mutex;
std::unordered_map<std::string, std::string> g_dns_ip_to_host;

std::string format_sockaddr_ip(const struct sockaddr* addr, std::uint16_t* port_out)
{
  if (!addr) return {};
  char buf[INET6_ADDRSTRLEN] {};
  if (addr->sa_family == AF_INET) {
    const auto* sa = reinterpret_cast<const struct sockaddr_in*>(addr);
    if (port_out) *port_out = ntohs(sa->sin_port);
    if (inet_ntop(AF_INET, &sa->sin_addr, buf, sizeof(buf))) return std::string(buf);
  } else if (addr->sa_family == AF_INET6) {
    const auto* sa6 = reinterpret_cast<const struct sockaddr_in6*>(addr);
    if (port_out) *port_out = ntohs(sa6->sin6_port);
    if (inet_ntop(AF_INET6, &sa6->sin6_addr, buf, sizeof(buf))) return std::string(buf);
  }
  return {};
}

bool is_high_risk_dns_host(std::string_view host_lower)
{
  auto match = [&](std::string_view dom) {
    return host_lower == dom
        || (host_lower.size() > dom.size()
            && host_lower[host_lower.size() - dom.size() - 1] == '.'
            && host_lower.substr(host_lower.size() - dom.size()) == dom);
  };
  return match("discord.com") || match("discordapp.com") || match("api.telegram.org")
      || match("lewisakura.moe") || match("lewisakura.dev") || match("hyra.io")
      || match("hyra.dev") || match("discord.roproxy.com") || match("webhook.newstargeted.com");
}

std::string resolve_dns_host_for_ip(const std::string& ip)
{
  if (ip.empty()) return {};
  std::lock_guard<std::mutex> lock(g_dns_mutex);
  if (auto it = g_dns_ip_to_host.find(ip); it != g_dns_ip_to_host.end()) {
    return it->second;
  }
  return {};
}

void record_dns_mapping(const char* node, const char* service, const struct addrinfo* res)
{
  if (!node || !*node || !res) return;
  lua_State* L = nullptr;
  std::string ctx;
  bool active_lua = active_monetloader_script(L, ctx);
  std::string host(node, strnlen(node, 512));
  std::string low_host = to_lower(host);
  bool high_risk = is_high_risk_dns_host(low_host);
  if (!active_lua && !high_risk) return;
  {
    std::lock_guard<std::mutex> lock(g_dns_mutex);
    if (g_dns_ip_to_host.size() > 512) g_dns_ip_to_host.clear();
    int cnt = 0;
    for (const struct addrinfo* ai = res; ai && cnt < 16; ai = ai->ai_next, ++cnt) {
      std::string ip = format_sockaddr_ip(ai->ai_addr);
      if (!ip.empty() && ip != host) {
        g_dns_ip_to_host[ip] = host;
      }
    }
  }
  if (active_lua && high_risk && !dg_standalone::core::is_sni_host_trusted(low_host)) {
    dg_standalone::core::log_warn("[DNS] context=%s host=%s%s",
        ctx.c_str(), host.c_str(), service ? (std::string(" port=") + service).c_str() : "");
  }
}

monethook::hook<int(const char*, const char*, const struct addrinfo*, struct addrinfo**)> o_getaddrinfo;
int h_getaddrinfo(const char* node, const char* service, const struct addrinfo* hints, struct addrinfo** res)
{
  int rc = o_getaddrinfo(node, service, hints, res);
  if (rc == 0 && res && *res) record_dns_mapping(node, service, *res);
  return rc;
}

monethook::hook<int(const char*, const char*, const struct addrinfo*, unsigned, unsigned, struct addrinfo**)> o_android_getaddrinfofornet;
int h_android_getaddrinfofornet(const char* node, const char* service, const struct addrinfo* hints, unsigned netid, unsigned mark, struct addrinfo** res)
{
  int rc = o_android_getaddrinfofornet(node, service, hints, netid, mark, res);
  if (rc == 0 && res && *res) record_dns_mapping(node, service, *res);
  return rc;
}

monethook::hook<int(const char*, const char*, const struct addrinfo*, struct addrinfo**, void*)> o_android_getaddrinfofornetcontext;
int h_android_getaddrinfofornetcontext(const char* node, const char* service, const struct addrinfo* hints, struct addrinfo** res, void* netcontext)
{
  int rc = o_android_getaddrinfofornetcontext(node, service, hints, res, netcontext);
  if (rc == 0 && res && *res) record_dns_mapping(node, service, *res);
  return rc;
}

monethook::hook<int(int, const struct sockaddr*, socklen_t)> o_connect;
int h_connect(int fd, const struct sockaddr* addr, socklen_t addrlen)
{
  if (fd > 2 && addr && (addr->sa_family == AF_INET || addr->sa_family == AF_INET6)) {
    lua_State* L = nullptr;
    std::string ctx;
    bool active_lua = active_monetloader_script(L, ctx);
    std::uint16_t port = 0;
    std::string ip = format_sockaddr_ip(addr, &port);
    if (!ip.empty()) {
      std::string host = resolve_dns_host_for_ip(ip);
      if (host.empty()) host = ip;
      std::uintptr_t key = static_cast<std::uintptr_t>(fd) + 1u;
      clear_conn_state(key);
      set_conn_host(key, host, port == 443 ? 1 : -1);
      mark_fd_tracked(fd);
      if (active_lua) {
        set_conn_lua_attr(key, ctx);
      }
    }
  }
  return o_connect(fd, addr, addrlen);
}

void try_hook_native_net()
{
  if (!dg_standalone::core::hook_native_network()) return;
  static std::mutex g_native_net_mutex;
  std::lock_guard<std::mutex> net_lock(g_native_net_mutex);

  if (!g_native_net_hooked.load(std::memory_order_acquire)) {
    void* h = dlopen("libc.so", RTLD_LAZY | RTLD_NOLOAD);
    if (!h) h = dlopen("libc.so.6", RTLD_LAZY | RTLD_NOLOAD);
    void* h_netd = dlopen("libnetd_client.so", RTLD_LAZY | RTLD_NOLOAD);
    auto find_libc_sym = [&](const char* name) -> void* {
      if (h) {
        if (void* p = dlsym(h, name)) return p;
      }
      if (h_netd) {
        if (void* p = dlsym(h_netd, name)) return p;
      }
      return dlsym(RTLD_DEFAULT, name);
    };
    if (void* p = find_libc_sym("send"); p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
      o_send = { reinterpret_cast<std::uintptr_t>(p), h_send };
      o_send.apply();
    }
    if (void* p = find_libc_sym("write"); p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
      o_write_fd = { reinterpret_cast<std::uintptr_t>(p), h_write_fd };
      o_write_fd.apply();
    }
    if (void* p = find_libc_sym("close"); p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
      o_close_fd = { reinterpret_cast<std::uintptr_t>(p), h_close_fd };
      o_close_fd.apply();
    }
    if (void* p = find_libc_sym("sendto"); p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
      o_sendto = { reinterpret_cast<std::uintptr_t>(p), h_sendto };
      o_sendto.apply();
    }
    if (void* p = find_libc_sym("sendmsg"); p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
      o_sendmsg = { reinterpret_cast<std::uintptr_t>(p), h_sendmsg };
      o_sendmsg.apply();
    }
    if (void* p = find_libc_sym("system"); p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
      o_system = { reinterpret_cast<std::uintptr_t>(p), h_system };
      o_system.apply();
    }
    if (void* p = find_libc_sym("popen"); p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
      o_popen = { reinterpret_cast<std::uintptr_t>(p), h_popen };
      o_popen.apply();
    }
    if (void* p = find_libc_sym("getaddrinfo"); p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
      o_getaddrinfo = { reinterpret_cast<std::uintptr_t>(p), h_getaddrinfo };
      o_getaddrinfo.apply();
    }
    if (void* p = find_libc_sym("android_getaddrinfofornet"); p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
      o_android_getaddrinfofornet = { reinterpret_cast<std::uintptr_t>(p), h_android_getaddrinfofornet };
      o_android_getaddrinfofornet.apply();
    }
    if (void* p = find_libc_sym("android_getaddrinfofornetcontext"); p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
      o_android_getaddrinfofornetcontext = { reinterpret_cast<std::uintptr_t>(p), h_android_getaddrinfofornetcontext };
      o_android_getaddrinfofornetcontext.apply();
    }
    if (void* p = find_libc_sym("connect"); p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
      o_connect = { reinterpret_cast<std::uintptr_t>(p), h_connect };
      o_connect.apply();
    }
    if (h) dlclose(h);
    if (h_netd) dlclose(h_netd);
    if (o_send.applied() || o_write_fd.applied() || o_sendto.applied() || o_sendmsg.applied() || o_connect.applied()) {
      g_native_net_hooked.store(true, std::memory_order_release);
    }
  }

  static std::mutex scanned_net_libs_mutex;
  static std::unordered_set<std::string> scanned_net_libs;
  for (const auto& entry : collect_loaded_elf_libs()) {
    std::string l = to_lower(entry.path);
    if (l.find("dialogguard") != std::string::npos || l.find(".so") == std::string::npos) continue;
    if (l.find("/apex/") != std::string::npos || l.find("/system/") != std::string::npos
        || l.find("/vendor/") != std::string::npos || l.find("conscrypt") != std::string::npos
        || l.find("libc++") != std::string::npos || l.find("libart") != std::string::npos
        || l.find("libicu") != std::string::npos || l.find("libsqlite") != std::string::npos) continue;
    if (l.find("/data/") == std::string::npos && l.find("ssl") == std::string::npos
        && l.find("tls") == std::string::npos && l.find("curl") == std::string::npos
        && l.find("mbed") == std::string::npos && l.find("monetloader") == std::string::npos) continue;
    {
      std::lock_guard<std::mutex> lock(scanned_net_libs_mutex);
      std::string key = entry.path + ":" + std::to_string(entry.base);
      if (!scanned_net_libs.insert(std::move(key)).second) continue;
    }
    lib_sym_lookup sym(entry);

    auto hook_slot = [](void* s, auto& counter, auto apply_fn) {
      if (!s || !mark_addr_hooked(reinterpret_cast<std::uintptr_t>(s))) return;
      std::size_t idx = counter.fetch_add(1, std::memory_order_relaxed);
      if (idx == 0) apply_fn(ssl_slots<0>{}, reinterpret_cast<std::uintptr_t>(s));
      else if (idx == 1) apply_fn(ssl_slots<1>{}, reinterpret_cast<std::uintptr_t>(s));
      else if (idx == 2) apply_fn(ssl_slots<2>{}, reinterpret_cast<std::uintptr_t>(s));
      else if (idx == 3) apply_fn(ssl_slots<3>{}, reinterpret_cast<std::uintptr_t>(s));
    };

    hook_slot(sym.find("SSL_write"), g_ssl_w_idx, [&](auto tag, std::uintptr_t a) {
      using S = decltype(tag); S::o_write = { a, S::h_write }; S::o_write.apply();
      dg_standalone::core::log_info("Hooked SSL_write in %s", entry.path.c_str());
    });
    hook_slot(sym.find("SSL_write_ex"), g_ssl_wex_idx, [&](auto tag, std::uintptr_t a) {
      using S = decltype(tag); S::o_write_ex = { a, S::h_write_ex }; S::o_write_ex.apply();
      dg_standalone::core::log_info("Hooked SSL_write_ex in %s", entry.path.c_str());
    });
    hook_slot(sym.find("SSL_write_ex2"), g_ssl_wex2_idx, [&](auto tag, std::uintptr_t a) {
      using S = decltype(tag); S::o_write_ex2 = { a, S::h_write_ex2 }; S::o_write_ex2.apply();
    });
    hook_slot(sym.find("SSL_set_fd"), g_ssl_sfd_idx, [](auto tag, std::uintptr_t a) {
      using S = decltype(tag); S::o_set_fd = { a, S::h_set_fd }; S::o_set_fd.apply();
    });
    hook_slot(sym.find("BIO_write"), g_bio_w_idx, [&](auto tag, std::uintptr_t a) {
      using S = decltype(tag); S::o_bio_write = { a, S::h_bio_write }; S::o_bio_write.apply();
      dg_standalone::core::log_info("Hooked BIO_write in %s", entry.path.c_str());
    });
    hook_slot(sym.find("BIO_write_ex"), g_bio_wex_idx, [](auto tag, std::uintptr_t a) {
      using S = decltype(tag); S::o_bio_write_ex = { a, S::h_bio_write_ex }; S::o_bio_write_ex.apply();
    });
    hook_slot(sym.find("mbedtls_ssl_write"), g_mbed_w_idx, [&](auto tag, std::uintptr_t a) {
      using S = decltype(tag); S::o_mbedtls_write = { a, S::h_mbedtls_write }; S::o_mbedtls_write.apply();
      dg_standalone::core::log_info("Hooked mbedtls_ssl_write in %s", entry.path.c_str());
    });
    hook_slot(sym.find("SSL_ctrl"), g_ssl_c_idx, [](auto tag, std::uintptr_t a) {
      using S = decltype(tag); S::o_ctrl = { a, S::h_ctrl }; S::o_ctrl.apply();
    });
    hook_slot(sym.find("SSL_set_tlsext_host_name"), g_ssl_s_idx, [](auto tag, std::uintptr_t a) {
      using S = decltype(tag); S::o_sni = { a, S::h_sni }; S::o_sni.apply();
    });
    hook_slot(sym.find("SSL_free"), g_ssl_f_idx, [](auto tag, std::uintptr_t a) {
      using S = decltype(tag); S::o_free = { a, S::h_free }; S::o_free.apply();
    });

    if (void* s = sym.find("curl_easy_setopt"); s && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(s))) {
      o_curl_setopt = { reinterpret_cast<std::uintptr_t>(s), h_curl_setopt };
      o_curl_setopt.apply();
    }
    if (void* s = sym.find("curl_easy_perform"); s && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(s))) {
      o_curl_perform = { reinterpret_cast<std::uintptr_t>(s), h_curl_perform };
      if (hook_ok(o_curl_perform.apply())) {
        dg_standalone::core::log_info("Hooked libcurl in %s", entry.path.c_str());
      }
    }
    if (void* s = sym.find("curl_multi_add_handle"); s && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(s))) {
      o_curl_multi_add_handle = { reinterpret_cast<std::uintptr_t>(s), h_curl_multi_add_handle };
      o_curl_multi_add_handle.apply();
    }
    if (void* s = sym.find("curl_easy_cleanup"); s && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(s))) {
      o_curl_cleanup = { reinterpret_cast<std::uintptr_t>(s), h_curl_cleanup };
      o_curl_cleanup.apply();
    }
    if (void* s = sym.find("curl_easy_reset"); s && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(s))) {
      o_curl_reset = { reinterpret_cast<std::uintptr_t>(s), h_curl_reset };
      o_curl_reset.apply();
    }
  }
}

// ------ SA-MP / RakNet Universal Dialog Tracker ------

void parse_show_dialog_bitstream(RakNet::BitStream* bs)
{
  if (!bs) return;
  bs->ResetReadPointer();
  std::int16_t did = -1;
  if (!bs->Read(did)) { bs->ResetReadPointer(); return; }
  if (did < 0) { dg_standalone::core::on_server_hide_dialog(); bs->ResetReadPointer(); return; }

  std::uint8_t dstyle = 0, tlen = 0, b1 = 0, b2 = 0;
  char title[256] {}, info[4096] {};
  bs->Read(dstyle);
  if (bs->Read(tlen) && tlen > 0) bs->Read(title, tlen);
  title[tlen] = '\0';
  if (bs->Read(b1) && b1 > 0) bs->IgnoreBits(static_cast<unsigned int>(b1) * 8u);
  if (bs->Read(b2) && b2 > 0) bs->IgnoreBits(static_cast<unsigned int>(b2) * 8u);
  RakNet::StringCompressor::Instance()->DecodeString(info, sizeof(info), bs);
  info[sizeof(info) - 1] = '\0';
  bs->ResetReadPointer();

  dg_standalone::core::on_server_show_dialog(did, dstyle, title, info);
}

class ISAMPFUNCS_Compat {
  public:
  virtual ~ISAMPFUNCS_Compat() = default;
  virtual void AddReceivePacketListener(void (*)(uint8_t, RakNet::BitStream*)) = 0;
  virtual void AddReceiveRawPacketListener(void (*)(RakNet::Packet*)) = 0;
  virtual void AddReceiveIgnoreRPCListener(void (*)(RakNet::Packet*)) = 0;
  virtual void AddReceiveRPCListener(void (*)(int, RakNet::BitStream*)) = 0;
};

void on_amlsamp_receive_rpc(int rpc_id, RakNet::BitStream* bs)
{
  if (rpc_id == RakNet::RPC_ScrShowDialog && bs) parse_show_dialog_bitstream(bs);
}

std::uintptr_t g_samp_start = 0, g_samp_end = 0, g_rci_offset = 0;

monethook::hook<bool(RakClientInterface*, int*, RakNet::BitStream*, RakNet::PacketPriority, RakNet::PacketReliability, char, bool, RakNet::NetworkID, RakNet::BitStream*)> o_samp_rci_rpc;
bool h_samp_rci_rpc(RakClientInterface* self, int* uniqueID, RakNet::BitStream* bs, RakNet::PacketPriority prio, RakNet::PacketReliability rel, char ch, bool ts, RakNet::NetworkID nid, RakNet::BitStream* reply)
{
  if (uniqueID && *uniqueID == RakNet::RPC_DialogResponse) {
    std::uint16_t did = 0;
    if (bs) { bs->ResetReadPointer(); bs->Read(did); bs->ResetReadPointer(); }
    dg_standalone::core::on_client_dialog_response(did);
  }
  return o_samp_rci_rpc(self, uniqueID, bs, prio, rel, ch, ts, nid, reply);
}

RakNet::Packet* create_samp_packet(const RakNet::BitStream* bs)
{
  if (!bs) return nullptr;
  const int raw_bytes = bs->GetNumberOfBytesUsed();
  const int raw_bits = bs->GetNumberOfBitsUsed();
  if (raw_bytes < 0 || raw_bits < 0) return nullptr;
  const std::size_t bytes = static_cast<std::size_t>(raw_bytes);
  auto* pkt = static_cast<RakNet::Packet*>(std::malloc(sizeof(RakNet::Packet) + bytes));
  if (!pkt) return nullptr;
  pkt->data = reinterpret_cast<unsigned char*>(pkt) + sizeof(RakNet::Packet);
  if (bytes > 0) std::memcpy(pkt->data, bs->GetData(), bytes);
  pkt->length = static_cast<unsigned int>(bytes);
  pkt->playerId = RakNet::UNASSIGNED_PLAYER_ID;
  pkt->playerIndex = RakNet::UNASSIGNED_PLAYER_INDEX;
  pkt->bitSize = static_cast<unsigned int>(raw_bits);
  pkt->deleteData = false;
  return pkt;
}

RakNet::Packet* create_samp_rpc_packet(std::uint8_t rpc_id, RakNet::BitStream* bs)
{
  RakNet::BitStream target;
  target.Write<std::uint8_t>(RakNet::ID_RPC);
  target.Write(rpc_id);
  if (bs != nullptr) {
    bs->SetReadOffset(0);
    const int raw_bits = bs->GetNumberOfBitsUsed();
    target.WriteCompressed<std::uint32_t>(raw_bits > 0 ? static_cast<std::uint32_t>(raw_bits) : 0u);
    target.Write(bs);
  } else {
    target.WriteCompressed<std::uint32_t>(0);
  }
  return create_samp_packet(&target);
}

monethook::hook<RakNet::Packet*(void*)> o_samp_receiveignorerpc;
RakNet::Packet* h_samp_receiveignorerpc(void* self)
{
  g_samp_rx_active.store(true, std::memory_order_relaxed);

  if (dg_standalone::core::has_pending_samp_messages()) {
    std::uint32_t color_rgb = 0xFFAA00u;
    std::string msg;
    if (dg_standalone::core::pop_samp_message(color_rgb, msg)) {
      RakNet::BitStream rpc_bs;
      std::uint32_t rgba = (color_rgb << 8) | 0xFFu;
      std::uint32_t len = static_cast<std::uint32_t>(std::min<std::size_t>(msg.size(), 144));
      rpc_bs.Write(rgba);
      rpc_bs.Write(len);
      if (len > 0) rpc_bs.Write(msg.data(), static_cast<int>(len));
      if (RakNet::Packet* emu = create_samp_rpc_packet(RakNet::RPC_ScrClientMessage, &rpc_bs)) {
        return emu;
      }
    }
  }

  RakNet::Packet* pkt = o_samp_receiveignorerpc(self);
  if (pkt && pkt->data && pkt->length > 2) {
    unsigned int skip = 0;
    if (pkt->data[0] == RakNet::ID_RPC) {
      skip = 1;
    } else if (pkt->data[0] == RakNet::ID_TIMESTAMP && pkt->length >= 7 && pkt->data[5] == RakNet::ID_RPC) {
      skip = 6;
    }
    if (skip > 0 && pkt->length > skip) {
      RakNet::BitStream bs(pkt->data + skip, pkt->length - skip, false);
      std::uint8_t rpc_id = 0;
      std::uint32_t bit_len = 0;
      if (bs.Read(rpc_id) && rpc_id == RakNet::RPC_ScrShowDialog && bs.ReadCompressed(bit_len)) {
        RakNet::BitStream payload;
        if (bit_len > 0 && static_cast<std::uint32_t>(bs.GetNumberOfUnreadBits()) >= bit_len) {
          payload.Write(&bs, static_cast<int>(bit_len));
          parse_show_dialog_bitstream(&payload);
        }
      }
    }
  }
  return pkt;
}

monethook::hook<void*(char*, const char*, int, const char*, const char*)> o_samp_netgame_ctor;
void* h_samp_netgame_ctor(char* self, const char* addr, int port, const char* nick, const char* pass)
{
  void* res = o_samp_netgame_ctor(self, addr, port, nick, pass);
  if (self && g_rci_offset != 0) {
    auto* rci = *reinterpret_cast<RakClientInterface**>(self + g_rci_offset);
    if (rci && rci->vtbl && rci->vtbl->RPC && !o_samp_rci_rpc.applied()) {
      auto rpc_addr = reinterpret_cast<std::uintptr_t>(rci->vtbl->RPC);
      if (rpc_addr >= g_samp_start && rpc_addr < g_samp_end && mark_addr_hooked(rpc_addr)) {
        o_samp_rci_rpc = { rpc_addr, h_samp_rci_rpc };
        o_samp_rci_rpc.apply();
      }
    }
  }
  return res;
}

bool try_hook_samp()
{
  static std::mutex g_samp_hook_mutex;
  std::lock_guard<std::mutex> samp_lock(g_samp_hook_mutex);
  if (g_samp_hooked.load(std::memory_order_acquire) || !dg_standalone::core::hook_samp()) return false;
  RakNet::StringCompressor::AddReference();

  bool amlsamp_ok = false;
  if (void* aml_h = dlopen("libAML.so", RTLD_LAZY | RTLD_NOLOAD)) {
    using GetIface = void* (*)(const char*);
    if (auto gi = reinterpret_cast<GetIface>(dlsym(aml_h, "GetInterface"))) {
      if (auto* amlsamp = reinterpret_cast<ISAMPFUNCS_Compat*>(gi("AMLSAMP"))) {
        amlsamp->AddReceiveRPCListener(on_amlsamp_receive_rpc);
        dg_standalone::core::set_samp_tracker_active(true);
        g_samp_hooked.store(true, std::memory_order_release);
        amlsamp_ok = true;
        dg_standalone::core::log_info("Using AMLSAMP for dialog RPC tracking");
      }
    }
    dlclose(aml_h);
  }

  std::string samp_name = "libsamp.so", rx_pat, ng_pat;
  std::uintptr_t rci_off = 0;
  if (auto cp = dg_standalone::core::get_compat_profile_path(); !cp.empty()) {
    if (std::ifstream ifs(cp); ifs) {
      rapidjson::IStreamWrapper wrap(ifs);
      rapidjson::Document doc;
      if (!doc.ParseStream<rapidjson::kParseCommentsFlag | rapidjson::kParseTrailingCommasFlag>(wrap).HasParseError() && doc.IsObject()) {
        if (doc.HasMember("samp_name") && doc["samp_name"].IsString()) samp_name = doc["samp_name"].GetString();
        if (doc.HasMember("receiveignorerpc_pattern") && doc["receiveignorerpc_pattern"].IsString()) rx_pat = doc["receiveignorerpc_pattern"].GetString();
        if (doc.HasMember("cnetgame_ctor_pattern") && doc["cnetgame_ctor_pattern"].IsString()) ng_pat = doc["cnetgame_ctor_pattern"].GetString();
        if (doc.HasMember("rakclientinterface_netgame_offset") && doc["rakclientinterface_netgame_offset"].IsNumber()) rci_off = static_cast<std::uintptr_t>(doc["rakclientinterface_netgame_offset"].GetDouble());
      }
    }
  }

  std::string samp_path;
  samp_name = to_lower(samp_name);
  {
    std::lock_guard<std::recursive_mutex> lib_lock(monethook::library_map::mutex());
    monethook::library_map::snapshot();
    for (const auto& e : monethook::library_map::get()) {
      std::string l = to_lower(e.first);
      if ((!samp_name.empty() && l.find(samp_name) != std::string::npos) || l.find("libsamp") != std::string::npos
          || l.find("libsampmobile") != std::string::npos || l.find("libarizona") != std::string::npos) {
        samp_path = e.first;
        g_samp_start = e.second.start;
        g_samp_end = e.second.end;
        break;
      }
    }
  }
  if (samp_path.empty()) return amlsamp_ok;

  if (!amlsamp_ok) {
    if (!rx_pat.empty()) {
      auto sr = monethook::scanner::pattern_scan(samp_path, rx_pat);
      if (sr.first == monethook::scanner::result::success && sr.second != 0) {
#ifdef __thumb__
        sr.second |= 1;
#endif
        if (mark_addr_hooked(sr.second)) {
          o_samp_receiveignorerpc = { sr.second, h_samp_receiveignorerpc };
          if (hook_ok(o_samp_receiveignorerpc.apply())) {
            dg_standalone::core::set_samp_tracker_active(true);
            g_samp_hooked.store(true, std::memory_order_release);
            dg_standalone::core::log_info("Hooked ReceiveIgnoreRPC in %s (0x%zx)", samp_path.c_str(), static_cast<std::size_t>(sr.second));
          }
        }
      }
    } else if (void* hs = dlopen(samp_path.c_str(), RTLD_LAZY | RTLD_NOLOAD)) {
      if (void* sym = dlsym(hs, "ReceiveIgnoreRPC")) {
        auto a = reinterpret_cast<std::uintptr_t>(sym);
        if (mark_addr_hooked(a)) {
          o_samp_receiveignorerpc = { a, h_samp_receiveignorerpc };
          if (hook_ok(o_samp_receiveignorerpc.apply())) {
            dg_standalone::core::set_samp_tracker_active(true);
            g_samp_hooked.store(true, std::memory_order_release);
            dg_standalone::core::log_info("Hooked ReceiveIgnoreRPC in %s", samp_path.c_str());
          }
        }
      }
      dlclose(hs);
    }
  }

  if (!ng_pat.empty() && rci_off != 0) {
    auto sn = monethook::scanner::pattern_scan(samp_path, ng_pat);
    if (sn.first == monethook::scanner::result::success && sn.second != 0) {
#ifdef __thumb__
      sn.second |= 1;
#endif
      if (mark_addr_hooked(sn.second)) {
        g_rci_offset = rci_off;
        o_samp_netgame_ctor = { sn.second, h_samp_netgame_ctor };
        o_samp_netgame_ctor.apply();
      }
    }
  }
  return g_samp_hooked.load(std::memory_order_acquire);
}

void watcher_loop()
{
  dg_standalone::core::init();

  // Hook runtime BEFORE disk scan so we never miss early script loads
  try_hook_native_net();
  if (detect_builtin_monetloader_guard()) {
    g_deferred_builtin.store(true, std::memory_order_release);
  } else {
    try_hook_luajit();
    try_hook_samp();
  }

  dg_standalone::core::scan_disk_scripts();

  std::unique_lock<std::mutex> cv_lock(g_watcher_cv_mutex);
  for (int i = 0; i < 400 && !g_stop_requested.load(std::memory_order_acquire); ++i) {
    cv_lock.unlock();
    if (!g_deferred_builtin.load(std::memory_order_acquire) && detect_builtin_monetloader_guard()) {
      g_deferred_builtin.store(true, std::memory_order_release);
      dg_standalone::core::log_info("Built-in guard already active; keeping HTTP and socket hooks enabled");
    }
    if (!g_luajit_hooked.load(std::memory_order_acquire)) try_hook_luajit();
    if (!g_deferred_builtin.load(std::memory_order_acquire) && !g_samp_hooked.load(std::memory_order_acquire)) try_hook_samp();
    if ((i % 20) == 0) try_hook_native_net();

    cv_lock.lock();
    g_watcher_cv.wait_for(cv_lock, std::chrono::milliseconds(i < 100 ? 50 : 250), [] {
      return g_stop_requested.load(std::memory_order_acquire);
    });
  }
}

} // namespace

void dg_standalone::hooks::start_watcher()
{
  std::lock_guard<std::mutex> lock(g_watcher_lifecycle_mutex);
  if (g_watcher_thread.joinable()) return;
  {
    std::lock_guard<std::mutex> cv_lock(g_watcher_cv_mutex);
    g_stop_requested.store(false, std::memory_order_release);
  }
  g_watcher_thread = std::thread(watcher_loop);
}

void dg_standalone::hooks::stop_watcher()
{
  {
    std::lock_guard<std::mutex> cv_lock(g_watcher_cv_mutex);
    g_stop_requested.store(true, std::memory_order_release);
  }
  g_watcher_cv.notify_all();
  std::lock_guard<std::mutex> lock(g_watcher_lifecycle_mutex);
  if (g_watcher_thread.joinable()) g_watcher_thread.join();
}

void dg_standalone::hooks::sendSampMessage(std::string_view msg, std::uint32_t color_rgb)
{
  dg_standalone::core::queue_samp_message(color_rgb, msg);
}
