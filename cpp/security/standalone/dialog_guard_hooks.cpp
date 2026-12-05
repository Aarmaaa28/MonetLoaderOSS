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
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <fstream>
#include <link.h>
#include <mutex>
#include <netdb.h>
#include <netinet/in.h>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/uio.h>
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
        std::uintptr_t seg_end = static_cast<std::uintptr_t>(load_bias + phdr[i].p_vaddr + phdr[i].p_memsz);
        if (seg_end > max_end) max_end = seg_end;
      }
    }
    if (!found_load) return nullptr;
  }

  const ElfW(Dyn)* dyn = nullptr;
  for (ElfW(Half) i = 0; i < phnum; ++i) {
    if (phdr[i].p_type == PT_DYNAMIC && phdr[i].p_memsz >= sizeof(ElfW(Dyn))) {
      std::uintptr_t daddr = static_cast<std::uintptr_t>(load_bias + phdr[i].p_vaddr);
      if (daddr >= lib.base && daddr + sizeof(ElfW(Dyn)) <= max_end) {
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
    if ((sym->st_info & 0xfu) == 10u) return nullptr; // Skip STT_GNU_IFUNC resolver stubs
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

// Namespace-safe symbol resolver: resolves directly from ELF phdr/dynsym in memory first,
// avoiding unnecessary dlopen() calls that can log linker-namespace warnings on Android 7+.
struct lib_sym_lookup {
  const elf_lib_entry* lib { nullptr };
  void* dl_handle { nullptr };
  bool dl_tried { false };

  explicit lib_sym_lookup(const elf_lib_entry& entry) : lib(&entry) {}
  ~lib_sym_lookup()
  {
    if (dl_handle) dlclose(dl_handle);
  }
  lib_sym_lookup(const lib_sym_lookup&) = delete;
  lib_sym_lookup& operator=(const lib_sym_lookup&) = delete;

  void* find(const char* name, bool allow_dlopen_fallback = false)
  {
    if (lib) {
      if (void* s = elf_resolve_symbol_mem(*lib, name)) return s;
    }
    if (allow_dlopen_fallback) {
      if (!dl_tried && lib) {
        dl_tried = true;
        dl_handle = dlopen(lib->path.c_str(), RTLD_LAZY | RTLD_NOLOAD);
        if (!dl_handle) {
          std::string base = lib_basename(lib->path);
          if (!base.empty() && base != lib->path) {
            dl_handle = dlopen(base.c_str(), RTLD_LAZY | RTLD_NOLOAD);
          }
        }
      }
      if (dl_handle) return dlsym(dl_handle, name);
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
  void (*pushnil)(lua_State*) = nullptr;
  void (*pushboolean)(lua_State*, int) = nullptr;
  void (*pushinteger)(lua_State*, lua_Integer) = nullptr;
  void (*pushlstring)(lua_State*, const char*, size_t) = nullptr;
  void (*pushstring)(lua_State*, const char*) = nullptr;
  void (*pushvalue)(lua_State*, int) = nullptr;
  void (*pushcclosure)(lua_State*, lua_CFunction, int) = nullptr;
  void (*getfield)(lua_State*, int, const char*) = nullptr;
  void (*setfield)(lua_State*, int, const char*) = nullptr;
  void (*rawset)(lua_State*, int) = nullptr;
  void (*createtable)(lua_State*, int, int) = nullptr;
  int (*getmetatable)(lua_State*, int) = nullptr;
  int (*setmetatable)(lua_State*, int) = nullptr;
  int (*pcall)(lua_State*, int, int, int) = nullptr;
  void (*call)(lua_State*, int, int) = nullptr;
  int (*resume)(lua_State*, int) = nullptr;
} g_lua;

std::mutex g_states_mutex;
std::unordered_map<lua_State*, std::string> g_guarded_states;
std::unordered_map<lua_State*, int> g_early_probe_count;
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

bool has_lua_dialog_api()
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
  if (!L || !has_lua_dialog_api()) return {};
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
  if (L && !g_in_lua_guard && has_lua_dialog_api()) {
    scope_bool_guard guard(g_in_lua_guard);
    std::string resolved = resolve_this_script_label(L);
    if (!resolved.empty()) return resolved;
  }
  return cached.empty() ? std::string("unknown script") : cached;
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
  if (lbl.empty() && !g_in_lua_guard && has_lua_dialog_api()) {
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
  if (lbl.empty() && !g_in_lua_guard && has_lua_dialog_api()) {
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
  if (!L || g_in_lua_guard || !has_lua_dialog_api()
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
  if (!L || !has_lua_dialog_api() || !dg_standalone::core::unload_suspicious_scripts() || g_in_lua_guard) return;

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

// ------ SA-MP Dialog API Guards (No Module Wrappers) ------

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

void install_lua_dialog_guards(lua_State* L, std::string_view label, bool from_chunk_load = false)
{
  if (!L || g_in_lua_guard || !dg_standalone::core::is_enabled()) return;
  if (is_state_guard_cached(L)) return;

  std::string clean_label = strip_chunk_prefix(label);
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    if (g_fully_guarded_states.count(L) > 0) {
      if (!is_generic_state_label(clean_label)) {
        auto it = g_guarded_states.find(L);
        if (it == g_guarded_states.end() || is_generic_state_label(it->second)) {
          g_guarded_states[L] = clean_label;
          g_script_states[clean_label] = L;
          g_script_states["@" + clean_label] = L;
        }
      }
      cache_guarded_state(L);
      return;
    }
    if (g_guarded_states.size() > 512) {
      g_guarded_states.clear();
      g_early_probe_count.clear();
      g_fully_guarded_states.clear();
      g_state_disk_inspected.clear();
      g_script_states.clear();
    }
    auto it = g_guarded_states.find(L);
    if (it == g_guarded_states.end() || (!is_generic_state_label(clean_label) && is_generic_state_label(it->second))) {
      g_guarded_states[L] = clean_label;
      if (!is_generic_state_label(clean_label)) {
        g_script_states[clean_label] = L;
        g_script_states["@" + clean_label] = L;
      }
    }
  }

  if (!has_lua_dialog_api()) return;

  int saved_top = 0;
  std::string resolved_label = clean_label;
  bool has_ev = false, has_dlg = false, is_trusted_or_lib = false;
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
    if (g_lua.type(L, -1) == LUA_TFUNCTION) {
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
      g_lua.getfield(L, LUA_GLOBALSINDEX, "addEventHandler");
      has_ev = (g_lua.type(L, -1) == LUA_TFUNCTION);
      g_lua.settop(L, saved_top);
      g_lua.getfield(L, LUA_GLOBALSINDEX, "sampHasDialogRespond");
      has_dlg = (g_lua.type(L, -1) == LUA_TFUNCTION);
      g_lua.settop(L, saved_top);

      if (has_ev || has_dlg) {
        auto wrap_global = [&](const char* name, lua_CFunction fn) {
          g_lua.getfield(L, LUA_GLOBALSINDEX, name);
          if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != fn)) {
            g_lua.pushcclosure(L, fn, 1);
            g_lua.setfield(L, LUA_GLOBALSINDEX, name);
          } else {
            g_lua.settop(L, saved_top);
          }
        };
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

  bool ready_to_finalize = (has_ev || has_dlg) || (is_effil_child && from_chunk_load);
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    if (!ready_to_finalize && ++g_early_probe_count[L] >= 32) {
      ready_to_finalize = true;
    }
    if (ready_to_finalize) {
      g_fully_guarded_states.insert(L);
      g_early_probe_count.erase(L);
      cache_guarded_state(L);
    }
  }
  if (ready_to_finalize && !is_generic_state_label(resolved_label)) {
    dg_standalone::core::log_info("Attached dialog guards to %s (state=%p)",
        resolved_label.c_str(), static_cast<void*>(L));
  }
}

// ------ LuaJIT Hook Trampolines (Load + State/Coroutine Lifecycle Only) ------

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
  if (!dg_standalone::core::is_lib_path(label)
      && (sha256_hex.empty() || !dg_standalone::core::is_chunk_trusted(label, sha256_hex))) {
    install_lua_dialog_guards(L, label, true);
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
    install_lua_dialog_guards(L, "lua_pcall");
  }
  flush_pending_unload(L);
  flush_pending_samp_messages(L);
  int rc = 0;
  {
    active_lua_state_guard active_guard(L);
    rc = o_lua_pcall(L, nargs, nresults, errfunc);
  }
  if (!g_in_lua_guard && L) flush_pending_unload(L);
  return rc;
}

monethook::hook<int(lua_State*, int)> o_lua_resume;
int h_lua_resume(lua_State* L, int narg)
{
  ensure_coroutine_linked(L);
  if (!g_in_lua_guard && L && !is_state_guard_cached(L)) {
    install_lua_dialog_guards(L, "lua_resume");
  }
  flush_pending_unload(L);
  flush_pending_samp_messages(L);
  int rc = 0;
  {
    active_lua_state_guard active_guard(L);
    rc = o_lua_resume(L, narg);
  }
  if (!g_in_lua_guard && L && rc != LUA_YIELD) flush_pending_unload(L);
  return rc;
}

monethook::hook<void(lua_State*, int, int)> o_lua_call;
void h_lua_call(lua_State* L, int nargs, int nresults)
{
  ensure_coroutine_linked(L);
  if (!g_in_lua_guard && L && !is_state_guard_cached(L)) {
    install_lua_dialog_guards(L, "lua_call");
  }
  flush_pending_unload(L);
  flush_pending_samp_messages(L);
  {
    active_lua_state_guard active_guard(L);
    o_lua_call(L, nargs, nresults);
  }
  if (!g_in_lua_guard && L) flush_pending_unload(L);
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
      bool fb = (pass == 0);
      auto find_sym = [&](const char* name) -> void* { return sym.find(name, fb); };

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
      g_lua.pushnil = reinterpret_cast<decltype(g_lua.pushnil)>(find_sym("lua_pushnil"));
      g_lua.pushboolean = reinterpret_cast<decltype(g_lua.pushboolean)>(find_sym("lua_pushboolean"));
      g_lua.pushinteger = reinterpret_cast<decltype(g_lua.pushinteger)>(find_sym("lua_pushinteger"));
      g_lua.pushlstring = reinterpret_cast<decltype(g_lua.pushlstring)>(find_sym("lua_pushlstring"));
      g_lua.pushstring = reinterpret_cast<decltype(g_lua.pushstring)>(find_sym("lua_pushstring"));
      g_lua.pushvalue = reinterpret_cast<decltype(g_lua.pushvalue)>(find_sym("lua_pushvalue"));
      g_lua.pushcclosure = reinterpret_cast<decltype(g_lua.pushcclosure)>(find_sym("lua_pushcclosure"));
      g_lua.getfield = reinterpret_cast<decltype(g_lua.getfield)>(find_sym("lua_getfield"));
      g_lua.setfield = reinterpret_cast<decltype(g_lua.setfield)>(find_sym("lua_setfield"));
      g_lua.rawset = reinterpret_cast<decltype(g_lua.rawset)>(find_sym("lua_rawset"));
      g_lua.createtable = reinterpret_cast<decltype(g_lua.createtable)>(find_sym("lua_createtable"));
      g_lua.getmetatable = reinterpret_cast<decltype(g_lua.getmetatable)>(find_sym("lua_getmetatable"));
      g_lua.setmetatable = reinterpret_cast<decltype(g_lua.setmetatable)>(find_sym("lua_setmetatable"));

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
      if (g_lua.close && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.close))) {
        o_lua_close = { reinterpret_cast<std::uintptr_t>(g_lua.close), h_lua_close };
        o_lua_close.apply();
      }

      if (any_hooked) {
        g_luajit_hooked.store(true, std::memory_order_release);
        dg_standalone::core::log_info("Hooked LuaJIT in %s (loadx=%p, load=%p, pcall=%p, resume=%p, call=%p)",
            entry.path.c_str(), reinterpret_cast<void*>(g_lua.loadx),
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

// ------ Complete Native Network & TLS Interception ------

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

struct conn_state {
  std::string host {};
  std::string lua_ctx {};
  std::string stream_buf {};
  std::uintptr_t linked_key { 0 };
  int tls_hint { -1 };
  bool is_http2 { false };
};

std::mutex g_conn_mutex;
std::unordered_map<std::uintptr_t, conn_state> g_conns;
std::atomic<std::size_t> g_pending_streams_count { 0 };

thread_local int tl_tls_write_depth = 0;
thread_local int tl_net_hook_depth = 0;

conn_state& ensure_conn_locked(std::uintptr_t key)
{
  if (g_conns.size() > 2048) {
    g_conns.clear();
    g_pending_streams_count.store(0, std::memory_order_release);
  }
  return g_conns[key];
}

void set_conn_host(std::uintptr_t key, std::string_view host, int tls_hint = -1)
{
  if (!key) return;
  std::lock_guard<std::mutex> lock(g_conn_mutex);
  auto& cs = ensure_conn_locked(key);
  if (!host.empty()) cs.host.assign(host);
  if (tls_hint >= 0) cs.tls_hint = tls_hint;
}

void set_conn_lua_attr(std::uintptr_t key, std::string_view ctx)
{
  if (!key || ctx.empty()) return;
  std::lock_guard<std::mutex> lock(g_conn_mutex);
  ensure_conn_locked(key).lua_ctx.assign(ctx);
}

void link_conn_keys(std::uintptr_t primary_key, std::uintptr_t secondary_key, int tls_hint = 1)
{
  if (!primary_key || !secondary_key || primary_key == secondary_key) return;
  std::lock_guard<std::mutex> lock(g_conn_mutex);
  auto& sec = ensure_conn_locked(secondary_key);
  sec.linked_key = primary_key;
  if (tls_hint >= 0) sec.tls_hint = tls_hint;
  auto& pri = ensure_conn_locked(primary_key);
  if (tls_hint >= 0 && pri.tls_hint < 0) pri.tls_hint = tls_hint;
  if (pri.host.empty() && !sec.host.empty()) pri.host = sec.host;
  else if (!pri.host.empty() && sec.host.empty()) sec.host = pri.host;
  if (pri.lua_ctx.empty() && !sec.lua_ctx.empty()) pri.lua_ctx = sec.lua_ctx;
  else if (!pri.lua_ctx.empty() && sec.lua_ctx.empty()) sec.lua_ctx = pri.lua_ctx;
}

std::uintptr_t resolve_conn_key_locked(std::uintptr_t key)
{
  for (int i = 0; i < 4 && key; ++i) {
    auto it = g_conns.find(key);
    if (it == g_conns.end() || it->second.linked_key == 0 || it->second.linked_key == key) break;
    key = it->second.linked_key;
  }
  return key;
}

void duplicate_fd_conn(int oldfd, int newfd)
{
  if (oldfd < 0 || newfd < 0 || oldfd == newfd) return;
  if (!is_fd_tracked(oldfd)) {
    clear_fd_tracked(newfd);
    return;
  }
  mark_fd_tracked(newfd);
  std::uintptr_t old_key = static_cast<std::uintptr_t>(oldfd) + 1u;
  std::uintptr_t new_key = static_cast<std::uintptr_t>(newfd) + 1u;
  std::lock_guard<std::mutex> lock(g_conn_mutex);
  if (auto it = g_conns.find(old_key); it != g_conns.end()) {
    conn_state copy = it->second;
    copy.stream_buf.clear();
    ensure_conn_locked(new_key) = std::move(copy);
  }
}

bool get_conn_lua_attr(std::uintptr_t key, std::string& ctx_out)
{
  if (!key) return false;
  std::lock_guard<std::mutex> lock(g_conn_mutex);
  std::uintptr_t rkey = resolve_conn_key_locked(key);
  if (auto it = g_conns.find(rkey); it != g_conns.end() && !it->second.lua_ctx.empty()) {
    ctx_out = it->second.lua_ctx;
    return true;
  }
  return false;
}

std::string get_conn_host(std::uintptr_t key)
{
  if (!key) return {};
  std::lock_guard<std::mutex> lock(g_conn_mutex);
  std::uintptr_t rkey = resolve_conn_key_locked(key);
  if (auto it = g_conns.find(rkey); it != g_conns.end()) return it->second.host;
  return {};
}

bool get_conn_is_tls(std::uintptr_t key, bool default_tls)
{
  if (!key) return default_tls;
  std::lock_guard<std::mutex> lock(g_conn_mutex);
  std::uintptr_t rkey = resolve_conn_key_locked(key);
  if (auto it = g_conns.find(rkey); it != g_conns.end() && it->second.tls_hint >= 0) {
    return it->second.tls_hint != 0;
  }
  return default_tls;
}

void clear_conn_state(std::uintptr_t key)
{
  if (!key) return;
  std::lock_guard<std::mutex> lock(g_conn_mutex);
  if (auto it = g_conns.find(key); it != g_conns.end()) {
    if (!it->second.stream_buf.empty() && g_pending_streams_count.load(std::memory_order_relaxed) > 0) {
      g_pending_streams_count.fetch_sub(1, std::memory_order_relaxed);
    }
    g_conns.erase(it);
  }
  for (auto it = g_conns.begin(); it != g_conns.end();) {
    if (it->second.linked_key == key) {
      if (!it->second.stream_buf.empty() && g_pending_streams_count.load(std::memory_order_relaxed) > 0) {
        g_pending_streams_count.fetch_sub(1, std::memory_order_relaxed);
      }
      it = g_conns.erase(it);
    } else {
      ++it;
    }
  }
}

bool has_pending_stream_for_key(std::uintptr_t key)
{
  if (!key || g_pending_streams_count.load(std::memory_order_acquire) == 0) return false;
  std::lock_guard<std::mutex> lock(g_conn_mutex);
  std::uintptr_t rkey = resolve_conn_key_locked(key);
  auto it = g_conns.find(rkey);
  return it != g_conns.end() && !it->second.stream_buf.empty();
}

std::string extract_tls_client_hello_sni(const void* buf, std::size_t len)
{
  if (!buf || len < 44) return {};
  const auto* p = static_cast<const unsigned char*>(buf);
  if (p[0] != 0x16 || p[1] != 0x03 || p[2] > 0x04) return {};
  std::size_t rec_len = (static_cast<std::size_t>(p[3]) << 8) | p[4];
  std::size_t end = std::min<std::size_t>(len, 5u + rec_len);
  if (end < 44 || p[5] != 0x01) return {};

  std::size_t pos = 9 + 2 + 32;
  if (pos + 1 > end) return {};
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

bool fast_looks_like_http_or_h2(const void* buf, std::size_t len, bool& is_h2_out)
{
  is_h2_out = false;
  if (!buf || len < 8) return false;
  const auto* u = static_cast<const std::uint8_t*>(buf);
  if (len >= 24 && std::memcmp(buf, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) == 0) {
    is_h2_out = true;
    return true;
  }
  if (len >= 9 && u[0] == 0x00u && u[3] <= 0x09u) {
    std::uint32_t flen = (static_cast<std::uint32_t>(u[0]) << 16)
        | (static_cast<std::uint32_t>(u[1]) << 8)
        | static_cast<std::uint32_t>(u[2]);
    if (flen <= 32768u && 9u + flen <= len) {
      is_h2_out = true;
      return true;
    }
  }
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

  bool is_h2 = false;
  bool has_req = fast_looks_like_http_or_h2(buf, len, is_h2);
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
  if (!has_req && !has_marker && !may_be_split_chunk
      && (!conn_key || g_pending_streams_count.load(std::memory_order_acquire) == 0)) {
    return false;
  }

  constexpr std::size_t kMaxPendingHttp = 65536;
  std::string_view sv(static_cast<const char*>(buf), std::min<std::size_t>(len, kMaxPendingHttp));
  std::string host;
  std::string combined;
  {
    std::lock_guard<std::mutex> lock(g_conn_mutex);
    std::uintptr_t rkey = resolve_conn_key_locked(conn_key);
    auto it = (rkey != 0) ? g_conns.find(rkey) : g_conns.end();
    if (it != g_conns.end()) host = it->second.host;

    if (has_req && !is_h2) {
      if (rkey != 0) {
        auto& cs = ensure_conn_locked(rkey);
        if (cs.stream_buf.empty()) g_pending_streams_count.fetch_add(1, std::memory_order_relaxed);
        cs.stream_buf.assign(sv.data(), sv.size());
        cs.is_http2 = false;
      }
      combined.assign(sv);
    } else if (rkey != 0 && it != g_conns.end() && !it->second.stream_buf.empty()) {
      auto& cs = it->second;
      if (is_h2) cs.is_http2 = true;
      if (!cs.is_http2 && cs.stream_buf.size() + sv.size() > kMaxPendingHttp && cs.stream_buf.size() > 2048) {
        std::string prefix = cs.stream_buf.substr(0, 2048);
        std::size_t keep_tail = std::min<std::size_t>(cs.stream_buf.size() - 2048, 16384);
        std::string tail = cs.stream_buf.substr(cs.stream_buf.size() - keep_tail);
        cs.stream_buf = prefix + "\n" + tail;
      }
      std::size_t rem = (cs.stream_buf.size() < kMaxPendingHttp) ? (kMaxPendingHttp - cs.stream_buf.size()) : 0;
      if (rem > 0) cs.stream_buf.append(sv.data(), std::min<std::size_t>(sv.size(), rem));
      combined = cs.stream_buf;
    } else if (has_req || has_marker || may_be_split_chunk) {
      if (rkey != 0) {
        auto& cs = ensure_conn_locked(rkey);
        if (cs.stream_buf.empty()) g_pending_streams_count.fetch_add(1, std::memory_order_relaxed);
        cs.stream_buf.assign(sv.data(), sv.size());
        if (is_h2) cs.is_http2 = true;
      }
      if (!has_req && !has_marker) return false;
      combined.assign(sv);
    } else {
      return false;
    }
  }

  return handle_eps(dg_standalone::core::analyze_http_payload(combined, host, is_tls, layer));
}

bool active_monetloader_script(lua_State*& out_L, std::string& out_ctx)
{
  lua_State* L = tl_active_lua_state;
  if (!L) return false;
  out_L = L;
  out_ctx = get_state_label(L);
  if (dg_standalone::core::is_chunk_trusted(out_ctx, "")) return false;
  return true;
}

bool should_inspect_native_fd_send(int fd, const void* buf, std::size_t len,
    lua_State*& out_L, std::string& out_ctx)
{
  if (active_monetloader_script(out_L, out_ctx)) return true;
  if (fd >= 0 && is_fd_tracked(fd)) {
    std::uintptr_t key = static_cast<std::uintptr_t>(fd) + 1u;
    out_L = nullptr;
    if (get_conn_lua_attr(key, out_ctx)) return true;
    if (buf && len > 0) {
      bool is_h2 = false;
      std::string sni = (len >= 8) ? extract_tls_client_hello_sni(buf, len) : std::string();
      if ((!sni.empty() && is_high_risk_dns_host(to_lower(sni)) && !dg_standalone::core::is_sni_host_trusted(sni))
          || fast_contains_webhook_or_embed(buf, len)
          || fast_looks_like_http_or_h2(buf, len, is_h2)
          || has_pending_stream_for_key(key)) {
        out_ctx = "native_bg";
        return true;
      }
    }
  }
  return false;
}

bool inspect_tls_write(void* obj, const void* buf, std::size_t len, std::string_view layer, bool is_tls = true)
{
  if (!buf || len == 0) return false;
  lua_State* L = nullptr;
  std::string ctx;
  std::uintptr_t key = reinterpret_cast<std::uintptr_t>(obj);
  if (!active_monetloader_script(L, ctx)) {
    bool is_h2 = false;
    std::string host = get_conn_host(key);
    bool risk_host = !host.empty() && is_high_risk_dns_host(to_lower(host)) && !dg_standalone::core::is_sni_host_trusted(host);
    if (!risk_host
        && !get_conn_lua_attr(key, ctx)
        && !fast_contains_webhook_or_embed(buf, len)
        && !fast_looks_like_http_or_h2(buf, len, is_h2)
        && !has_pending_stream_for_key(key)
        && extract_tls_client_hello_sni(buf, len).empty()) {
      return false;
    }
    L = nullptr;
    if (ctx.empty()) ctx = "native_bg";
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

// ------ Multi-Instance Native TLS Hooks (OpenSSL/BoringSSL/LibreSSL, mbedTLS, wolfSSL, GnuTLS, NSPR) ------

template <std::size_t Slot>
struct ssl_slots {
  static inline monethook::hook<int(void*, const void*, int)> o_write {};
  static inline monethook::hook<int(void*, const void*, size_t, size_t*)> o_write_ex {};
  static inline monethook::hook<int(void*, const void*, size_t, std::uint64_t, size_t*)> o_write_ex2 {};
  static inline monethook::hook<int(void*, int)> o_set_fd {};
  static inline monethook::hook<int(void*, int)> o_set_rfd {};
  static inline monethook::hook<int(void*, int)> o_set_wfd {};
  static inline monethook::hook<void(void*, void*, void*)> o_set_bio {};
  static inline monethook::hook<void(void*, void*)> o_set0_wbio {};
  static inline monethook::hook<int(void*)> o_connect {};
  static inline monethook::hook<int(void*)> o_do_handshake {};
  static inline monethook::hook<int(void*, const void*, int)> o_bio_write {};
  static inline monethook::hook<int(void*, const void*, size_t, size_t*)> o_bio_write_ex {};
  static inline monethook::hook<long(void*, int, long, void*)> o_ctrl {};
  static inline monethook::hook<int(void*, const char*)> o_sni {};
  static inline monethook::hook<void(void*)> o_free {};
  static inline const char* (*fn_get_servername)(const void*, int) = nullptr;

  static void record_fd_link(void* ssl, int fd)
  {
    if (!ssl || fd < 0) return;
    mark_fd_tracked(fd);
    std::uintptr_t ssl_key = reinterpret_cast<std::uintptr_t>(ssl);
    std::uintptr_t fd_key = static_cast<std::uintptr_t>(fd) + 1u;
    link_conn_keys(ssl_key, fd_key, 1);
    if (lua_State* L = tl_active_lua_state) {
      set_conn_lua_attr(ssl_key, get_state_label(L));
    }
  }

  static void sync_sni_from_ssl(void* ssl)
  {
    if (!ssl || !fn_get_servername) return;
    if (const char* sni = fn_get_servername(ssl, 0); sni && *sni) {
      set_conn_host(reinterpret_cast<std::uintptr_t>(ssl), sni, 1);
    }
  }

  static int h_write(void* ssl, const void* buf, int num)
  {
    scope_depth_guard tg(tl_tls_write_depth);
    sync_sni_from_ssl(ssl);
    if (num > 0 && inspect_tls_write(ssl, buf, static_cast<std::size_t>(num), "runtime_tls")) {
      errno = EACCES;
      return -1;
    }
    return o_write(ssl, buf, num);
  }
  static int h_write_ex(void* ssl, const void* buf, size_t num, size_t* written)
  {
    scope_depth_guard tg(tl_tls_write_depth);
    sync_sni_from_ssl(ssl);
    if (num > 0 && inspect_tls_write(ssl, buf, num, "runtime_tls_ex")) {
      if (written) *written = 0;
      errno = EACCES;
      return 0;
    }
    return o_write_ex(ssl, buf, num, written);
  }
  static int h_write_ex2(void* ssl, const void* buf, size_t num, std::uint64_t flags, size_t* written)
  {
    scope_depth_guard tg(tl_tls_write_depth);
    sync_sni_from_ssl(ssl);
    if (num > 0 && inspect_tls_write(ssl, buf, num, "runtime_tls_ex2")) {
      if (written) *written = 0;
      errno = EACCES;
      return 0;
    }
    return o_write_ex2(ssl, buf, num, flags, written);
  }
  static int h_set_fd(void* ssl, int fd) { record_fd_link(ssl, fd); return o_set_fd(ssl, fd); }
  static int h_set_rfd(void* ssl, int fd) { record_fd_link(ssl, fd); return o_set_rfd(ssl, fd); }
  static int h_set_wfd(void* ssl, int fd) { record_fd_link(ssl, fd); return o_set_wfd(ssl, fd); }
  static void h_set_bio(void* ssl, void* rbio, void* wbio)
  {
    if (ssl && wbio) link_conn_keys(reinterpret_cast<std::uintptr_t>(ssl), reinterpret_cast<std::uintptr_t>(wbio), 1);
    o_set_bio(ssl, rbio, wbio);
  }
  static void h_set0_wbio(void* ssl, void* wbio)
  {
    if (ssl && wbio) link_conn_keys(reinterpret_cast<std::uintptr_t>(ssl), reinterpret_cast<std::uintptr_t>(wbio), 1);
    o_set0_wbio(ssl, wbio);
  }
  static int h_connect(void* ssl)
  {
    sync_sni_from_ssl(ssl);
    if (ssl && tl_active_lua_state) {
      set_conn_lua_attr(reinterpret_cast<std::uintptr_t>(ssl), get_state_label(tl_active_lua_state));
    }
    return o_connect(ssl);
  }
  static int h_do_handshake(void* ssl)
  {
    sync_sni_from_ssl(ssl);
    if (ssl && tl_active_lua_state) {
      set_conn_lua_attr(reinterpret_cast<std::uintptr_t>(ssl), get_state_label(tl_active_lua_state));
    }
    return o_do_handshake(ssl);
  }
  static int h_bio_write(void* bio, const void* buf, int num)
  {
    if (tl_tls_write_depth == 0 && num > 0 && inspect_tls_write(bio, buf, static_cast<std::size_t>(num), "runtime_bio")) {
      errno = EACCES;
      return -1;
    }
    return o_bio_write(bio, buf, num);
  }
  static int h_bio_write_ex(void* bio, const void* buf, size_t num, size_t* written)
  {
    if (tl_tls_write_depth == 0 && num > 0 && inspect_tls_write(bio, buf, num, "runtime_bio_ex")) {
      if (written) *written = 0;
      errno = EACCES;
      return 0;
    }
    return o_bio_write_ex(bio, buf, num, written);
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

template <std::size_t Slot>
struct mbed_slots {
  static inline monethook::hook<int(void*, const unsigned char*, size_t)> o_write {};
  static inline monethook::hook<int(void*, const char*)> o_set_hostname {};
  static inline monethook::hook<void(void*)> o_free {};

  static int h_write(void* ssl, const unsigned char* buf, size_t num)
  {
    scope_depth_guard tg(tl_tls_write_depth);
    if (num > 0 && inspect_tls_write(ssl, buf, num, "runtime_mbedtls")) {
      return -0x004E; // MBEDTLS_ERR_NET_SEND_FAILED
    }
    return o_write(ssl, buf, num);
  }
  static int h_set_hostname(void* ssl, const char* host)
  {
    if (ssl && host) set_conn_host(reinterpret_cast<std::uintptr_t>(ssl), host, 1);
    return o_set_hostname(ssl, host);
  }
  static void h_free(void* ssl)
  {
    clear_conn_state(reinterpret_cast<std::uintptr_t>(ssl));
    o_free(ssl);
  }
};

template <std::size_t Slot>
struct wolf_slots {
  static inline monethook::hook<int(void*, const void*, int)> o_write {};
  static inline monethook::hook<int(void*, const void*, size_t, size_t*)> o_write_ex {};
  static inline monethook::hook<int(void*, const void*, int, int)> o_send {};
  static inline monethook::hook<int(void*, unsigned char, const void*, unsigned short)> o_use_sni {};
  static inline monethook::hook<int(void*, int)> o_set_fd {};
  static inline monethook::hook<void(void*)> o_free {};

  static int h_write(void* ssl, const void* buf, int sz)
  {
    scope_depth_guard tg(tl_tls_write_depth);
    if (sz > 0 && inspect_tls_write(ssl, buf, static_cast<std::size_t>(sz), "runtime_wolfssl")) return -1;
    return o_write(ssl, buf, sz);
  }
  static int h_write_ex(void* ssl, const void* buf, size_t sz, size_t* written)
  {
    scope_depth_guard tg(tl_tls_write_depth);
    if (sz > 0 && inspect_tls_write(ssl, buf, sz, "runtime_wolfssl_ex")) {
      if (written) *written = 0;
      return 0;
    }
    return o_write_ex(ssl, buf, sz, written);
  }
  static int h_send(void* ssl, const void* buf, int sz, int flags)
  {
    scope_depth_guard tg(tl_tls_write_depth);
    if (sz > 0 && inspect_tls_write(ssl, buf, static_cast<std::size_t>(sz), "runtime_wolfssl_send")) return -1;
    return o_send(ssl, buf, sz, flags);
  }
  static int h_use_sni(void* ssl, unsigned char type, const void* data, unsigned short size)
  {
    if (ssl && type == 0 && data && size > 0) {
      set_conn_host(reinterpret_cast<std::uintptr_t>(ssl), std::string_view(static_cast<const char*>(data), size), 1);
    }
    return o_use_sni(ssl, type, data, size);
  }
  static int h_set_fd(void* ssl, int fd)
  {
    if (ssl && fd >= 0) {
      mark_fd_tracked(fd);
      link_conn_keys(reinterpret_cast<std::uintptr_t>(ssl), static_cast<std::uintptr_t>(fd) + 1u, 1);
    }
    return o_set_fd(ssl, fd);
  }
  static void h_free(void* ssl)
  {
    clear_conn_state(reinterpret_cast<std::uintptr_t>(ssl));
    o_free(ssl);
  }
};

template <std::size_t Slot>
struct gnutls_slots {
  static inline monethook::hook<ssize_t(void*, const void*, size_t)> o_record_send {};
  static inline monethook::hook<int(void*, int, const void*, size_t)> o_server_name_set {};
  static inline monethook::hook<void(void*)> o_deinit {};

  static ssize_t h_record_send(void* session, const void* data, size_t data_size)
  {
    scope_depth_guard tg(tl_tls_write_depth);
    if (data_size > 0 && inspect_tls_write(session, data, data_size, "runtime_gnutls")) {
      errno = EACCES;
      return -1;
    }
    return o_record_send(session, data, data_size);
  }
  static int h_server_name_set(void* session, int type, const void* name, size_t name_length)
  {
    if (session && type == 1 && name && name_length > 0) {
      set_conn_host(reinterpret_cast<std::uintptr_t>(session),
          std::string_view(static_cast<const char*>(name), name_length), 1);
    }
    return o_server_name_set(session, type, name, name_length);
  }
  static void h_deinit(void* session)
  {
    clear_conn_state(reinterpret_cast<std::uintptr_t>(session));
    o_deinit(session);
  }
};

template <std::size_t Slot>
struct nspr_slots {
  static inline monethook::hook<std::int32_t(void*, const void*, std::int32_t)> o_pr_write {};
  static inline monethook::hook<std::int32_t(void*, const void*, std::int32_t, int, std::uint32_t)> o_pr_send {};

  static std::int32_t h_pr_write(void* fd, const void* buf, std::int32_t amount)
  {
    scope_depth_guard tg(tl_tls_write_depth);
    if (amount > 0 && inspect_tls_write(fd, buf, static_cast<std::size_t>(amount), "runtime_nspr", false)) return -1;
    return o_pr_write(fd, buf, amount);
  }
  static std::int32_t h_pr_send(void* fd, const void* buf, std::int32_t amount, int flags, std::uint32_t timeout)
  {
    scope_depth_guard tg(tl_tls_write_depth);
    if (amount > 0 && inspect_tls_write(fd, buf, static_cast<std::size_t>(amount), "runtime_nspr", false)) return -1;
    return o_pr_send(fd, buf, amount, flags, timeout);
  }
};

// ------ libcurl Multi-Instance Hooks ------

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

bool has_http_scheme_ci(std::string_view sv)
{
  if (sv.size() >= 7 && (sv[0] == 'h' || sv[0] == 'H') && (sv[1] == 't' || sv[1] == 'T')
      && (sv[2] == 't' || sv[2] == 'T') && (sv[3] == 'p' || sv[3] == 'P')) {
    if (sv[4] == ':' && sv[5] == '/' && sv[6] == '/') return true;
    if (sv.size() >= 8 && (sv[4] == 's' || sv[4] == 'S') && sv[5] == ':' && sv[6] == '/' && sv[7] == '/') return true;
  }
  return false;
}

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

template <std::size_t Slot>
struct curl_slots {
  static inline monethook::hook<int(void*, int, std::uintptr_t, std::uintptr_t)> o_setopt {};
  static inline monethook::hook<int(void*)> o_perform {};
  static inline monethook::hook<int(void*, void*)> o_multi_add {};
  static inline monethook::hook<void(void*)> o_cleanup {};
  static inline monethook::hook<void(void*)> o_reset {};

  static int h_setopt(void* curl, int option, std::uintptr_t a1, std::uintptr_t a2)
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
    return o_setopt(curl, option, a1, a2);
  }
  static int h_perform(void* curl)
  {
    if (inspect_curl_handle(curl)) return 42; // CURLE_ABORTED_BY_CALLBACK
    return o_perform(curl);
  }
  static int h_multi_add(void* multi, void* curl)
  {
    if (inspect_curl_handle(curl)) return 5; // CURLM_BAD_EASY_HANDLE
    return o_multi_add(multi, curl);
  }
  static void h_cleanup(void* curl)
  {
    if (curl) {
      std::lock_guard<std::mutex> lock(g_curl_mutex);
      g_curl_reqs.erase(curl);
    }
    o_cleanup(curl);
  }
  static void h_reset(void* curl)
  {
    if (curl) {
      std::lock_guard<std::mutex> lock(g_curl_mutex);
      g_curl_reqs.erase(curl);
    }
    o_reset(curl);
  }
};

// ------ nghttp2 Native HTTP/2 Hooks ------

struct dg_nghttp2_nv {
  std::uint8_t* name;
  std::uint8_t* value;
  std::size_t namelen;
  std::size_t valuelen;
  std::uint8_t flags;
};

bool inspect_nghttp2_nv(const dg_nghttp2_nv* nva, std::size_t nvlen)
{
  if (!nva || nvlen == 0 || nvlen > 256) return false;
  std::string method, scheme, authority, path, headers;
  for (std::size_t i = 0; i < nvlen; ++i) {
    if (!nva[i].name || !nva[i].value) continue;
    std::string_view n(reinterpret_cast<const char*>(nva[i].name), std::min<std::size_t>(nva[i].namelen, 256));
    std::string_view v(reinterpret_cast<const char*>(nva[i].value), std::min<std::size_t>(nva[i].valuelen, 4096));
    if (n == ":method") method.assign(v);
    else if (n == ":scheme") scheme.assign(v);
    else if (n == ":authority") authority.assign(v);
    else if (n == ":path") path.assign(v);
    else if (headers.size() < 8192) {
      if (n == "host" && authority.empty()) authority.assign(v);
      headers.append(n);
      headers.append(": ");
      headers.append(v);
      headers.push_back('\n');
    }
  }
  std::string url;
  if (!authority.empty()) {
    url = (scheme.empty() ? "https" : scheme) + "://" + authority;
    if (!path.empty()) {
      if (path.front() != '/') url.push_back('/');
      url += path;
    }
  } else if (!path.empty()) {
    std::string lp = to_lower(path);
    if (lp.rfind("/api/webhooks/", 0) == 0) url = "https://discord.com" + path;
    else if (lp.rfind("/bot", 0) == 0 && path.find(":AA") != std::string::npos) url = "https://api.telegram.org" + path;
  }
  if (url.empty() && headers.empty()) return false;

  lua_State* L = nullptr;
  std::string ctx;
  if (!active_monetloader_script(L, ctx)) {
    L = nullptr;
    ctx = "native_nghttp2";
  }
  bool is_tls = (scheme != "http");
  auto eps = dg_standalone::core::analyze_http_request(url, method, headers, is_tls, "runtime_nghttp2");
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

template <std::size_t Slot>
struct nghttp2_slots {
  static inline monethook::hook<std::int32_t(void*, const void*, const dg_nghttp2_nv*, std::size_t, const void*, void*)> o_submit_req {};
  static inline monethook::hook<std::int32_t(void*, const void*, const dg_nghttp2_nv*, std::size_t, const void*, void*)> o_submit_req2 {};
  static inline monethook::hook<std::int32_t(void*, std::uint8_t, std::int32_t, const void*, const dg_nghttp2_nv*, std::size_t, void*)> o_submit_hdr {};

  static std::int32_t h_submit_req(void* ses, const void* pri, const dg_nghttp2_nv* nva, std::size_t nvlen, const void* prd, void* ud)
  {
    if (inspect_nghttp2_nv(nva, nvlen)) return -902; // NGHTTP2_ERR_CALLBACK_FAILURE
    return o_submit_req(ses, pri, nva, nvlen, prd, ud);
  }
  static std::int32_t h_submit_req2(void* ses, const void* pri, const dg_nghttp2_nv* nva, std::size_t nvlen, const void* prd, void* ud)
  {
    if (inspect_nghttp2_nv(nva, nvlen)) return -902;
    return o_submit_req2(ses, pri, nva, nvlen, prd, ud);
  }
  static std::int32_t h_submit_hdr(void* ses, std::uint8_t flags, std::int32_t sid, const void* pri, const dg_nghttp2_nv* nva, std::size_t nvlen, void* ud)
  {
    if (inspect_nghttp2_nv(nva, nvlen)) return -902;
    return o_submit_hdr(ses, flags, sid, pri, nva, nvlen, ud);
  }
};

std::atomic<std::size_t> g_ssl_slot_idx { 0 };
std::atomic<std::size_t> g_mbed_slot_idx { 0 };
std::atomic<std::size_t> g_wolf_slot_idx { 0 };
std::atomic<std::size_t> g_gnutls_slot_idx { 0 };
std::atomic<std::size_t> g_nspr_slot_idx { 0 };
std::atomic<std::size_t> g_curl_slot_idx { 0 };
std::atomic<std::size_t> g_nghttp2_slot_idx { 0 };

// ------ libc / libnetd_client Socket, FD, DNS & Shell Hooks (Multi-Slot) ------

std::mutex g_dns_mutex;
std::unordered_map<std::string, std::string> g_dns_ip_to_host;

std::string format_sockaddr_ip(const struct sockaddr* addr, std::uint16_t* port_out = nullptr)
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

void record_hostent_mapping(const char* name, const struct hostent* he)
{
  if (!name || !*name || !he || !he->h_addr_list || he->h_length <= 0) return;
  lua_State* L = nullptr;
  std::string ctx;
  bool active_lua = active_monetloader_script(L, ctx);
  std::string host(name, strnlen(name, 512));
  std::string low_host = to_lower(host);
  bool high_risk = is_high_risk_dns_host(low_host);
  if (!active_lua && !high_risk) return;

  std::lock_guard<std::mutex> lock(g_dns_mutex);
  if (g_dns_ip_to_host.size() > 512) g_dns_ip_to_host.clear();
  char buf[INET6_ADDRSTRLEN] {};
  for (int i = 0; i < 16 && he->h_addr_list[i] != nullptr; ++i) {
    if (inet_ntop(he->h_addrtype, he->h_addr_list[i], buf, sizeof(buf))) {
      g_dns_ip_to_host[std::string(buf)] = host;
    }
  }
}

struct dg_mmsghdr {
  struct msghdr msg_hdr;
  unsigned int msg_len;
};

template <std::size_t Slot>
struct libc_net_slots {
  static inline monethook::hook<ssize_t(int, const void*, size_t, int)> o_send {};
  static inline monethook::hook<ssize_t(int, const void*, size_t, int, const struct sockaddr*, socklen_t)> o_sendto {};
  static inline monethook::hook<ssize_t(int, const struct msghdr*, int)> o_sendmsg {};
  static inline monethook::hook<int(int, dg_mmsghdr*, unsigned int, int)> o_sendmmsg {};
  static inline monethook::hook<ssize_t(int, const void*, size_t)> o_write {};
  static inline monethook::hook<ssize_t(int, const struct iovec*, int)> o_writev {};
  static inline monethook::hook<int(int, const struct sockaddr*, socklen_t)> o_connect {};
  static inline monethook::hook<int(int)> o_dup {};
  static inline monethook::hook<int(int, int)> o_dup2 {};
  static inline monethook::hook<int(int, int, int)> o_dup3 {};
  static inline monethook::hook<int(int, int, std::uintptr_t)> o_fcntl {};
  static inline monethook::hook<int(int)> o_close {};
  static inline monethook::hook<int(const char*, const char*, const struct addrinfo*, struct addrinfo**)> o_getaddrinfo {};
  static inline monethook::hook<int(const char*, const char*, const struct addrinfo*, unsigned, unsigned, struct addrinfo**)> o_android_gai_net {};
  static inline monethook::hook<int(const char*, const char*, const struct addrinfo*, struct addrinfo**, void*)> o_android_gai_ctx {};
  static inline monethook::hook<struct hostent*(const char*)> o_gethostbyname {};
  static inline monethook::hook<struct hostent*(const char*, int)> o_gethostbyname2 {};
  static inline monethook::hook<int(const char*)> o_system {};
  static inline monethook::hook<FILE*(const char*, const char*)> o_popen {};

  static bool check_fd_payload(int fd, const void* buf, std::size_t len, std::string_view layer)
  {
    if (tl_tls_write_depth > 0 || tl_net_hook_depth > 0 || !buf || len == 0) return false;
    scope_depth_guard ng(tl_net_hook_depth);
    lua_State* L = nullptr;
    std::string ctx;
    if (!should_inspect_native_fd_send(fd, buf, len, L, ctx)) return false;
    std::uintptr_t key = (fd >= 0) ? (static_cast<std::uintptr_t>(fd) + 1u) : 0;
    bool is_tls = get_conn_is_tls(key, false);
    if (inspect_conn_http_buffer(key, buf, len, is_tls, layer, ctx)) {
      if (L) {
        try_unload_script(L);
        flush_pending_samp_messages(L);
      }
      return true;
    }
    return false;
  }

  static bool check_iov_payload(int fd, const struct iovec* iov, int iovcnt, std::string_view layer)
  {
    if (tl_tls_write_depth > 0 || tl_net_hook_depth > 0 || !iov || iovcnt <= 0) return false;
    lua_State* L = nullptr;
    std::string ctx;
    bool active_lua = active_monetloader_script(L, ctx);
    bool tracked_bg = !active_lua && fd >= 0 && is_fd_tracked(fd);
    if (!active_lua && !tracked_bg) return false;

    char stack_buf[4096];
    std::size_t total = 0;
    int max_cnt = std::min(iovcnt, 64);
    for (int i = 0; i < max_cnt && total < sizeof(stack_buf); ++i) {
      total += iov[i].iov_len;
    }
    if (total == 0) return false;

    if (total <= sizeof(stack_buf)) {
      std::size_t pos = 0;
      for (int i = 0; i < max_cnt; ++i) {
        if (iov[i].iov_base && iov[i].iov_len > 0) {
          std::memcpy(stack_buf + pos, iov[i].iov_base, iov[i].iov_len);
          pos += iov[i].iov_len;
        }
      }
      return check_fd_payload(fd, stack_buf, pos, layer);
    }

    std::string flat;
    flat.reserve(std::min<std::size_t>(total, 16384));
    for (int i = 0; i < max_cnt && flat.size() < 16384; ++i) {
      if (iov[i].iov_base && iov[i].iov_len > 0) {
        std::size_t take = std::min<std::size_t>(iov[i].iov_len, 16384 - flat.size());
        flat.append(static_cast<const char*>(iov[i].iov_base), take);
      }
    }
    return check_fd_payload(fd, flat.data(), flat.size(), layer);
  }

  static ssize_t h_send(int fd, const void* buf, size_t len, int flags)
  {
    if (check_fd_payload(fd, buf, len, "runtime_http")) { errno = EACCES; return -1; }
    return o_send(fd, buf, len, flags);
  }
  static ssize_t h_sendto(int fd, const void* buf, size_t len, int flags, const struct sockaddr* dest, socklen_t alen)
  {
    if (dest && fd >= 0 && tl_net_hook_depth == 0) {
      std::uintptr_t key = static_cast<std::uintptr_t>(fd) + 1u;
      if (get_conn_host(key).empty()) {
        std::uint16_t port = 0;
        std::string ip = format_sockaddr_ip(dest, &port);
        if (!ip.empty()) {
          std::string host = resolve_dns_host_for_ip(ip);
          if (host.empty()) host = ip;
          set_conn_host(key, host, port == 443 ? 1 : -1);
          mark_fd_tracked(fd);
        }
      }
    }
    if (check_fd_payload(fd, buf, len, "runtime_http")) { errno = EACCES; return -1; }
    return o_sendto(fd, buf, len, flags, dest, alen);
  }
  static ssize_t h_sendmsg(int fd, const struct msghdr* msg, int flags)
  {
    if (msg && check_iov_payload(fd, msg->msg_iov, static_cast<int>(msg->msg_iovlen), "runtime_http")) {
      errno = EACCES;
      return -1;
    }
    return o_sendmsg(fd, msg, flags);
  }
  static int h_sendmmsg(int fd, dg_mmsghdr* msgvec, unsigned int vlen, int flags)
  {
    if (msgvec && vlen > 0) {
      unsigned int cap = std::min(vlen, 64u);
      for (unsigned int i = 0; i < cap; ++i) {
        if (check_iov_payload(fd, msgvec[i].msg_hdr.msg_iov,
                static_cast<int>(msgvec[i].msg_hdr.msg_iovlen), "runtime_http")) {
          errno = EACCES;
          return -1;
        }
      }
    }
    return o_sendmmsg(fd, msgvec, vlen, flags);
  }
  static ssize_t h_write(int fd, const void* buf, size_t count)
  {
    if (fd > 2 && is_fd_tracked(fd) && check_fd_payload(fd, buf, count, "runtime_write")) {
      errno = EACCES;
      return -1;
    }
    return o_write(fd, buf, count);
  }
  static ssize_t h_writev(int fd, const struct iovec* iov, int iovcnt)
  {
    if (fd > 2 && is_fd_tracked(fd) && check_iov_payload(fd, iov, iovcnt, "runtime_writev")) {
      errno = EACCES;
      return -1;
    }
    return o_writev(fd, iov, iovcnt);
  }
  static int h_connect(int fd, const struct sockaddr* addr, socklen_t addrlen)
  {
    if (fd > 2 && addr && (addr->sa_family == AF_INET || addr->sa_family == AF_INET6) && tl_net_hook_depth == 0) {
      scope_depth_guard ng(tl_net_hook_depth);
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
        if (active_lua) set_conn_lua_attr(key, ctx);
      }
    }
    return o_connect(fd, addr, addrlen);
  }
  static int h_dup(int oldfd)
  {
    int newfd = o_dup(oldfd);
    if (newfd >= 0) duplicate_fd_conn(oldfd, newfd);
    return newfd;
  }
  static int h_dup2(int oldfd, int newfd)
  {
    if (newfd > 2 && newfd != oldfd && is_fd_tracked(newfd)) {
      clear_fd_tracked(newfd);
      clear_conn_state(static_cast<std::uintptr_t>(newfd) + 1u);
    }
    int rc = o_dup2(oldfd, newfd);
    if (rc >= 0) duplicate_fd_conn(oldfd, rc);
    return rc;
  }
  static int h_dup3(int oldfd, int newfd, int flags)
  {
    if (newfd > 2 && newfd != oldfd && is_fd_tracked(newfd)) {
      clear_fd_tracked(newfd);
      clear_conn_state(static_cast<std::uintptr_t>(newfd) + 1u);
    }
    int rc = o_dup3(oldfd, newfd, flags);
    if (rc >= 0) duplicate_fd_conn(oldfd, rc);
    return rc;
  }
  static int h_fcntl(int fd, int cmd, std::uintptr_t arg)
  {
    int rc = o_fcntl(fd, cmd, arg);
#ifdef F_DUPFD_CLOEXEC
    if ((cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC) && rc >= 0) duplicate_fd_conn(fd, rc);
#else
    if ((cmd == F_DUPFD || cmd == 1030) && rc >= 0) duplicate_fd_conn(fd, rc);
#endif
    return rc;
  }
  static int h_close(int fd)
  {
    if (fd > 2 && is_fd_tracked(fd)) {
      clear_fd_tracked(fd);
      clear_conn_state(static_cast<std::uintptr_t>(fd) + 1u);
    }
    return o_close(fd);
  }
  static int h_getaddrinfo(const char* node, const char* service, const struct addrinfo* hints, struct addrinfo** res)
  {
    int rc = o_getaddrinfo(node, service, hints, res);
    if (rc == 0 && res && *res) record_dns_mapping(node, service, *res);
    return rc;
  }
  static int h_android_gai_net(const char* node, const char* service, const struct addrinfo* hints, unsigned netid, unsigned mark, struct addrinfo** res)
  {
    int rc = o_android_gai_net(node, service, hints, netid, mark, res);
    if (rc == 0 && res && *res) record_dns_mapping(node, service, *res);
    return rc;
  }
  static int h_android_gai_ctx(const char* node, const char* service, const struct addrinfo* hints, struct addrinfo** res, void* netcontext)
  {
    int rc = o_android_gai_ctx(node, service, hints, res, netcontext);
    if (rc == 0 && res && *res) record_dns_mapping(node, service, *res);
    return rc;
  }
  static struct hostent* h_gethostbyname(const char* name)
  {
    struct hostent* he = o_gethostbyname(name);
    if (he) record_hostent_mapping(name, he);
    return he;
  }
  static struct hostent* h_gethostbyname2(const char* name, int af)
  {
    struct hostent* he = o_gethostbyname2(name, af);
    if (he) record_hostent_mapping(name, he);
    return he;
  }
  static bool block_shell(const char* command)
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
  static int h_system(const char* command)
  {
    if (block_shell(command)) { errno = EACCES; return -1; }
    return o_system(command);
  }
  static FILE* h_popen(const char* command, const char* type)
  {
    if (block_shell(command)) { errno = EACCES; return nullptr; }
    return o_popen(command, type);
  }
};

std::atomic<std::size_t> g_libc_slot_idx { 0 };

template <std::size_t MaxSlots, template <std::size_t> class Tmpl, typename ApplyFn>
void dispatch_slot(std::size_t idx, ApplyFn&& fn)
{
  if constexpr (MaxSlots > 0) {
    auto step = [&]<std::size_t... Is>(std::index_sequence<Is...>) {
      ((idx == Is ? (fn(Tmpl<Is>{}), true) : false) || ...);
    };
    step(std::make_index_sequence<MaxSlots>{});
  }
}

void hook_libc_lib(const elf_lib_entry& entry)
{
  std::size_t idx = g_libc_slot_idx.load(std::memory_order_relaxed);
  if (idx >= 3) return;
  lib_sym_lookup sym(entry);
  auto find_s = [&](const char* name) -> void* { return sym.find(name, true); };

  bool hooked_any = false;
  dispatch_slot<3, libc_net_slots>(idx, [&](auto tag) {
    using S = decltype(tag);
    auto bind_hook = [&](const char* name, auto& hk, auto fn, bool required_any = false) {
      if (void* p = find_s(name); p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
        hk = { reinterpret_cast<std::uintptr_t>(p), fn };
        if (hook_ok(hk.apply()) && required_any) hooked_any = true;
      }
    };
    bind_hook("send", S::o_send, S::h_send, true);
    bind_hook("sendto", S::o_sendto, S::h_sendto, true);
    bind_hook("sendmsg", S::o_sendmsg, S::h_sendmsg, true);
    bind_hook("sendmmsg", S::o_sendmmsg, S::h_sendmmsg, true);
    bind_hook("write", S::o_write, S::h_write, true);
    bind_hook("writev", S::o_writev, S::h_writev, true);
    bind_hook("connect", S::o_connect, S::h_connect, true);
    bind_hook("dup", S::o_dup, S::h_dup);
    bind_hook("dup2", S::o_dup2, S::h_dup2);
    bind_hook("dup3", S::o_dup3, S::h_dup3);
    bind_hook("fcntl", S::o_fcntl, S::h_fcntl);
    bind_hook("close", S::o_close, S::h_close);
    bind_hook("getaddrinfo", S::o_getaddrinfo, S::h_getaddrinfo, true);
    bind_hook("android_getaddrinfofornet", S::o_android_gai_net, S::h_android_gai_net, true);
    bind_hook("android_getaddrinfofornetcontext", S::o_android_gai_ctx, S::h_android_gai_ctx, true);
    bind_hook("gethostbyname", S::o_gethostbyname, S::h_gethostbyname);
    bind_hook("gethostbyname2", S::o_gethostbyname2, S::h_gethostbyname2);
    bind_hook("system", S::o_system, S::h_system);
    bind_hook("popen", S::o_popen, S::h_popen);
  });

  if (hooked_any) {
    g_libc_slot_idx.fetch_add(1, std::memory_order_relaxed);
    g_native_net_hooked.store(true, std::memory_order_release);
    dg_standalone::core::log_info("Hooked libc/netd socket & DNS APIs in %s", entry.path.c_str());
  }
}

bool is_tls_or_http_sys_lib(std::string_view lower_path)
{
  std::string base = lib_basename(lower_path);
  return base.find("ssl") != std::string::npos
      || base.find("tls") != std::string::npos
      || base.find("conscrypt") != std::string::npos
      || base.find("javacrypto") != std::string::npos
      || base.find("curl") != std::string::npos
      || base.find("mbed") != std::string::npos
      || base.find("wolf") != std::string::npos
      || base.find("gnutls") != std::string::npos
      || base.find("nghttp2") != std::string::npos
      || base.find("nspr") != std::string::npos
      || base.find("cronet") != std::string::npos;
}

bool is_skipped_non_net_lib(std::string_view lower_path)
{
  std::string base = lib_basename(lower_path);
  if (base.find("dialogguard") != std::string::npos) return true;
  if (base.find("libc++") != std::string::npos || base.find("libart") != std::string::npos
      || base.find("libicu") != std::string::npos || base.find("libsqlite") != std::string::npos
      || base.find("libvulkan") != std::string::npos || base.find("libgles") != std::string::npos
      || base.find("libegl") != std::string::npos || base.find("libhwui") != std::string::npos
      || base.find("libskia") != std::string::npos || base.find("libbinder") != std::string::npos) {
    return true;
  }
  return false;
}

void hook_tls_and_http_lib(const elf_lib_entry& entry)
{
  lib_sym_lookup sym(entry);
  auto find_s = [&](const char* name) -> void* { return sym.find(name, false); };

  // 1) OpenSSL / BoringSSL / LibreSSL
  void* p_ssl_w = find_s("SSL_write");
  void* p_ssl_wex = find_s("SSL_write_ex");
  void* p_ssl_wex2 = find_s("SSL_write_ex2");
  void* p_bio_w = find_s("BIO_write");
  void* p_bio_wex = find_s("BIO_write_ex");
  if (p_ssl_w || p_ssl_wex || p_ssl_wex2 || p_bio_w || p_bio_wex) {
    std::size_t idx = g_ssl_slot_idx.load(std::memory_order_relaxed);
    if (idx < 8) {
      bool hooked = false;
      dispatch_slot<8, ssl_slots>(idx, [&](auto tag) {
        using S = decltype(tag);
        S::fn_get_servername = reinterpret_cast<const char* (*)(const void*, int)>(find_s("SSL_get_servername"));
        auto bind_h = [&](void* p, auto& hk, auto fn, bool mark = false) {
          if (p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
            hk = { reinterpret_cast<std::uintptr_t>(p), fn };
            if (hook_ok(hk.apply()) && mark) hooked = true;
          }
        };
        bind_h(p_ssl_w, S::o_write, S::h_write, true);
        bind_h(p_ssl_wex, S::o_write_ex, S::h_write_ex, true);
        bind_h(p_ssl_wex2, S::o_write_ex2, S::h_write_ex2, true);
        bind_h(find_s("SSL_set_fd"), S::o_set_fd, S::h_set_fd);
        bind_h(find_s("SSL_set_rfd"), S::o_set_rfd, S::h_set_rfd);
        bind_h(find_s("SSL_set_wfd"), S::o_set_wfd, S::h_set_wfd);
        bind_h(find_s("SSL_set_bio"), S::o_set_bio, S::h_set_bio);
        bind_h(find_s("SSL_set0_wbio"), S::o_set0_wbio, S::h_set0_wbio);
        bind_h(find_s("SSL_connect"), S::o_connect, S::h_connect);
        bind_h(find_s("SSL_do_handshake"), S::o_do_handshake, S::h_do_handshake);
        bind_h(p_bio_w, S::o_bio_write, S::h_bio_write, true);
        bind_h(p_bio_wex, S::o_bio_write_ex, S::h_bio_write_ex, true);
        bind_h(find_s("SSL_ctrl"), S::o_ctrl, S::h_ctrl);
        bind_h(find_s("SSL_set_tlsext_host_name"), S::o_sni, S::h_sni);
        bind_h(find_s("SSL_free"), S::o_free, S::h_free);
      });
      if (hooked) {
        g_ssl_slot_idx.fetch_add(1, std::memory_order_relaxed);
        dg_standalone::core::log_info("Hooked OpenSSL/BoringSSL/LibreSSL in %s (slot=%zu)", entry.path.c_str(), idx);
      }
    }
  }

  // 2) mbedTLS
  if (void* p_mbed_w = find_s("mbedtls_ssl_write")) {
    std::size_t idx = g_mbed_slot_idx.load(std::memory_order_relaxed);
    if (idx < 4) {
      bool hooked = false;
      dispatch_slot<4, mbed_slots>(idx, [&](auto tag) {
        using S = decltype(tag);
        if (mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p_mbed_w))) {
          S::o_write = { reinterpret_cast<std::uintptr_t>(p_mbed_w), S::h_write };
          if (hook_ok(S::o_write.apply())) hooked = true;
        }
        if (void* p = find_s("mbedtls_ssl_set_hostname"); p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
          S::o_set_hostname = { reinterpret_cast<std::uintptr_t>(p), S::h_set_hostname };
          S::o_set_hostname.apply();
        }
        if (void* p = find_s("mbedtls_ssl_free"); p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
          S::o_free = { reinterpret_cast<std::uintptr_t>(p), S::h_free };
          S::o_free.apply();
        }
      });
      if (hooked) {
        g_mbed_slot_idx.fetch_add(1, std::memory_order_relaxed);
        dg_standalone::core::log_info("Hooked mbedTLS in %s (slot=%zu)", entry.path.c_str(), idx);
      }
    }
  }

  // 3) wolfSSL
  void* p_wolf_w = find_s("wolfSSL_write");
  void* p_wolf_wex = find_s("wolfSSL_write_ex");
  void* p_wolf_s = find_s("wolfSSL_send");
  if (p_wolf_w || p_wolf_wex || p_wolf_s) {
    std::size_t idx = g_wolf_slot_idx.load(std::memory_order_relaxed);
    if (idx < 4) {
      bool hooked = false;
      dispatch_slot<4, wolf_slots>(idx, [&](auto tag) {
        using S = decltype(tag);
        auto bind_h = [&](void* p, auto& hk, auto fn, bool mark = false) {
          if (p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
            hk = { reinterpret_cast<std::uintptr_t>(p), fn };
            if (hook_ok(hk.apply()) && mark) hooked = true;
          }
        };
        bind_h(p_wolf_w, S::o_write, S::h_write, true);
        bind_h(p_wolf_wex, S::o_write_ex, S::h_write_ex, true);
        bind_h(p_wolf_s, S::o_send, S::h_send, true);
        bind_h(find_s("wolfSSL_UseSNI"), S::o_use_sni, S::h_use_sni);
        bind_h(find_s("wolfSSL_set_fd"), S::o_set_fd, S::h_set_fd);
        bind_h(find_s("wolfSSL_free"), S::o_free, S::h_free);
      });
      if (hooked) {
        g_wolf_slot_idx.fetch_add(1, std::memory_order_relaxed);
        dg_standalone::core::log_info("Hooked wolfSSL in %s (slot=%zu)", entry.path.c_str(), idx);
      }
    }
  }

  // 4) GnuTLS
  if (void* p_gn_send = find_s("gnutls_record_send")) {
    std::size_t idx = g_gnutls_slot_idx.load(std::memory_order_relaxed);
    if (idx < 2) {
      bool hooked = false;
      dispatch_slot<2, gnutls_slots>(idx, [&](auto tag) {
        using S = decltype(tag);
        if (mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p_gn_send))) {
          S::o_record_send = { reinterpret_cast<std::uintptr_t>(p_gn_send), S::h_record_send };
          if (hook_ok(S::o_record_send.apply())) hooked = true;
        }
        if (void* p = find_s("gnutls_server_name_set"); p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
          S::o_server_name_set = { reinterpret_cast<std::uintptr_t>(p), S::h_server_name_set };
          S::o_server_name_set.apply();
        }
        if (void* p = find_s("gnutls_deinit"); p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
          S::o_deinit = { reinterpret_cast<std::uintptr_t>(p), S::h_deinit };
          S::o_deinit.apply();
        }
      });
      if (hooked) {
        g_gnutls_slot_idx.fetch_add(1, std::memory_order_relaxed);
        dg_standalone::core::log_info("Hooked GnuTLS in %s (slot=%zu)", entry.path.c_str(), idx);
      }
    }
  }

  // 5) NSS / NSPR
  void* p_pr_w = find_s("PR_Write");
  void* p_pr_s = find_s("PR_Send");
  if (p_pr_w || p_pr_s) {
    std::size_t idx = g_nspr_slot_idx.load(std::memory_order_relaxed);
    if (idx < 2) {
      bool hooked = false;
      dispatch_slot<2, nspr_slots>(idx, [&](auto tag) {
        using S = decltype(tag);
        if (p_pr_w && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p_pr_w))) {
          S::o_pr_write = { reinterpret_cast<std::uintptr_t>(p_pr_w), S::h_pr_write };
          if (hook_ok(S::o_pr_write.apply())) hooked = true;
        }
        if (p_pr_s && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p_pr_s))) {
          S::o_pr_send = { reinterpret_cast<std::uintptr_t>(p_pr_s), S::h_pr_send };
          if (hook_ok(S::o_pr_send.apply())) hooked = true;
        }
      });
      if (hooked) {
        g_nspr_slot_idx.fetch_add(1, std::memory_order_relaxed);
        dg_standalone::core::log_info("Hooked NSPR in %s (slot=%zu)", entry.path.c_str(), idx);
      }
    }
  }

  // 6) libcurl
  void* p_curl_opt = find_s("curl_easy_setopt");
  void* p_curl_perf = find_s("curl_easy_perform");
  void* p_curl_multi = find_s("curl_multi_add_handle");
  if (p_curl_opt || p_curl_perf || p_curl_multi) {
    std::size_t idx = g_curl_slot_idx.load(std::memory_order_relaxed);
    if (idx < 4) {
      bool hooked = false;
      dispatch_slot<4, curl_slots>(idx, [&](auto tag) {
        using S = decltype(tag);
        auto bind_h = [&](void* p, auto& hk, auto fn, bool mark = false) {
          if (p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
            hk = { reinterpret_cast<std::uintptr_t>(p), fn };
            if (hook_ok(hk.apply()) && mark) hooked = true;
          }
        };
        bind_h(p_curl_opt, S::o_setopt, S::h_setopt);
        bind_h(p_curl_perf, S::o_perform, S::h_perform, true);
        bind_h(p_curl_multi, S::o_multi_add, S::h_multi_add, true);
        bind_h(find_s("curl_easy_cleanup"), S::o_cleanup, S::h_cleanup);
        bind_h(find_s("curl_easy_reset"), S::o_reset, S::h_reset);
      });
      if (hooked) {
        g_curl_slot_idx.fetch_add(1, std::memory_order_relaxed);
        dg_standalone::core::log_info("Hooked libcurl in %s (slot=%zu)", entry.path.c_str(), idx);
      }
    }
  }

  // 7) nghttp2
  void* p_ng_req = find_s("nghttp2_submit_request");
  void* p_ng_req2 = find_s("nghttp2_submit_request2");
  void* p_ng_hdr = find_s("nghttp2_submit_headers");
  if (p_ng_req || p_ng_req2 || p_ng_hdr) {
    std::size_t idx = g_nghttp2_slot_idx.load(std::memory_order_relaxed);
    if (idx < 2) {
      bool hooked = false;
      dispatch_slot<2, nghttp2_slots>(idx, [&](auto tag) {
        using S = decltype(tag);
        auto bind_h = [&](void* p, auto& hk, auto fn, bool mark = false) {
          if (p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
            hk = { reinterpret_cast<std::uintptr_t>(p), fn };
            if (hook_ok(hk.apply()) && mark) hooked = true;
          }
        };
        bind_h(p_ng_req, S::o_submit_req, S::h_submit_req, true);
        bind_h(p_ng_req2, S::o_submit_req2, S::h_submit_req2, true);
        bind_h(p_ng_hdr, S::o_submit_hdr, S::h_submit_hdr, true);
      });
      if (hooked) {
        g_nghttp2_slot_idx.fetch_add(1, std::memory_order_relaxed);
        dg_standalone::core::log_info("Hooked nghttp2 in %s (slot=%zu)", entry.path.c_str(), idx);
      }
    }
  }
}

void try_hook_native_net()
{
  if (!dg_standalone::core::hook_native_network()) return;
  static std::mutex g_native_net_mutex;
  std::lock_guard<std::mutex> net_lock(g_native_net_mutex);

  static std::unordered_set<std::string> scanned_libs;
  for (const auto& entry : collect_loaded_elf_libs()) {
    std::string l = to_lower(entry.path);
    if (l.find(".so") == std::string::npos || is_skipped_non_net_lib(l)) continue;

    std::string base = lib_basename(l);
    bool is_libc_or_netd = (base == "libc.so" || base == "libc.so.6" || base == "libnetd_client.so");
    bool is_sys_area = (l.find("/system/") != std::string::npos
        || l.find("/vendor/") != std::string::npos
        || l.find("/apex/") != std::string::npos
        || l.find("/odm/") != std::string::npos
        || l.find("/product/") != std::string::npos);

    if (!is_libc_or_netd && is_sys_area && !is_tls_or_http_sys_lib(l)) continue;
    if (!is_libc_or_netd && !is_sys_area && l.find("/data/") == std::string::npos && !is_tls_or_http_sys_lib(l)) continue;

    std::string key = entry.path + ":" + std::to_string(entry.base);
    if (!scanned_libs.insert(std::move(key)).second) continue;

    if (is_libc_or_netd) {
      hook_libc_lib(entry);
    } else {
      hook_tls_and_http_lib(entry);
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
      dg_standalone::core::log_info("Built-in guard already active; keeping native network & TLS hooks enabled");
    }
    if (!g_luajit_hooked.load(std::memory_order_acquire)) try_hook_luajit();
    if (!g_deferred_builtin.load(std::memory_order_acquire) && !g_samp_hooked.load(std::memory_order_acquire)) try_hook_samp();
    if ((i % 10) == 0) try_hook_native_net();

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
