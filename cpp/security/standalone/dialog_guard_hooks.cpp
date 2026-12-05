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
#include <deque>
#include <dlfcn.h>
#include <elf.h>
#include <fstream>
#include <link.h>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

bool hook_ok(monethook::detail::hook_result r)
{
  return r == monethook::detail::hook_result::success || r == monethook::detail::hook_result::already_hooked;
}

template <typename T>
std::uintptr_t vtable_slot_addr(const T* iface, std::size_t idx)
{
  if (!iface) return 0;
  auto vtbl = *reinterpret_cast<const std::uintptr_t* const*>(iface);
  return vtbl ? vtbl[idx] : 0;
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

  const std::size_t sym_len = std::strlen(sym_name);
  auto check_sym = [&](std::uint32_t idx) -> void* {
    std::uintptr_t saddr = symtab_addr + static_cast<std::uintptr_t>(idx) * syment;
    if (saddr + sizeof(ElfW(Sym)) > max_end) return nullptr;
    const auto* sym = reinterpret_cast<const ElfW(Sym)*>(saddr);
    if (sym->st_name >= str_limit || sym->st_shndx == SHN_UNDEF || sym->st_value == 0) return nullptr;
    if ((sym->st_info & 0xfu) == 10u) return nullptr; // Skip STT_GNU_IFUNC resolver stubs
    if (sym_len < (str_limit - sym->st_name)
        && std::strncmp(strtab + sym->st_name, sym_name, str_limit - sym->st_name) == 0) {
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

// ------ LuaJIT C API Pointers & State Tracking ------

struct lua_api_ptrs {
  int (*loadx)(lua_State*, lua_Reader, void*, const char*, const char*) = nullptr;
  int (*load)(lua_State*, lua_Reader, void*, const char*) = nullptr;
  int (*loadbufferx)(lua_State*, const char*, size_t, const char*, const char*) = nullptr;
  int (*loadbuffer)(lua_State*, const char*, size_t, const char*) = nullptr;
  int (*loadfilex)(lua_State*, const char*, const char*) = nullptr;
  int (*loadfile)(lua_State*, const char*) = nullptr;
  int (*loadstring)(lua_State*, const char*) = nullptr;
  int (*pcall)(lua_State*, int, int, int) = nullptr;
  int (*resume)(lua_State*, int) = nullptr;
  void (*call)(lua_State*, int, int) = nullptr;
  lua_State* (*l_newstate)() = nullptr;
  lua_State* (*newstate)(void*, void*) = nullptr;
  lua_State* (*newthread)(lua_State*) = nullptr;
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
  void (*rawseti)(lua_State*, int, int) = nullptr;
  void (*createtable)(lua_State*, int, int) = nullptr;
  int (*getmetatable)(lua_State*, int) = nullptr;
  int (*setmetatable)(lua_State*, int) = nullptr;
  int (*next)(lua_State*, int) = nullptr;
  void (*replace)(lua_State*, int) = nullptr;
  int (*error)(lua_State*) = nullptr;
};

lua_api_ptrs g_lua;

bool has_lua_wrap_api()
{
  return g_lua.gettop && g_lua.settop && g_lua.type && g_lua.tolstring && g_lua.tointeger
      && g_lua.toboolean && g_lua.pushnil && g_lua.pushboolean && g_lua.pushinteger
      && g_lua.pushlstring && g_lua.pushstring && g_lua.pushvalue && g_lua.pushcclosure
      && g_lua.getfield && g_lua.setfield && g_lua.rawset && g_lua.createtable
      && g_lua.getmetatable && g_lua.setmetatable && (g_lua.pcall != nullptr);
}

std::mutex g_states_mutex;
std::unordered_map<lua_State*, std::string> g_guarded_states;
std::unordered_map<lua_State*, int> g_early_probe_count;
std::unordered_set<lua_State*> g_fully_guarded_states;
std::unordered_set<lua_State*> g_state_disk_inspected;
std::unordered_set<lua_State*> g_suspicious_states;
std::unordered_set<lua_State*> g_pending_unload_states;
std::unordered_map<lua_State*, int> g_unload_attempts;
std::unordered_set<lua_State*> g_unloaded_states;
std::unordered_map<lua_State*, lua_State*> g_effil_parent;
std::unordered_set<std::string> g_suspicious_labels;
std::atomic<bool> g_has_pending_unloads { false };

struct pending_effil_parent {
  std::string label;
  lua_State* parent_state { nullptr };
  std::chrono::steady_clock::time_point ts;
};
std::mutex g_effil_parent_mutex;
std::unordered_map<std::uintptr_t, std::pair<std::string, lua_State*>> g_effil_runner_parents;
std::deque<pending_effil_parent> g_effil_pending_parents;

thread_local int g_load_depth = 0;
thread_local int g_in_lua_guard = 0;
thread_local lua_State* tl_active_lua_state = nullptr;
thread_local int tl_lua_sock_wrapper_depth = 0;

constexpr std::size_t kGuardCacheSize = 64;
std::atomic<std::uint64_t> g_guard_cache_epoch { 1 };
thread_local std::uint64_t tl_guard_cache_epoch = 0;
thread_local std::array<lua_State*, kGuardCacheSize> tl_guarded_cache {};
thread_local std::size_t tl_guarded_cache_pos = 0;

void sync_guard_cache_epoch()
{
  std::uint64_t cur = g_guard_cache_epoch.load(std::memory_order_acquire);
  if (tl_guard_cache_epoch != cur) {
    tl_guarded_cache.fill(nullptr);
    tl_guarded_cache_pos = 0;
    tl_guard_cache_epoch = cur;
  }
}

bool is_state_guard_cached(lua_State* L)
{
  sync_guard_cache_epoch();
  for (lua_State* p : tl_guarded_cache) {
    if (p == L) return true;
  }
  return false;
}

void cache_guarded_state(lua_State* L)
{
  if (!L || is_state_guard_cached(L)) return;
  tl_guarded_cache[tl_guarded_cache_pos] = L;
  tl_guarded_cache_pos = (tl_guarded_cache_pos + 1) % kGuardCacheSize;
}

void uncache_guarded_state(lua_State* L)
{
  g_guard_cache_epoch.fetch_add(1, std::memory_order_acq_rel);
  sync_guard_cache_epoch();
  for (lua_State*& p : tl_guarded_cache) {
    if (p == L) p = nullptr;
  }
}

struct scope_depth_guard {
  int& depth;
  explicit scope_depth_guard(int& d) : depth(d) { ++depth; }
  ~scope_depth_guard() { --depth; }
};

struct scope_bool_guard {
  int& flag;
  explicit scope_bool_guard(int& f) : flag(f) { ++flag; }
  ~scope_bool_guard() { --flag; }
};

struct active_lua_state_guard {
  lua_State* prev;
  explicit active_lua_state_guard(lua_State* L) : prev(tl_active_lua_state)
  {
    if (L) tl_active_lua_state = L;
  }
  ~active_lua_state_guard() { tl_active_lua_state = prev; }
};

std::string strip_chunk_prefix(std::string_view label)
{
  if (!label.empty() && (label.front() == '@' || label.front() == '=')) label.remove_prefix(1);
  return std::string(label);
}

bool is_generic_state_label(std::string_view lbl)
{
  if (lbl.empty()) return true;
  if (lbl.rfind("lua_", 0) == 0 || lbl.rfind("runtime_chunk_", 0) == 0) return true;
  return lbl == "<buffer>" || lbl == "=(load)" || lbl == "unknown" || lbl == "dg_http_wrap";
}

void push_effil_pending_parent(std::string_view label, lua_State* parent_state)
{
  if (label.empty() && !parent_state) return;
  auto now = std::chrono::steady_clock::now();
  std::lock_guard<std::mutex> lock(g_effil_parent_mutex);
  while (!g_effil_pending_parents.empty()
      && (now - g_effil_pending_parents.front().ts) > std::chrono::seconds(5)) {
    g_effil_pending_parents.pop_front();
  }
  if (g_effil_pending_parents.size() >= 64) g_effil_pending_parents.pop_front();
  g_effil_pending_parents.push_back(pending_effil_parent { std::string(label), parent_state, now });
}

pending_effil_parent pop_effil_pending_parent()
{
  auto now = std::chrono::steady_clock::now();
  std::lock_guard<std::mutex> lock(g_effil_parent_mutex);
  while (!g_effil_pending_parents.empty()) {
    auto front = std::move(g_effil_pending_parents.front());
    g_effil_pending_parents.pop_front();
    if ((now - front.ts) <= std::chrono::seconds(5)) return front;
  }
  return {};
}

int call_orig_pcall(lua_State* L, int nargs, int nresults, int errfunc);
std::string read_script_info_label(lua_State* L, int idx);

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
  }
  return resolved;
}

std::string get_state_label(lua_State* L)
{
  if (!L) return "unknown";
  std::string fallback;
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    lua_State* cur = L;
    for (int hop = 0; hop < 8 && cur; ++hop) {
      if (auto it = g_guarded_states.find(cur); it != g_guarded_states.end()) {
        if (!is_generic_state_label(it->second)) return it->second;
        if (fallback.empty()) fallback = it->second;
      }
      auto pit = g_effil_parent.find(cur);
      if (pit == g_effil_parent.end()) break;
      cur = pit->second;
    }
  }
  if (!g_in_lua_guard && has_lua_wrap_api()) {
    scope_bool_guard guard(g_in_lua_guard);
    std::string resolved = resolve_this_script_label(L);
    if (!resolved.empty()) return resolved;
  }
  if (!fallback.empty()) return fallback;
  char buf[32];
  std::snprintf(buf, sizeof(buf), "lua_%p", static_cast<void*>(L));
  return buf;
}

void link_child_state(lua_State* child, lua_State* parent)
{
  if (!child || !parent || child == parent) return;
  std::lock_guard<std::mutex> lock(g_states_mutex);
  lua_State* root = parent;
  for (int hop = 0; hop < 8; ++hop) {
    auto pit = g_effil_parent.find(root);
    if (pit == g_effil_parent.end() || !pit->second || pit->second == root) break;
    root = pit->second;
  }
  g_effil_parent[child] = root;
  auto it = g_guarded_states.find(root);
  if (it != g_guarded_states.end() && !is_generic_state_label(it->second)) {
    auto cit = g_guarded_states.find(child);
    if (cit == g_guarded_states.end() || is_generic_state_label(cit->second)) {
      g_guarded_states[child] = it->second;
    }
  }
  if (g_suspicious_states.count(root) > 0) g_suspicious_states.insert(child);
}

void ensure_coroutine_linked(lua_State* L)
{
  if (!L || !tl_active_lua_state || tl_active_lua_state == L) return;
  link_child_state(L, tl_active_lua_state);
}

void mark_state_suspicious(lua_State* L)
{
  if (!L) return;
  std::lock_guard<std::mutex> lock(g_states_mutex);
  lua_State* cur = L;
  for (int hop = 0; hop < 8 && cur; ++hop) {
    g_suspicious_states.insert(cur);
    if (auto it = g_guarded_states.find(cur); it != g_guarded_states.end() && !is_generic_state_label(it->second)) {
      g_suspicious_labels.insert(it->second);
    }
    auto pit = g_effil_parent.find(cur);
    if (pit == g_effil_parent.end()) break;
    cur = pit->second;
  }
}

bool is_state_suspicious(lua_State* L)
{
  if (!L) return false;
  std::lock_guard<std::mutex> lock(g_states_mutex);
  return g_suspicious_states.count(L) > 0;
}

bool is_state_unloaded(lua_State* L)
{
  if (!L) return false;
  std::lock_guard<std::mutex> lock(g_states_mutex);
  return g_unloaded_states.count(L) > 0;
}

void queue_state_unload(lua_State* L)
{
  if (!L) return;
  std::lock_guard<std::mutex> lock(g_states_mutex);
  lua_State* cur = L;
  for (int hop = 0; hop < 8 && cur; ++hop) {
    if (g_unloaded_states.count(cur) == 0) g_pending_unload_states.insert(cur);
    auto pit = g_effil_parent.find(cur);
    if (pit == g_effil_parent.end()) break;
    cur = pit->second;
  }
  g_has_pending_unloads.store(!g_pending_unload_states.empty(), std::memory_order_release);
}

struct memory_reader_ctx {
  const char* data;
  std::size_t len;
  bool done;
};

const char* memory_lua_reader(lua_State*, void* ud, size_t* sz)
{
  auto* ctx = static_cast<memory_reader_ctx*>(ud);
  if (!ctx || ctx->done) {
    if (sz) *sz = 0;
    return nullptr;
  }
  ctx->done = true;
  if (sz) *sz = ctx->len;
  return ctx->data;
}

monethook::hook<int(lua_State*, int, int, int)> o_lua_pcall;
monethook::hook<int(lua_State*, lua_Reader, void*, const char*, const char*)> o_lua_loadx;
monethook::hook<int(lua_State*, lua_Reader, void*, const char*)> o_lua_load;
monethook::hook<int(lua_State*, const char*, size_t, const char*, const char*)> o_luaL_loadbufferx;
monethook::hook<int(lua_State*, const char*, size_t, const char*)> o_luaL_loadbuffer;

int call_orig_pcall(lua_State* L, int nargs, int nresults, int errfunc)
{
  if (o_lua_pcall.applied()) return o_lua_pcall(L, nargs, nresults, errfunc);
  if (g_lua.pcall) return g_lua.pcall(L, nargs, nresults, errfunc);
  return 2;
}

int call_orig_loadbuffer(lua_State* L, const char* buff, size_t sz, const char* name)
{
  if (o_luaL_loadbufferx.applied()) return o_luaL_loadbufferx(L, buff, sz, name, nullptr);
  if (o_luaL_loadbuffer.applied()) return o_luaL_loadbuffer(L, buff, sz, name);
  if (g_lua.loadbufferx) return g_lua.loadbufferx(L, buff, sz, name, nullptr);
  if (g_lua.loadbuffer) return g_lua.loadbuffer(L, buff, sz, name);
  if (o_lua_loadx.applied()) {
    memory_reader_ctx ctx { buff, sz, false };
    return o_lua_loadx(L, memory_lua_reader, &ctx, name, nullptr);
  }
  if (o_lua_load.applied()) {
    memory_reader_ctx ctx { buff, sz, false };
    return o_lua_load(L, memory_lua_reader, &ctx, name);
  }
  if (g_lua.loadx) {
    memory_reader_ctx ctx { buff, sz, false };
    return g_lua.loadx(L, memory_lua_reader, &ctx, name, nullptr);
  }
  if (g_lua.load) {
    memory_reader_ctx ctx { buff, sz, false };
    return g_lua.load(L, memory_lua_reader, &ctx, name);
  }
  return 2;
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
  if (!L || g_in_lua_guard || !has_lua_wrap_api() || !dg_standalone::core::has_pending_samp_messages()) return;
  scope_bool_guard guard(g_in_lua_guard);
  int saved_top = g_lua.gettop(L);
  if (g_lua.checkstack) g_lua.checkstack(L, 6);

  g_lua.getfield(L, LUA_GLOBALSINDEX, "thisScript");
  bool is_script_state = (g_lua.type(L, -1) == LUA_TFUNCTION);
  g_lua.settop(L, saved_top);

  if (is_script_state && is_samp_ready_lua(L, saved_top) && find_chat_sender_lua(L, saved_top)) {
    int fn_idx = g_lua.gettop(L);
    std::uint32_t color_rgb = 0xFFAA00u;
    std::string msg;
    while (dg_standalone::core::pop_samp_message(color_rgb, msg)) {
      g_lua.pushvalue(L, fn_idx);
      g_lua.pushlstring(L, msg.data(), msg.size());
      g_lua.pushinteger(L, static_cast<lua_Integer>(color_rgb & 0xFFFFFFu));
      call_orig_pcall(L, 2, 0, 0);
      g_lua.settop(L, fn_idx);
    }
  }
  g_lua.settop(L, saved_top);
}

void try_unload_single_state(lua_State* target)
{
  if (!target || !dg_standalone::core::unload_suspicious_scripts() || g_in_lua_guard || !has_lua_wrap_api()) return;

  std::string label;
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    if (g_unloaded_states.count(target) > 0) {
      g_pending_unload_states.erase(target);
      g_has_pending_unloads.store(!g_pending_unload_states.empty(), std::memory_order_release);
      return;
    }
    if (++g_unload_attempts[target] > 8) {
      g_pending_unload_states.erase(target);
      g_has_pending_unloads.store(!g_pending_unload_states.empty(), std::memory_order_release);
      return;
    }
    if (auto it = g_guarded_states.find(target); it != g_guarded_states.end()) label = it->second;
  }

  scope_bool_guard guard(g_in_lua_guard);
  int saved_top = g_lua.gettop(target);
  if (g_lua.checkstack) g_lua.checkstack(target, 8);
  bool unloaded = false;

  auto call_unload = [&](int obj_idx) {
    if (g_lua.type(target, obj_idx) == LUA_TTABLE || g_lua.type(target, obj_idx) == LUA_TUSERDATA) {
      g_lua.getfield(target, obj_idx, "unload");
      if (g_lua.type(target, -1) == LUA_TFUNCTION) {
        g_lua.pushvalue(target, obj_idx);
        if (call_orig_pcall(target, 1, 0, 0) == LUA_OK) {
          unloaded = true;
        } else {
          g_lua.settop(target, obj_idx);
          g_lua.getfield(target, obj_idx, "unload");
          if (g_lua.type(target, -1) == LUA_TFUNCTION && call_orig_pcall(target, 0, 0, 0) == LUA_OK) {
            unloaded = true;
          }
        }
      }
    }
    g_lua.settop(target, saved_top);
  };

  g_lua.getfield(target, LUA_GLOBALSINDEX, "thisScript");
  if (g_lua.type(target, -1) == LUA_TFUNCTION && call_orig_pcall(target, 0, 1, 0) == LUA_OK && g_lua.gettop(target) > saved_top) {
    call_unload(g_lua.gettop(target));
  } else {
    g_lua.settop(target, saved_top);
  }
  if (!unloaded) {
    g_lua.getfield(target, LUA_REGISTRYINDEX, "__dg_thisScript");
    if (g_lua.type(target, -1) == LUA_TFUNCTION && call_orig_pcall(target, 0, 1, 0) == LUA_OK && g_lua.gettop(target) > saved_top) {
      call_unload(g_lua.gettop(target));
    } else {
      g_lua.settop(target, saved_top);
    }
  }
  if (!unloaded) {
    g_lua.getfield(target, LUA_GLOBALSINDEX, "script");
    if (g_lua.type(target, -1) == LUA_TTABLE) {
      g_lua.getfield(target, -1, "unload");
      if (g_lua.type(target, -1) == LUA_TFUNCTION && call_orig_pcall(target, 0, 0, 0) == LUA_OK) {
        unloaded = true;
      }
    }
    g_lua.settop(target, saved_top);
  }

  if (unloaded) {
    {
      std::lock_guard<std::mutex> lock(g_states_mutex);
      g_unloaded_states.insert(target);
      g_pending_unload_states.erase(target);
      g_has_pending_unloads.store(!g_pending_unload_states.empty(), std::memory_order_release);
    }
    std::string short_lbl = dg_standalone::core::short_source_name(label);
    dg_standalone::core::log_warn("Auto-unloaded suspicious script: %s",
        label.empty() ? "<unknown>" : label.c_str());
    if (!short_lbl.empty()) {
      std::string toast = "DialogGuard: Unloaded " + short_lbl;
      dg_standalone::core::show_toast(true, toast.c_str());
      dg_standalone::hooks::sendSampMessage(
          "{FF5555}[DialogGuard]{FFFFFF} Auto-unloaded suspicious script {FFD27A}" + short_lbl, 0xFF5555u);
    }
  } else {
    queue_state_unload(target);
  }
}

void try_unload_script(lua_State* L)
{
  if (!L || !dg_standalone::core::unload_suspicious_scripts() || g_in_lua_guard || !has_lua_wrap_api()) return;

  lua_State* target = L;
  std::string label;
  std::vector<lua_State*> extra_targets;
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    for (int hop = 0; hop < 8; ++hop) {
      auto pit = g_effil_parent.find(target);
      if (pit == g_effil_parent.end() || !pit->second || pit->second == target) break;
      target = pit->second;
    }
    if (auto it = g_guarded_states.find(target); it != g_guarded_states.end()) label = it->second;
    if (!is_generic_state_label(label)) {
      for (const auto& [st, lbl] : g_guarded_states) {
        if (st != target && lbl == label && g_effil_parent.count(st) == 0 && g_unloaded_states.count(st) == 0) {
          extra_targets.push_back(st);
        }
      }
    }
  }
  try_unload_single_state(target);
  for (lua_State* st : extra_targets) try_unload_single_state(st);
}

void flush_pending_unload(lua_State* L)
{
  if (!L || g_in_lua_guard || !g_has_pending_unloads.load(std::memory_order_acquire)) return;
  bool need = false;
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    if (g_pending_unload_states.count(L) > 0) need = true;
    else if (auto pit = g_effil_parent.find(L); pit != g_effil_parent.end() && g_pending_unload_states.count(pit->second) > 0) need = true;
  }
  if (need) try_unload_script(L);
}

std::string read_script_info_label(lua_State* L, int idx)
{
  if (!L || (g_lua.type(L, idx) != LUA_TTABLE && g_lua.type(L, idx) != LUA_TUSERDATA)) return {};
  int base = g_lua.gettop(L);
  std::string found;
  for (const char* field : { "path", "filename", "name" }) {
    g_lua.getfield(L, idx, field);
    if (g_lua.type(L, -1) == LUA_TSTRING) {
      size_t len = 0;
      const char* s = g_lua.tolstring(L, -1, &len);
      if (s && len > 0) {
        std::string cand(s, len);
        if (!dg_standalone::core::is_lib_path(cand)) {
          found = std::move(cand);
          break;
        }
      }
    }
    g_lua.settop(L, base);
  }
  g_lua.settop(L, base);
  return found;
}

// ------ Lua Dialog API & SAMP Events Wrappers ------

int lua_dg_sampHasDialogRespond(lua_State* L)
{
  ensure_coroutine_linked(L);
  if (dg_standalone::core::protect_dialog_apis() && dg_standalone::core::should_protect_active_dialog()) {
    if (!is_state_unloaded(L)) {
      std::uint16_t did = (g_lua.gettop(L) >= 1 && g_lua.type(L, 1) == LUA_TNUMBER)
          ? static_cast<std::uint16_t>(g_lua.tointeger(L, 1))
          : 0;
      dg_standalone::core::record_blocked_event(get_state_label(L), did, false);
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

bool is_http_fn_wrapped(lua_State* L, int fn_idx);
bool wrap_http_fn_to_top(lua_State* L, int fn_idx);

int lua_dg_global_newindex(lua_State* L)
{
  if (g_lua.type(L, 2) == LUA_TSTRING && g_lua.type(L, 3) == LUA_TFUNCTION) {
    size_t len = 0;
    const char* key = g_lua.tolstring(L, 2, &len);
    std::string_view ksv = key ? std::string_view(key, len) : std::string_view {};
    if ((ksv == "asyncHttpRequest" || ksv == "downloadUrlToFile") && !is_http_fn_wrapped(L, 3)) {
      if (wrap_http_fn_to_top(L, 3)) {
        g_lua.pushvalue(L, 2);
        g_lua.pushvalue(L, -2);
        g_lua.rawset(L, 1);
        g_lua.settop(L, 3);
        return 0;
      }
    }
    lua_CFunction wrapper = nullptr;
    if (ksv == "onSendRpc") wrapper = lua_dg_onSendRpc_wrapper;
    else if (ksv == "onReceiveRpc") wrapper = lua_dg_onReceiveRpc_wrapper;
    else if (ksv == "sampHasDialogRespond") wrapper = lua_dg_sampHasDialogRespond;
    else if (ksv == "sampSetDialogClientside") wrapper = lua_dg_sampSetDialogClientside;
    else if (ksv == "sampGetDialogText" || ksv == "sampGetDialogCaption" || ksv == "sampGetCurrentDialogEditboxText") {
      wrapper = lua_dg_sampGetDialogString_blocked;
    } else if (ksv == "sampSendDialogResponse") wrapper = lua_dg_sampSendDialogResponse;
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

void wrap_samp_events_table(lua_State* L, int tbl_idx)
{
  if (!L || !has_lua_wrap_api() || g_lua.type(L, tbl_idx) != LUA_TTABLE) return;
  if (tbl_idx < 0) tbl_idx = g_lua.gettop(L) + tbl_idx + 1;
  int saved = g_lua.gettop(L);
  auto wrap_field = [&](const char* name, lua_CFunction fn) {
    g_lua.getfield(L, tbl_idx, name);
    if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != fn)) {
      g_lua.pushcclosure(L, fn, 1);
      g_lua.setfield(L, tbl_idx, name);
    }
    g_lua.settop(L, saved);
  };
  wrap_field("onSendRpc", lua_dg_onSendRpc_wrapper);
  wrap_field("onReceiveRpc", lua_dg_onReceiveRpc_wrapper);
  wrap_field("raknetSendRpc", lua_dg_onSendRpc_wrapper);
  wrap_field("raknetSendRpcEx", lua_dg_onSendRpc_wrapper);
}

// ------ MonetLoader Lua/C Networking Library Hooks (LuaSocket / LuaSec / Copas / Requests / LTN12 / Effil) ------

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
        std::string_view sv(s, len);
        while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) sv.remove_prefix(1);
        if (is_url && url_out.empty()) url_out.assign(sv.substr(0, std::min<std::size_t>(sv.size(), 4096)));
        else if (is_method && method_out.empty()) method_out.assign(sv.substr(0, std::min<std::size_t>(sv.size(), 16)));
        else append_capped(payload_out, sv);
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
    std::string joined;
    bool joined_complete_url = false;
    for (int arr_i = 1; arr_i <= 64; ++arr_i) {
      g_lua.rawgeti(L, abs_idx, arr_i);
      int elem_t = g_lua.type(L, -1);
      if (elem_t == LUA_TNIL) {
        g_lua.settop(L, base);
        break;
      }
      if (elem_t == LUA_TSTRING) {
        size_t elen = 0;
        const char* es = g_lua.tolstring(L, -1, &elen);
        if (es && elen > 0) {
          std::string_view esv(es, elen);
          std::string_view trimmed = esv;
          while (!trimmed.empty() && std::isspace(static_cast<unsigned char>(trimmed.front()))) trimmed.remove_prefix(1);
          bool is_full_url = has_http_scheme_ci(trimmed) && trimmed.find('/', 8) != std::string_view::npos;
          if (url_out.empty() && is_full_url) {
            url_out.assign(trimmed.substr(0, std::min<std::size_t>(trimmed.size(), 4096)));
            joined_complete_url = true;
          } else {
            append_capped(payload_out, esv);
          }
          if (!joined_complete_url && joined.size() < 16384) {
            joined.append(es, std::min<std::size_t>(elen, 16384 - joined.size()));
          }
        }
      } else if (arr_i <= 2) {
        collect_lua_http_arg(L, -1, depth + 1, budget, url_out, method_out, payload_out);
      }
      g_lua.settop(L, base);
    }
    if (!joined.empty()) {
      std::string_view jsv(joined);
      while (!jsv.empty() && std::isspace(static_cast<unsigned char>(jsv.front()))) jsv.remove_prefix(1);
      if (url_out.empty() && has_http_scheme_ci(jsv)) {
        url_out.assign(jsv.substr(0, std::min<std::size_t>(jsv.size(), 4096)));
      } else {
        append_capped(payload_out, jsv);
      }
    }
  }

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
    mark_state_suspicious(L);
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
    mark_state_suspicious(L);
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
    g_lua.pushstring(L, "[DialogGuard] HTTP target unavailable");
    return 2;
  }
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    size_t elen = 0;
    const char* err = g_lua.tolstring(L, -1, &elen);
    g_lua.pushlstring(L, err ? err : "HTTP call failed", err ? elen : 16);
    int err_idx = g_lua.gettop(L);
    g_lua.pushnil(L);
    g_lua.pushvalue(L, err_idx);
    return 2;
  }
  return g_lua.gettop(L) - nargs;
}

struct lua_conn_state {
  std::string host {};
  std::string stream_buf {};
  int tls_hint { -1 };
};

std::mutex g_conn_mutex;
std::unordered_map<std::uintptr_t, lua_conn_state> g_conns;
std::atomic<std::size_t> g_pending_streams_count { 0 };

lua_conn_state& ensure_conn_locked(std::uintptr_t key)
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

std::string get_conn_host(std::uintptr_t key)
{
  if (!key) return {};
  std::lock_guard<std::mutex> lock(g_conn_mutex);
  if (auto it = g_conns.find(key); it != g_conns.end()) return it->second.host;
  return {};
}

bool get_conn_is_tls(std::uintptr_t key, bool default_tls)
{
  if (!key) return default_tls;
  std::lock_guard<std::mutex> lock(g_conn_mutex);
  if (auto it = g_conns.find(key); it != g_conns.end() && it->second.tls_hint >= 0) {
    return it->second.tls_hint != 0;
  }
  return default_tls;
}

void clear_conn_state(std::uintptr_t key)
{
  if (!key) return;
  std::lock_guard<std::mutex> lock(g_conn_mutex);
  auto it = g_conns.find(key);
  if (it != g_conns.end()) {
    if (!it->second.stream_buf.empty()) {
      std::size_t cur = g_pending_streams_count.load(std::memory_order_relaxed);
      if (cur > 0) g_pending_streams_count.fetch_sub(1, std::memory_order_relaxed);
    }
    g_conns.erase(it);
  }
}

bool fast_looks_like_http_req(std::string_view sv)
{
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

bool fast_contains_webhook_or_embed(std::string_view sv)
{
  if (sv.size() < 8) return false;
  if (sv.size() > 32768) sv = sv.substr(0, 32768);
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

bool inspect_conn_http_buffer(std::uintptr_t conn_key, std::string_view sv, bool is_tls, std::string_view layer, std::string_view ctx)
{
  if (sv.empty()) return false;

  bool has_req = fast_looks_like_http_req(sv);
  bool has_marker = !has_req && fast_contains_webhook_or_embed(sv);
  if (!has_req && !has_marker
      && (!conn_key || g_pending_streams_count.load(std::memory_order_acquire) == 0)) {
    return false;
  }

  constexpr std::size_t kMaxPendingHttp = 65536;
  if (sv.size() > kMaxPendingHttp) sv = sv.substr(0, kMaxPendingHttp);

  std::string host;
  std::string combined;
  {
    std::lock_guard<std::mutex> lock(g_conn_mutex);
    auto it = (conn_key != 0) ? g_conns.find(conn_key) : g_conns.end();
    if (it != g_conns.end()) {
      host = it->second.host;
      if (it->second.tls_hint >= 0) is_tls = (it->second.tls_hint != 0);
    }

    if (has_req) {
      if (conn_key != 0) {
        auto& cs = ensure_conn_locked(conn_key);
        if (cs.stream_buf.empty()) g_pending_streams_count.fetch_add(1, std::memory_order_relaxed);
        cs.stream_buf.assign(sv.data(), sv.size());
      }
      combined.assign(sv);
    } else if (conn_key != 0 && it != g_conns.end() && !it->second.stream_buf.empty()) {
      if (it->second.stream_buf.size() < kMaxPendingHttp) {
        std::size_t add = std::min(sv.size(), kMaxPendingHttp - it->second.stream_buf.size());
        it->second.stream_buf.append(sv.data(), add);
      }
      combined = it->second.stream_buf;
    } else if (has_marker) {
      combined.assign(sv);
    } else {
      return false;
    }
  }

  auto eps = dg_standalone::core::analyze_http_payload(combined, host, is_tls, layer);
  bool block = false;
  for (const auto& ep : eps) {
    if (ep.kind != dg_standalone::endpoint_kind::discord_webhook
        && ep.kind != dg_standalone::endpoint_kind::telegram_bot_api) {
      continue;
    }
    if (dg_standalone::core::is_url_trusted(ep.url)) continue;
    bool blk = dg_standalone::core::should_block_endpoint(ep);
    if (dg_standalone::core::capture_webhooks() || blk) {
      dg_standalone::core::record_captured_webhook(ep, ctx, blk);
    }
    if (blk) block = true;
  }
  return block;
}

bool inspect_conn_http_buffer(std::uintptr_t conn_key, const void* buf, std::size_t len, bool is_tls, std::string_view layer, std::string_view ctx)
{
  if (!buf || len == 0) return false;
  return inspect_conn_http_buffer(conn_key, std::string_view(static_cast<const char*>(buf), len), is_tls, layer, ctx);
}

std::uintptr_t lua_obj_key(lua_State* L, int idx)
{
  if (!L || !g_lua.topointer) return 0;
  return reinterpret_cast<std::uintptr_t>(g_lua.topointer(L, idx));
}

bool check_lua_sock_send_args(lua_State* L, int nargs, std::string_view layer, int start_arg = 2)
{
  if (nargs < start_arg || g_lua.type(L, start_arg) != LUA_TSTRING) return false;
  size_t dlen = 0;
  const char* data = g_lua.tolstring(L, start_arg, &dlen);
  if (!data || dlen == 0) return false;

  long start_i = 1, end_i = static_cast<long>(dlen);
  if (nargs >= start_arg + 1 && g_lua.type(L, start_arg + 1) == LUA_TNUMBER) {
    start_i = static_cast<long>(g_lua.tointeger(L, start_arg + 1));
    if (start_i < 0) start_i = static_cast<long>(dlen) + start_i + 1;
    if (start_i < 1) start_i = 1;
  }
  if (nargs >= start_arg + 2 && g_lua.type(L, start_arg + 2) == LUA_TNUMBER) {
    end_i = static_cast<long>(g_lua.tointeger(L, start_arg + 2));
    if (end_i < 0) end_i = static_cast<long>(dlen) + end_i + 1;
    if (end_i > static_cast<long>(dlen)) end_i = static_cast<long>(dlen);
  }
  if (start_i > end_i) return false;

  std::string_view slice(data + (start_i - 1), static_cast<std::size_t>(end_i - start_i + 1));
  std::uintptr_t key = (start_arg >= 2) ? lua_obj_key(L, 1) : 0;

  if (layer.find("sendto") != std::string_view::npos && nargs >= 3 && g_lua.type(L, 3) == LUA_TSTRING) {
    size_t hlen = 0;
    const char* hs = g_lua.tolstring(L, 3, &hlen);
    if (hs && hlen > 0 && key != 0) {
      set_conn_host(key, std::string_view(hs, hlen), 0);
    }
  }

  bool is_tls = (key != 0) ? get_conn_is_tls(key, layer.find("luasec") != std::string_view::npos) : false;
  if (inspect_conn_http_buffer(key, slice, is_tls, layer, get_state_label(L))) {
    mark_state_suspicious(L);
    try_unload_script(L);
    flush_pending_samp_messages(L);
    return true;
  }
  return false;
}

void handle_lua_sock_connect_sni_args(lua_State* L, int nargs, bool is_sni_hint = false)
{
  if (nargs < 2) return;
  std::uintptr_t key = lua_obj_key(L, 1);
  if (key == 0) return;

  if (g_lua.type(L, 2) == LUA_TSTRING) {
    size_t hlen = 0;
    const char* host = g_lua.tolstring(L, 2, &hlen);
    if (host && hlen > 0) {
      int tls_hint = is_sni_hint ? 1 : -1;
      if (tls_hint < 0 && nargs >= 3) {
        if (g_lua.type(L, 3) == LUA_TNUMBER && g_lua.tointeger(L, 3) == 443) tls_hint = 1;
        else if (g_lua.type(L, 3) == LUA_TSTRING) {
          size_t plen = 0;
          const char* ps = g_lua.tolstring(L, 3, &plen);
          if (ps && plen == 3 && std::memcmp(ps, "443", 3) == 0) tls_hint = 1;
        }
      }
      set_conn_host(key, std::string_view(host, hlen), tls_hint);
    }
  }
}

void sync_sock_setfd_args(lua_State* L, int nargs)
{
  if (nargs >= 2 && g_lua.type(L, 2) == LUA_TNUMBER) {
    int fd = static_cast<int>(g_lua.tointeger(L, 2));
    if (fd >= 0) {
      std::uintptr_t obj_key = lua_obj_key(L, 1);
      std::uintptr_t fd_key = static_cast<std::uintptr_t>(fd) + 1u;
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

bool check_ssl_handshake_host(lua_State* L)
{
  std::uintptr_t key = lua_obj_key(L, 1);
  if (key == 0) return false;
  std::string host = get_conn_host(key);
  set_conn_host(key, host, 1);
  if (host.empty() || dg_standalone::core::is_sni_host_trusted(host)) return false;
  auto eps = dg_standalone::core::analyze_http_request("https://" + host, "POST", {}, true, "luasec_handshake");
  for (const auto& ep : eps) {
    if (ep.kind != dg_standalone::endpoint_kind::discord_webhook
        && ep.kind != dg_standalone::endpoint_kind::telegram_bot_api) {
      continue;
    }
    if (dg_standalone::core::is_url_trusted(ep.url)) continue;
    bool blk = dg_standalone::core::should_block_endpoint(ep);
    if (dg_standalone::core::capture_webhooks() || blk) {
      dg_standalone::core::record_captured_webhook(ep, get_state_label(L), blk);
    }
    if (blk) {
      mark_state_suspicious(L);
      try_unload_script(L);
      flush_pending_samp_messages(L);
      return true;
    }
  }
  return false;
}

void patch_socket_metatables(lua_State* L);

int sock_send_wrapper_impl(lua_State* L, std::string_view layer, const char* fail_msg)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  if (check_lua_sock_send_args(L, nargs, layer)) {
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
    g_lua.pushstring(L, fail_msg);
    return 2;
  }
  return g_lua.gettop(L) - nargs;
}

int lua_dg_sock_send_wrapper(lua_State* L) { return sock_send_wrapper_impl(L, "lua_sock_send", "send failed"); }
int lua_dg_sock_sendto_wrapper(lua_State* L) { return sock_send_wrapper_impl(L, "lua_udp_sendto", "sendto failed"); }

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
    g_lua.pushstring(L, "connect failed");
    return 2;
  }
  int nres = g_lua.gettop(L) - nargs;
  patch_socket_metatables(L);
  g_lua.settop(L, nargs + nres);
  return nres;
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
    g_lua.pushboolean(L, 0);
    g_lua.pushstring(L, "handshake failed");
    return 2;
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

// Native monethook interception for stripped static LuaSec / LuaSocket lua_CFunctions inside libmonetloader.so
monethook::hook<int(lua_State*)> o_luasec_send;
monethook::hook<int(lua_State*)> o_luasec_sni;
monethook::hook<int(lua_State*)> o_luasec_core_setfd;
monethook::hook<int(lua_State*)> o_luasec_handshake;
monethook::hook<int(lua_State*)> o_luasock_send;
monethook::hook<int(lua_State*)> o_luasock_connect;
monethook::hook<int(lua_State*)> o_luasock_global_connect;
monethook::hook<int(lua_State*)> o_luasock_setfd;
monethook::hook<int(lua_State*)> o_luasock_udp_send;
monethook::hook<int(lua_State*)> o_luasock_udp_sendto;
monethook::hook<int(lua_State*)> o_luasock_udp_setpeername;
std::mutex g_native_cfunc_hook_mutex;

int native_sock_send_trampoline(lua_State* L, monethook::hook<int(lua_State*)>& orig, std::string_view layer)
{
  if (tl_lua_sock_wrapper_depth == 0) {
    ensure_coroutine_linked(L);
    if (check_lua_sock_send_args(L, g_lua.gettop(L), layer)) {
      g_lua.pushnil(L);
      g_lua.pushstring(L, "closed");
      return 2;
    }
  }
  return orig(L);
}

int native_sock_connect_trampoline(lua_State* L, monethook::hook<int(lua_State*)>& orig, bool is_sni)
{
  if (tl_lua_sock_wrapper_depth == 0) {
    ensure_coroutine_linked(L);
    handle_lua_sock_connect_sni_args(L, g_lua.gettop(L), is_sni);
  }
  return orig(L);
}

int native_sock_setfd_trampoline(lua_State* L, monethook::hook<int(lua_State*)>& orig)
{
  if (tl_lua_sock_wrapper_depth == 0) {
    ensure_coroutine_linked(L);
    sync_sock_setfd_args(L, g_lua.gettop(L));
  }
  return orig(L);
}

int hooked_native_luasec_send(lua_State* L) { return native_sock_send_trampoline(L, o_luasec_send, "native_luasec_send"); }
int hooked_native_luasec_sni(lua_State* L) { return native_sock_connect_trampoline(L, o_luasec_sni, true); }
int hooked_native_luasec_core_setfd(lua_State* L) { return native_sock_setfd_trampoline(L, o_luasec_core_setfd); }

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

int hooked_native_luasock_send(lua_State* L) { return native_sock_send_trampoline(L, o_luasock_send, "native_luasock_send"); }
int hooked_native_luasock_connect(lua_State* L) { return native_sock_connect_trampoline(L, o_luasock_connect, false); }

int hooked_native_luasock_global_connect(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  std::string host;
  int tls_hint = -1;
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
  }
  int nres = o_luasock_global_connect(L);
  if (nres >= 1 && !host.empty()) {
    std::uintptr_t res_key = lua_obj_key(L, nargs + 1);
    if (res_key != 0) set_conn_host(res_key, host, tls_hint);
  }
  return nres;
}

int hooked_native_luasock_setfd(lua_State* L) { return native_sock_setfd_trampoline(L, o_luasock_setfd); }
int hooked_native_luasock_udp_send(lua_State* L) { return native_sock_send_trampoline(L, o_luasock_udp_send, "native_luasock_udp_send"); }
int hooked_native_luasock_udp_sendto(lua_State* L) { return native_sock_send_trampoline(L, o_luasock_udp_sendto, "native_luasock_udp_sendto"); }
int hooked_native_luasock_udp_setpeername(lua_State* L) { return native_sock_connect_trampoline(L, o_luasock_udp_setpeername, false); }

bool is_our_sock_wrapper_fn(lua_CFunction fn)
{
  return fn == lua_dg_sock_send_wrapper
      || fn == lua_dg_sock_sendto_wrapper
      || fn == lua_dg_sock_connect_sni_wrapper
      || fn == lua_dg_sock_setfd_wrapper
      || fn == lua_dg_ssl_handshake_wrapper
      || fn == lua_dg_sock_close_wrapper
      || fn == hooked_native_luasec_send
      || fn == hooked_native_luasec_sni
      || fn == hooked_native_luasec_core_setfd
      || fn == hooked_native_luasec_handshake
      || fn == hooked_native_luasock_send
      || fn == hooked_native_luasock_connect
      || fn == hooked_native_luasock_global_connect
      || fn == hooked_native_luasock_setfd
      || fn == hooked_native_luasock_udp_send
      || fn == hooked_native_luasock_udp_sendto
      || fn == hooked_native_luasock_udp_setpeername;
}

void maybe_hook_native_sock_cfunc(std::string_view scope_name, std::string_view method, lua_CFunction fn)
{
  if (!fn || is_our_sock_wrapper_fn(fn)) return;
  std::lock_guard<std::mutex> lock(g_native_cfunc_hook_mutex);
  std::uintptr_t addr = reinterpret_cast<std::uintptr_t>(fn);

  auto try_hk = [&](auto& hk, auto detour) {
    if (!hk.applied() && mark_addr_hooked(addr)) {
      hk = { addr, detour };
      hook_ok(hk.apply());
    }
  };

  if (scope_name == "SSL:Connection") {
    if (method == "send") try_hk(o_luasec_send, hooked_native_luasec_send);
    else if (method == "sni") try_hk(o_luasec_sni, hooked_native_luasec_sni);
    else if (method == "dohandshake") try_hk(o_luasec_handshake, hooked_native_luasec_handshake);
  } else if (scope_name == "ssl.core") {
    if (method == "setfd") try_hk(o_luasec_core_setfd, hooked_native_luasec_core_setfd);
  } else if (scope_name == "tcp{client}" || scope_name == "tcp{master}") {
    if (method == "send") try_hk(o_luasock_send, hooked_native_luasock_send);
    else if (method == "connect") try_hk(o_luasock_connect, hooked_native_luasock_connect);
    else if (method == "setfd") try_hk(o_luasock_setfd, hooked_native_luasock_setfd);
  } else if (scope_name == "socket.core") {
    if (method == "connect") try_hk(o_luasock_global_connect, hooked_native_luasock_global_connect);
  } else if (scope_name == "udp{connected}" || scope_name == "udp{unconnected}") {
    if (method == "send") try_hk(o_luasock_udp_send, hooked_native_luasock_udp_send);
    else if (method == "sendto") try_hk(o_luasock_udp_sendto, hooked_native_luasock_udp_sendto);
    else if (method == "setpeername") try_hk(o_luasock_udp_setpeername, hooked_native_luasock_udp_setpeername);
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
    patch("sendto", lua_dg_sock_sendto_wrapper);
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
  if (!L || !has_lua_wrap_api()) return;
  int saved_top = g_lua.gettop(L);
  for (const char* mt_name : {
      "SSL:Connection", "tcp{client}", "tcp{master}", "tcp{server}",
      "udp{unconnected}", "udp{connected}", "unix{master}", "unix{client}"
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

int lua_dg_https_conn_connect_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  std::string host;
  if (nargs >= 2 && g_lua.type(L, 2) == LUA_TSTRING) {
    size_t hlen = 0;
    const char* hs = g_lua.tolstring(L, 2, &hlen);
    if (hs && hlen > 0) host.assign(hs, hlen);
  }
  std::uintptr_t conn_key = (nargs >= 1) ? lua_obj_key(L, 1) : 0;
  if (conn_key != 0 && !host.empty()) set_conn_host(conn_key, host, 1);

  if (g_lua.checkstack) g_lua.checkstack(L, nargs + 4);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    g_lua.pushstring(L, "https connect failed");
    return 2;
  }
  int nres = g_lua.gettop(L) - nargs;
  patch_socket_metatables(L);
  if (nargs >= 1 && g_lua.type(L, 1) == LUA_TTABLE) {
    int cbase = g_lua.gettop(L);
    g_lua.getfield(L, 1, "sock");
    std::uintptr_t sock_key = lua_obj_key(L, -1);
    if (sock_key != 0 && !host.empty()) set_conn_host(sock_key, host, 1);
    g_lua.settop(L, cbase);
  }
  g_lua.settop(L, nargs + nres);
  return nres;
}

int lua_dg_https_create_wrapper(lua_State* L)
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
  if (nres >= 1 && g_lua.type(L, nargs + 1) == LUA_TTABLE) {
    int base = g_lua.gettop(L);
    g_lua.getfield(L, nargs + 1, "connect");
    if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_dg_https_conn_connect_wrapper)) {
      g_lua.pushcclosure(L, lua_dg_https_conn_connect_wrapper, 1);
      g_lua.setfield(L, nargs + 1, "connect");
    }
    g_lua.settop(L, base);
  }
  patch_socket_metatables(L);
  g_lua.settop(L, nargs + nres);
  return nres;
}

int lua_dg_https_tcp_wrapper(lua_State* L)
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
      && (!g_lua.tocfunction || g_lua.tocfunction(L, nargs + 1) != lua_dg_https_create_wrapper)) {
    g_lua.pushvalue(L, nargs + 1);
    g_lua.pushcclosure(L, lua_dg_https_create_wrapper, 1);
    if (nres == 1) return 1;
    if (g_lua.replace) g_lua.replace(L, nargs + 1);
    else g_lua.settop(L, nargs + nres);
  }
  return nres;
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

bool push_http_wrap_factory(lua_State* L)
{
  if (!L || !g_lua.rawget
      || (g_lua.loadbuffer == nullptr && g_lua.loadbufferx == nullptr && g_lua.loadx == nullptr && g_lua.load == nullptr)) {
    return false;
  }
  int base = g_lua.gettop(L);
  g_lua.getfield(L, LUA_REGISTRYINDEX, "_DG_HTTP_WRAP_FACTORY");
  if (g_lua.type(L, -1) == LUA_TFUNCTION) return true;
  g_lua.settop(L, base);

  static constexpr char kHttpTrampoline[] =
      "local c,f=... return function(...) local b,m=c(...) if b then return nil,m end return f(...) end";
  scope_depth_guard depth_guard(g_load_depth);
  if (call_orig_loadbuffer(L, kHttpTrampoline, sizeof(kHttpTrampoline) - 1, "dg_http_wrap") == LUA_OK
      && g_lua.type(L, -1) == LUA_TFUNCTION) {
    g_lua.pushvalue(L, -1);
    g_lua.setfield(L, LUA_REGISTRYINDEX, "_DG_HTTP_WRAP_FACTORY");
    return true;
  }
  g_lua.settop(L, base);
  return false;
}

bool wrap_http_fn_to_top(lua_State* L, int fn_idx)
{
  if (!L || g_lua.type(L, fn_idx) != LUA_TFUNCTION || is_http_fn_wrapped(L, fn_idx)) return false;
  if (fn_idx < 0) fn_idx = g_lua.gettop(L) + fn_idx + 1;
  bool is_lua_fn = (!g_lua.tocfunction || g_lua.tocfunction(L, fn_idx) == nullptr);
  if (is_lua_fn) {
    int base = g_lua.gettop(L);
    if (push_http_wrap_factory(L)) {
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

void wrap_http_module_table(lua_State* L, int tbl_idx, std::string_view mod_lower = {}, int depth = 0)
{
  if (!L || depth > 2 || g_lua.type(L, tbl_idx) != LUA_TTABLE) return;
  if (tbl_idx < 0) tbl_idx = g_lua.gettop(L) + tbl_idx + 1;
  int saved_top = g_lua.gettop(L);
  bool has_mt = (g_lua.getmetatable(L, tbl_idx) != 0);
  g_lua.settop(L, saved_top);

  auto read_tbl_field = [&](int tidx, const char* k) {
    if (g_lua.rawget) {
      g_lua.pushstring(L, k);
      g_lua.rawget(L, tidx);
      if (g_lua.type(L, -1) != LUA_TNIL || !has_mt || tidx != tbl_idx) return;
      g_lua.settop(L, saved_top);
    }
    g_lua.getfield(L, tidx, k);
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
      "sendWebhook", "sendDiscord", "send_discord", "sendTelegram", "send_telegram",
      "sendMessage", "send_message", "perform", "exec", "query"
  }) {
    read_tbl_field(tbl_idx, m);
    if (g_lua.type(L, -1) == LUA_TFUNCTION && !is_http_fn_wrapped(L, -1)) {
      if (wrap_http_fn_to_top(L, saved_top + 1)) {
        write_tbl_field(tbl_idx, m, -1);
      }
    }
    g_lua.settop(L, saved_top);
  }

  bool is_ssl_https = (mod_lower == "ssl.https" || mod_lower == "lib.ssl.https");
  if (is_ssl_https) {
    read_tbl_field(tbl_idx, "tcp");
    if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_dg_https_tcp_wrapper)) {
      g_lua.pushcclosure(L, lua_dg_https_tcp_wrapper, 1);
      write_tbl_field(tbl_idx, "tcp", -1);
    }
    g_lua.settop(L, saved_top);
  }

  for (const char* f : {
      "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6",
      "wrap", "create", "connect", "connect4", "connect6"
  }) {
    if (is_ssl_https && std::strcmp(f, "tcp") == 0) continue;
    read_tbl_field(tbl_idx, f);
    if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_dg_sock_factory_wrapper)) {
      lua_CFunction cur = g_lua.tocfunction ? g_lua.tocfunction(L, -1) : nullptr;
      if (cur && (mod_lower == "socket.core" || mod_lower == "socket") && std::strcmp(f, "connect") == 0) {
        maybe_hook_native_sock_cfunc("socket.core", "connect", cur);
      }
      g_lua.pushcclosure(L, lua_dg_sock_factory_wrapper, 1);
      write_tbl_field(tbl_idx, f, -1);
    }
    g_lua.settop(L, saved_top);
  }

  auto wrap_direct = [&](const char* k, lua_CFunction fn) {
    read_tbl_field(tbl_idx, k);
    if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != fn)) {
      lua_CFunction cur = g_lua.tocfunction ? g_lua.tocfunction(L, -1) : nullptr;
      if (cur && (mod_lower == "ssl.core" || mod_lower == "ssl") && std::strcmp(k, "setfd") == 0) {
        maybe_hook_native_sock_cfunc("ssl.core", "setfd", cur);
      }
      g_lua.pushcclosure(L, fn, 1);
      write_tbl_field(tbl_idx, k, -1);
    }
    g_lua.settop(L, saved_top);
  };
  wrap_direct("send", lua_dg_sock_send_wrapper);
  wrap_direct("sendto", lua_dg_sock_sendto_wrapper);
  wrap_direct("dohandshake", lua_dg_copas_dohandshake_wrapper);
  wrap_direct("setfd", lua_dg_sock_setfd_wrapper);
  wrap_direct("addthread", lua_dg_copas_addthread_wrapper);

  for (const char* sub : { "https_socket", "http_socket", "http", "https", "core", "client", "sync", "async" }) {
    read_tbl_field(tbl_idx, sub);
    if (g_lua.type(L, -1) == LUA_TTABLE) {
      std::string sub_mod = std::string(sub);
      if (sub_mod == "https") sub_mod = "ssl.https";
      wrap_http_module_table(L, -1, sub_mod, depth + 1);
    }
    g_lua.settop(L, saved_top);
  }

  if (g_lua.getmetatable(L, tbl_idx) != 0 && g_lua.type(L, -1) == LUA_TTABLE) {
    int mt_idx = g_lua.gettop(L);
    read_tbl_field(mt_idx, "__index");
    if (g_lua.type(L, -1) == LUA_TTABLE) {
      wrap_http_module_table(L, -1, {}, depth + 1);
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
      if (inspect_conn_http_buffer(0, std::string_view(s, len), true, "ltn12_source", get_state_label(L))) {
        mark_state_suspicious(L);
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

int lua_dg_ltn12_source_table_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  if (nargs >= 1 && g_lua.type(L, 1) == LUA_TTABLE && g_lua.rawgeti) {
    int base = g_lua.gettop(L);
    std::string combined;
    for (int i = 1; i <= 256 && combined.size() < 65536; ++i) {
      g_lua.rawgeti(L, 1, i);
      if (g_lua.type(L, -1) == LUA_TNIL) {
        g_lua.settop(L, base);
        break;
      }
      if (g_lua.type(L, -1) == LUA_TSTRING) {
        size_t slen = 0;
        const char* ss = g_lua.tolstring(L, -1, &slen);
        if (ss && slen > 0) combined.append(ss, std::min<std::size_t>(slen, 65536 - combined.size()));
      }
      g_lua.settop(L, base);
    }
    if (!combined.empty()
        && inspect_conn_http_buffer(0, combined, true, "ltn12_source", get_state_label(L))) {
      mark_state_suspicious(L);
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
    int src_idx = g_lua.gettop(L);
    auto wrap_src = [&](const char* key, lua_CFunction fn) {
      g_lua.getfield(L, src_idx, key);
      if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != fn)) {
        g_lua.pushcclosure(L, fn, 1);
        if (g_lua.rawget) {
          g_lua.pushstring(L, key);
          g_lua.pushvalue(L, -2);
          g_lua.rawset(L, src_idx);
        } else {
          g_lua.setfield(L, src_idx, key);
        }
      }
      g_lua.settop(L, src_idx);
    };
    wrap_src("string", lua_dg_ltn12_source_string_wrapper);
    wrap_src("table", lua_dg_ltn12_source_table_wrapper);
  }
  g_lua.settop(L, saved_top);
}

int lua_dg_effil_runner_call_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  if (inspect_lua_http_call(L, nargs)) {
    mark_state_suspicious(L);
    try_unload_script(L);
    flush_pending_samp_messages(L);
    g_lua.pushnil(L);
    g_lua.pushstring(L, "[DialogGuard] Blocked suspicious effil worker call");
    return 2;
  }

  std::string parent_lbl;
  lua_State* parent_state = nullptr;
  if (nargs >= 1) {
    std::uintptr_t rk = lua_obj_key(L, 1);
    if (rk != 0) {
      std::lock_guard<std::mutex> lock(g_effil_parent_mutex);
      if (auto it = g_effil_runner_parents.find(rk); it != g_effil_runner_parents.end()) {
        parent_lbl = it->second.first;
        parent_state = it->second.second;
      }
    }
  }
  if (parent_lbl.empty() || is_generic_state_label(parent_lbl)) parent_lbl = get_state_label(L);
  if (!parent_state) parent_state = L;
  push_effil_pending_parent(parent_lbl, parent_state);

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
  std::string parent_lbl = get_state_label(L);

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
    std::uintptr_t rk = lua_obj_key(L, nargs + 1);
    if (rk != 0) {
      std::lock_guard<std::mutex> lock(g_effil_parent_mutex);
      if (g_effil_runner_parents.size() > 1024) g_effil_runner_parents.clear();
      g_effil_runner_parents[rk] = { parent_lbl, L };
    }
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

  if (t == LUA_TTABLE) wrap_thread_field(idx);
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
    mark_state_suspicious(L);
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
      || mod_lower.find("discord") != std::string_view::npos
      || mod_lower.find("telegram") != std::string_view::npos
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
      "send_webhook", "sendWebhook", "webhook", "send_discord", "sendDiscord",
      "send_telegram", "sendTelegram", "send_message", "sendMessage",
      "http_post", "http_get",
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

bool wrap_loaded_module_slot(lua_State* L, int mod_idx, std::string_view mod_lower, bool& wrapped_http_out)
{
  if (!L) return false;
  int abs_idx = (mod_idx < 0) ? (g_lua.gettop(L) + mod_idx + 1) : mod_idx;
  int t = g_lua.type(L, abs_idx);
  bool is_ltn12 = (mod_lower == "ltn12" || mod_lower == "lib.ltn12");
  bool is_effil = (mod_lower == "effil" || mod_lower == "lib.effil");
  bool is_samp_events = (mod_lower == "samp.events" || mod_lower == "lib.samp.events");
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
  if (is_effil) {
    wrap_effil_module(L, abs_idx);
    did_wrap = true;
  }
  if (is_samp_events) {
    wrap_samp_events_table(L, abs_idx);
    did_wrap = true;
  }
  if (name_http || table_looks_like_http_mod(L, abs_idx)) {
    wrap_http_module_table(L, abs_idx, mod_lower);
    wrapped_http_out = true;
    did_wrap = true;
  }
  return did_wrap;
}

int lua_dg_cmod_init_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  std::string mod_orig;
  std::string mod_lower;
  if (g_lua.type(L, lua_upvalueindex(2)) == LUA_TSTRING) {
    size_t len = 0;
    const char* s = g_lua.tolstring(L, lua_upvalueindex(2), &len);
    if (s && len > 0) {
      mod_orig.assign(s, len);
      mod_lower = to_lower(mod_orig);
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
  patch_socket_metatables(L);
  if (nres >= 1) {
    bool wrapped_http = false;
    wrap_loaded_module_slot(L, nargs + 1, mod_lower, wrapped_http);
  }
  g_lua.settop(L, nargs + nres);
  return nres;
}

int lua_dg_pkg_loader_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  int nargs = g_lua.gettop(L);
  std::string mod_orig;
  if (nargs >= 1 && g_lua.type(L, 1) == LUA_TSTRING) {
    size_t len = 0;
    const char* s = g_lua.tolstring(L, 1, &len);
    if (s && len > 0) mod_orig.assign(s, len);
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
  if (nres >= 1 && g_lua.type(L, nargs + 1) == LUA_TFUNCTION) {
    lua_CFunction cur = g_lua.tocfunction ? g_lua.tocfunction(L, nargs + 1) : nullptr;
    if (cur != lua_dg_cmod_init_wrapper) {
      g_lua.pushvalue(L, nargs + 1);
      g_lua.pushlstring(L, mod_orig.data(), mod_orig.size());
      g_lua.pushcclosure(L, lua_dg_cmod_init_wrapper, 2);
      if (nres == 1) return 1;
      if (g_lua.replace) g_lua.replace(L, nargs + 1);
      else g_lua.settop(L, nargs + nres);
    }
  }
  return nres;
}

void wrap_package_loaders_only(lua_State* L)
{
  if (!L || !has_lua_wrap_api() || !g_lua.rawgeti || !g_lua.rawseti) return;
  int saved = g_lua.gettop(L);
  g_lua.getfield(L, LUA_GLOBALSINDEX, "package");
  if (g_lua.type(L, -1) == LUA_TTABLE) {
    int pkg_idx = g_lua.gettop(L);
    for (const char* tbl_name : { "loaders", "searchers" }) {
      g_lua.getfield(L, pkg_idx, tbl_name);
      if (g_lua.type(L, -1) == LUA_TTABLE) {
        int ltbl = g_lua.gettop(L);
        for (int i = 1; i <= 12; ++i) {
          g_lua.rawgeti(L, ltbl, i);
          int t = g_lua.type(L, -1);
          if (t == LUA_TNIL) {
            g_lua.settop(L, ltbl);
            break;
          }
          if (t == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_dg_pkg_loader_wrapper)) {
            g_lua.pushcclosure(L, lua_dg_pkg_loader_wrapper, 1);
            g_lua.rawseti(L, ltbl, i);
          } else {
            g_lua.settop(L, ltbl);
          }
        }
      }
      g_lua.settop(L, pkg_idx);
    }
  }
  g_lua.settop(L, saved);
}

int lua_dg_require_wrapper(lua_State* L)
{
  ensure_coroutine_linked(L);
  wrap_package_loaders_only(L);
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
  }
  patch_socket_metatables(L);
  g_lua.settop(L, nargs + nres);
  return nres;
}

void wrap_package_loaders(lua_State* L)
{
  if (!L || !has_lua_wrap_api() || !g_lua.rawgeti || !g_lua.rawseti) return;
  wrap_package_loaders_only(L);
  int saved = g_lua.gettop(L);
  g_lua.getfield(L, LUA_GLOBALSINDEX, "package");
  if (g_lua.type(L, -1) == LUA_TTABLE) {
    g_lua.getfield(L, -1, "loaded");
    if (g_lua.type(L, -1) == LUA_TTABLE) {
      int loaded_idx = g_lua.gettop(L);
      for (const char* mod : {
          "requests", "lib.requests",
          "ssl.https", "lib.ssl.https", "https", "ssl", "ssl.core",
          "socket.http", "lib.socket.http", "http", "socket", "socket.core",
          "copas", "lib.copas", "copas.http", "lib.copas.http",
          "http.request", "ltn12", "lib.ltn12", "effil", "lib.effil",
          "samp.events", "lib.samp.events"
      }) {
        g_lua.getfield(L, loaded_idx, mod);
        if (g_lua.type(L, -1) != LUA_TNIL) {
          bool wh = false;
          if (wrap_loaded_module_slot(L, -1, mod, wh) && g_lua.type(L, -1) == LUA_TFUNCTION) {
            g_lua.pushstring(L, mod);
            g_lua.pushvalue(L, -2);
            g_lua.rawset(L, loaded_idx);
          }
        }
        g_lua.settop(L, loaded_idx);
      }
      if (g_lua.next) {
        if (g_lua.checkstack) g_lua.checkstack(L, 4);
        g_lua.pushnil(L);
        for (int iter = 0; iter < 256 && g_lua.next(L, loaded_idx) != 0; ++iter) {
          int val_idx = g_lua.gettop(L);
          int key_idx = val_idx - 1;
          if (g_lua.type(L, key_idx) == LUA_TSTRING) {
            size_t klen = 0;
            const char* ks = g_lua.tolstring(L, key_idx, &klen);
            if (ks && klen > 0) {
              std::string mod_orig(ks, klen);
              std::string mod_lower = to_lower(mod_orig);
              int vt = g_lua.type(L, val_idx);
              if (may_be_http_mod_name(mod_lower) || mod_lower == "effil" || mod_lower == "lib.effil"
                  || mod_lower == "ltn12" || mod_lower == "lib.ltn12"
                  || mod_lower == "samp.events" || mod_lower == "lib.samp.events"
                  || (vt == LUA_TTABLE && table_looks_like_http_mod(L, val_idx))) {
                bool wh = false;
                if (wrap_loaded_module_slot(L, val_idx, mod_lower, wh) && g_lua.type(L, val_idx) == LUA_TFUNCTION) {
                  g_lua.pushlstring(L, mod_orig.data(), mod_orig.size());
                  g_lua.pushvalue(L, val_idx);
                  g_lua.rawset(L, loaded_idx);
                }
              }
            }
          }
          g_lua.settop(L, key_idx);
        }
      }
    }
  }
  g_lua.settop(L, saved);
}

void install_lua_library_hooks(lua_State* L)
{
  if (!L || !has_lua_wrap_api()) return;
  int saved = g_lua.gettop(L);

  g_lua.getfield(L, LUA_GLOBALSINDEX, "require");
  if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_dg_require_wrapper)) {
    g_lua.pushcclosure(L, lua_dg_require_wrapper, 1);
    g_lua.setfield(L, LUA_GLOBALSINDEX, "require");
  }
  g_lua.settop(L, saved);

  for (const char* ghttp : { "asyncHttpRequest", "downloadUrlToFile" }) {
    g_lua.getfield(L, LUA_GLOBALSINDEX, ghttp);
    if (g_lua.type(L, -1) == LUA_TFUNCTION && !is_http_fn_wrapped(L, -1)) {
      if (wrap_http_fn_to_top(L, saved + 1)) {
        g_lua.setfield(L, LUA_GLOBALSINDEX, ghttp);
      }
    }
    g_lua.settop(L, saved);
  }

  wrap_package_loaders(L);
  patch_socket_metatables(L);

  g_lua.getfield(L, LUA_GLOBALSINDEX, "os");
  if (g_lua.type(L, -1) == LUA_TTABLE) {
    int os_idx = g_lua.gettop(L);
    g_lua.getfield(L, os_idx, "execute");
    if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_dg_exec_wrapper)) {
      g_lua.pushcclosure(L, lua_dg_exec_wrapper, 1);
      g_lua.setfield(L, os_idx, "execute");
    }
  }
  g_lua.settop(L, saved);

  g_lua.getfield(L, LUA_GLOBALSINDEX, "io");
  if (g_lua.type(L, -1) == LUA_TTABLE) {
    int io_idx = g_lua.gettop(L);
    g_lua.getfield(L, io_idx, "popen");
    if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_dg_exec_wrapper)) {
      g_lua.pushcclosure(L, lua_dg_exec_wrapper, 1);
      g_lua.setfield(L, io_idx, "popen");
    }
  }
  g_lua.settop(L, saved);

  g_lua.getfield(L, LUA_GLOBALSINDEX, "coroutine");
  if (g_lua.type(L, -1) == LUA_TTABLE) {
    int co_idx = g_lua.gettop(L);
    for (const char* m : { "create", "wrap" }) {
      g_lua.getfield(L, co_idx, m);
      if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_dg_coroutine_create_wrapper)) {
        g_lua.pushcclosure(L, lua_dg_coroutine_create_wrapper, 1);
        g_lua.setfield(L, co_idx, m);
      }
      g_lua.settop(L, co_idx);
    }
    g_lua.getfield(L, co_idx, "resume");
    if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_dg_coroutine_resume_wrapper)) {
      g_lua.pushcclosure(L, lua_dg_coroutine_resume_wrapper, 1);
      g_lua.setfield(L, co_idx, "resume");
    }
  }
  g_lua.settop(L, saved);
}

void install_lua_guards(lua_State* L, std::string_view label, bool from_chunk_load = false)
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
    }
    auto it = g_guarded_states.find(L);
    if (it == g_guarded_states.end() || (!is_generic_state_label(clean_label) && is_generic_state_label(it->second))) {
      g_guarded_states[L] = clean_label;
    }
  }

  if (!has_lua_wrap_api()) return;

  int saved_top = 0;
  std::string resolved_label = clean_label;
  bool has_this_script = false, has_ev = false, has_dlg = false, is_trusted_or_lib = false;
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
      has_this_script = true;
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

    install_lua_library_hooks(L);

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
        wrap_global("sampGetCurrentDialogEditboxText", lua_dg_sampGetDialogString_blocked);
        wrap_global("sampSendDialogResponse", lua_dg_sampSendDialogResponse);
        wrap_global("raknetSendRpc", lua_dg_onSendRpc_wrapper);
        wrap_global("raknetSendRpcEx", lua_dg_onSendRpc_wrapper);
        wrap_global("addEventHandler", lua_dg_addEventHandler);
      }

      if (has_this_script || has_ev || has_dlg) {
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

  bool has_pkg_loader = false;
  {
    scope_bool_guard guard(g_in_lua_guard);
    int base = g_lua.gettop(L);
    g_lua.getfield(L, LUA_GLOBALSINDEX, "package");
    if (g_lua.type(L, -1) == LUA_TTABLE) {
      g_lua.getfield(L, -1, "loaders");
      if (g_lua.type(L, -1) == LUA_TTABLE && g_lua.rawgeti) {
        g_lua.rawgeti(L, -1, 5); // MonetLoader registers its C++ _modules loader after LuaJIT's 4 loaders
        has_pkg_loader = (g_lua.type(L, -1) == LUA_TFUNCTION);
      }
    }
    g_lua.settop(L, base);
  }

  bool ready_to_finalize = !from_chunk_load
      && (((has_this_script || has_ev || has_dlg) && has_pkg_loader)
          || (is_effil_child && has_pkg_loader));
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    if (!from_chunk_load && !ready_to_finalize && ++g_early_probe_count[L] >= 32) {
      ready_to_finalize = true;
    }
    if (ready_to_finalize) {
      g_fully_guarded_states.insert(L);
      g_early_probe_count.erase(L);
      cache_guarded_state(L);
    }
  }
  if (ready_to_finalize && !is_generic_state_label(resolved_label)) {
    dg_standalone::core::log_info("Attached MonetLoader library & dialog guards to %s (state=%p)",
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

std::string drain_lua_reader(lua_State* L, lua_Reader reader, void* data)
{
  std::string buf;
  constexpr std::size_t kMaxDrain = 2 * 1024 * 1024;
  for (;;) {
    size_t chunk_sz = 0;
    const char* chunk = reader(L, data, &chunk_sz);
    if (!chunk || chunk_sz == 0) break;
    if (buf.size() < kMaxDrain) {
      std::size_t take = std::min(chunk_sz, kMaxDrain - buf.size());
      buf.append(chunk, take);
    }
  }
  return buf;
}

bool check_runtime_chunk(lua_State* L, const char* buff, size_t sz, std::string_view label, dg_standalone::inspection_result& res_out)
{
  if (!dg_standalone::core::is_enabled() || !buff || sz == 0) return true;
  if (dg_standalone::core::is_lib_path(label)) return true;

  res_out = dg_standalone::core::inspect_buffer(buff, sz, label);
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
    install_lua_guards(L, label, true);
  }
}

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

monethook::hook<int(lua_State*, const char*)> o_luaL_loadstring;
int h_luaL_loadstring(lua_State* L, const char* s)
{
  if (g_load_depth > 0 || !s) return o_luaL_loadstring(L, s);
  scope_depth_guard depth_guard(g_load_depth);
  std::string lbl = get_state_label(L);
  dg_standalone::inspection_result res;
  if (!check_runtime_chunk(L, s, std::strlen(s), lbl, res)) return LUA_ERRSYNTAX;
  int st = o_luaL_loadstring(L, s);
  if (st == LUA_OK) post_load_chunk_guard(L, lbl, res.sha256_hex);
  return st;
}

int h_lua_pcall(lua_State* L, int nargs, int nresults, int errfunc)
{
  ensure_coroutine_linked(L);
  if (!g_in_lua_guard && L && !is_state_guard_cached(L)) {
    install_lua_guards(L, "lua_pcall");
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
    install_lua_guards(L, "lua_resume");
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
    install_lua_guards(L, "lua_call");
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
  if (co && L && co != L) link_child_state(co, L);
  return co;
}

void record_new_child_state(lua_State* child)
{
  if (!child) return;
  if (tl_active_lua_state && child != tl_active_lua_state) {
    link_child_state(child, tl_active_lua_state);
    return;
  }
  auto ep = pop_effil_pending_parent();
  if (ep.parent_state && child != ep.parent_state) {
    link_child_state(child, ep.parent_state);
  }
  if (!ep.label.empty() && !is_generic_state_label(ep.label)) {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    g_guarded_states[child] = ep.label;
  }
}

monethook::hook<lua_State*(void)> o_luaL_newstate;
lua_State* h_luaL_newstate()
{
  lua_State* child = o_luaL_newstate();
  record_new_child_state(child);
  return child;
}

monethook::hook<lua_State*(void*, void*)> o_lua_newstate;
lua_State* h_lua_newstate(void* f, void* ud)
{
  lua_State* child = o_lua_newstate(f, ud);
  record_new_child_state(child);
  return child;
}

monethook::hook<void(lua_State*)> o_lua_close;
void h_lua_close(lua_State* L)
{
  uncache_guarded_state(L);
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    g_effil_parent.erase(L);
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

    g_guarded_states.erase(L);
    g_early_probe_count.erase(L);
    g_fully_guarded_states.erase(L);
    g_state_disk_inspected.erase(L);
    g_suspicious_states.erase(L);
    g_pending_unload_states.erase(L);
    g_unload_attempts.erase(L);
    g_unloaded_states.erase(L);
    g_has_pending_unloads.store(!g_pending_unload_states.empty(), std::memory_order_release);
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
      g_lua.loadstring = reinterpret_cast<decltype(g_lua.loadstring)>(find_sym("luaL_loadstring"));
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
      g_lua.rawseti = reinterpret_cast<decltype(g_lua.rawseti)>(find_sym("lua_rawseti"));
      g_lua.createtable = reinterpret_cast<decltype(g_lua.createtable)>(find_sym("lua_createtable"));
      g_lua.getmetatable = reinterpret_cast<decltype(g_lua.getmetatable)>(find_sym("lua_getmetatable"));
      g_lua.setmetatable = reinterpret_cast<decltype(g_lua.setmetatable)>(find_sym("lua_setmetatable"));
      g_lua.next = reinterpret_cast<decltype(g_lua.next)>(find_sym("lua_next"));
      g_lua.replace = reinterpret_cast<decltype(g_lua.replace)>(find_sym("lua_replace"));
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
      if (!o_luaL_loadfilex.applied() && !o_lua_loadx.applied() && !o_lua_load.applied()
          && g_lua.loadfile && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.loadfile))) {
        o_luaL_loadfile = { reinterpret_cast<std::uintptr_t>(g_lua.loadfile), h_luaL_loadfile };
        if (hook_ok(o_luaL_loadfile.apply())) any_hooked = true;
      }
      if (g_lua.loadstring && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.loadstring))) {
        o_luaL_loadstring = { reinterpret_cast<std::uintptr_t>(g_lua.loadstring), h_luaL_loadstring };
        if (hook_ok(o_luaL_loadstring.apply())) any_hooked = true;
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
      if (g_lua.newthread && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.newthread))) {
        o_lua_newthread = { reinterpret_cast<std::uintptr_t>(g_lua.newthread), h_lua_newthread };
        o_lua_newthread.apply();
      }
      if (g_lua.l_newstate && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.l_newstate))) {
        o_luaL_newstate = { reinterpret_cast<std::uintptr_t>(g_lua.l_newstate), h_luaL_newstate };
        o_luaL_newstate.apply();
      }
      if (g_lua.newstate && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(g_lua.newstate))) {
        o_lua_newstate = { reinterpret_cast<std::uintptr_t>(g_lua.newstate), h_lua_newstate };
        o_lua_newstate.apply();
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

// ------ Native OS Socket & Dynamic TLS Interception ------

std::string native_net_ctx(const char* fallback)
{
  if (tl_active_lua_state && !g_in_lua_guard) {
    return get_state_label(tl_active_lua_state);
  }
  return fallback ? std::string(fallback) : std::string("native_net");
}

void on_native_net_blocked()
{
  if (tl_active_lua_state) {
    mark_state_suspicious(tl_active_lua_state);
    queue_state_unload(tl_active_lua_state);
  }
}

template <std::size_t Slot>
struct ssl_slots {
  static inline monethook::hook<int(void*, const void*, int)> o_write {};
  static inline monethook::hook<int(void*, const void*, size_t, size_t*)> o_write_ex {};
  static inline monethook::hook<long(void*, int, long, void*)> o_ctrl {};
  static inline monethook::hook<int(void*, const char*)> o_sni {};
  static inline monethook::hook<void(void*)> o_free {};

  static int h_write(void* ssl, const void* buf, int num)
  {
    if (num > 0 && inspect_conn_http_buffer(reinterpret_cast<std::uintptr_t>(ssl), buf,
            static_cast<std::size_t>(num), true, "runtime_tls", native_net_ctx("SSL_write"))) {
      on_native_net_blocked();
      errno = EACCES;
      return -1;
    }
    return o_write(ssl, buf, num);
  }
  static int h_write_ex(void* ssl, const void* buf, size_t num, size_t* written)
  {
    if (num > 0 && inspect_conn_http_buffer(reinterpret_cast<std::uintptr_t>(ssl), buf,
            num, true, "runtime_tls", native_net_ctx("SSL_write_ex"))) {
      on_native_net_blocked();
      if (written) *written = 0;
      errno = EACCES;
      return 0;
    }
    return o_write_ex(ssl, buf, num, written);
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

std::atomic<std::size_t> g_ssl_w_idx { 0 }, g_ssl_wx_idx { 0 }, g_ssl_c_idx { 0 }, g_ssl_s_idx { 0 }, g_ssl_f_idx { 0 };

monethook::hook<ssize_t(int, const void*, size_t, int)> o_send;
ssize_t h_send(int fd, const void* buf, size_t len, int flags)
{
  std::uintptr_t key = (fd >= 0) ? (static_cast<std::uintptr_t>(fd) + 1u) : 0;
  if (inspect_conn_http_buffer(key, buf, len, false, "runtime_http", native_net_ctx("send"))) {
    on_native_net_blocked();
    errno = EACCES;
    return -1;
  }
  return o_send(fd, buf, len, flags);
}

monethook::hook<ssize_t(int, const void*, size_t, int, const struct sockaddr*, socklen_t)> o_sendto;
ssize_t h_sendto(int fd, const void* buf, size_t len, int flags, const struct sockaddr* dest, socklen_t alen)
{
  std::uintptr_t key = (fd >= 0) ? (static_cast<std::uintptr_t>(fd) + 1u) : 0;
  if (inspect_conn_http_buffer(key, buf, len, false, "runtime_http", native_net_ctx("sendto"))) {
    on_native_net_blocked();
    errno = EACCES;
    return -1;
  }
  return o_sendto(fd, buf, len, flags, dest, alen);
}

template <std::size_t MaxSlots, typename ApplyFn>
void dispatch_ssl_slot(void* sym, std::atomic<std::size_t>& counter, ApplyFn&& apply_fn)
{
  if (!sym || !mark_addr_hooked(reinterpret_cast<std::uintptr_t>(sym))) return;
  std::size_t slot = counter.fetch_add(1, std::memory_order_relaxed);
  std::uintptr_t addr = reinterpret_cast<std::uintptr_t>(sym);
  switch (slot) {
    case 0: apply_fn(ssl_slots<0>{}, addr); break;
    case 1: apply_fn(ssl_slots<1>{}, addr); break;
    case 2: apply_fn(ssl_slots<2>{}, addr); break;
    case 3: apply_fn(ssl_slots<3>{}, addr); break;
    case 4: apply_fn(ssl_slots<4>{}, addr); break;
    case 5: apply_fn(ssl_slots<5>{}, addr); break;
    case 6: apply_fn(ssl_slots<6>{}, addr); break;
    case 7: apply_fn(ssl_slots<7>{}, addr); break;
    default: break;
  }
  (void)MaxSlots;
}

void try_hook_native_net()
{
  static std::mutex g_native_net_mutex;
  static std::unordered_set<std::uintptr_t> g_scanned_ssl_bases;
  std::lock_guard<std::mutex> net_lock(g_native_net_mutex);
  if (!dg_standalone::core::hook_native_network()) return;

  std::vector<elf_lib_entry> libs = collect_loaded_elf_libs();

  if (!g_native_net_hooked.load(std::memory_order_acquire)) {
    bool hooked_libc = false;
    for (const auto& entry : libs) {
      std::string base = to_lower(lib_basename(entry.path));
      if (base != "libc.so" && base.rfind("libc.so.", 0) != 0) continue;
      lib_sym_lookup sym(entry);
      if (void* p = sym.find("send", true); p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
        o_send = { reinterpret_cast<std::uintptr_t>(p), h_send };
        if (hook_ok(o_send.apply())) hooked_libc = true;
      }
      if (void* p = sym.find("sendto", true); p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
        o_sendto = { reinterpret_cast<std::uintptr_t>(p), h_sendto };
        if (hook_ok(o_sendto.apply())) hooked_libc = true;
      }
    }
    if (!hooked_libc) {
      if (void* h = dlopen("libc.so", RTLD_LAZY | RTLD_NOLOAD)) {
        if (void* p = dlsym(h, "send"); p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
          o_send = { reinterpret_cast<std::uintptr_t>(p), h_send };
          if (hook_ok(o_send.apply())) hooked_libc = true;
        }
        if (void* p = dlsym(h, "sendto"); p && mark_addr_hooked(reinterpret_cast<std::uintptr_t>(p))) {
          o_sendto = { reinterpret_cast<std::uintptr_t>(p), h_sendto };
          if (hook_ok(o_sendto.apply())) hooked_libc = true;
        }
        dlclose(h);
      }
    }
    if (hooked_libc) {
      g_native_net_hooked.store(true, std::memory_order_release);
      dg_standalone::core::log_info("Hooked native libc send/sendto");
    }
  }

  for (const auto& entry : libs) {
    if (entry.base == 0 || g_scanned_ssl_bases.count(entry.base) > 0) continue;
    std::string l = to_lower(entry.path);
    if (l.find("dialogguard") != std::string::npos) continue;
    if (l.find("ssl") == std::string::npos && l.find("conscrypt") == std::string::npos
        && l.find("curl") == std::string::npos && l.find("monetloader") == std::string::npos
        && l.find("boringssl") == std::string::npos && l.find("crypto") == std::string::npos) {
      continue;
    }
    g_scanned_ssl_bases.insert(entry.base);

    lib_sym_lookup sym(entry);
    dispatch_ssl_slot<8>(sym.find("SSL_write", true), g_ssl_w_idx, [&](auto tag, std::uintptr_t a) {
      using S = decltype(tag);
      S::o_write = { a, S::h_write };
      if (hook_ok(S::o_write.apply())) {
        dg_standalone::core::log_info("Hooked SSL_write in %s", entry.path.c_str());
      }
    });
    dispatch_ssl_slot<8>(sym.find("SSL_write_ex", true), g_ssl_wx_idx, [&](auto tag, std::uintptr_t a) {
      using S = decltype(tag);
      S::o_write_ex = { a, S::h_write_ex };
      S::o_write_ex.apply();
    });
    dispatch_ssl_slot<8>(sym.find("SSL_ctrl", true), g_ssl_c_idx, [](auto tag, std::uintptr_t a) {
      using S = decltype(tag);
      S::o_ctrl = { a, S::h_ctrl };
      S::o_ctrl.apply();
    });
    dispatch_ssl_slot<8>(sym.find("SSL_set_tlsext_host_name", true), g_ssl_s_idx, [](auto tag, std::uintptr_t a) {
      using S = decltype(tag);
      S::o_sni = { a, S::h_sni };
      S::o_sni.apply();
    });
    dispatch_ssl_slot<8>(sym.find("SSL_free", true), g_ssl_f_idx, [](auto tag, std::uintptr_t a) {
      using S = decltype(tag);
      S::o_free = { a, S::h_free };
      S::o_free.apply();
    });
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

  if (detect_builtin_monetloader_guard()) {
    g_deferred_builtin.store(true, std::memory_order_release);
    dg_standalone::core::log_info("Detected built-in MonetLoader DialogGuard; still attaching runtime telemetry hooks");
  }
  try_hook_luajit();
  try_hook_samp();
  try_hook_native_net();

  dg_standalone::core::scan_disk_scripts();

  std::unique_lock<std::mutex> cv_lock(g_watcher_cv_mutex);
  for (int i = 0; i < 400 && !g_stop_requested.load(std::memory_order_acquire); ++i) {
    cv_lock.unlock();
    if (!g_deferred_builtin.load(std::memory_order_acquire) && detect_builtin_monetloader_guard()) {
      g_deferred_builtin.store(true, std::memory_order_release);
      dg_standalone::core::log_info("Detected built-in MonetLoader DialogGuard; still attaching runtime telemetry hooks");
    }
    if (!g_luajit_hooked.load(std::memory_order_acquire)) try_hook_luajit();
    if (!g_samp_hooked.load(std::memory_order_acquire)) try_hook_samp();
    if ((i % 20) == 0 || !g_native_net_hooked.load(std::memory_order_acquire)) {
      try_hook_native_net();
    }

    int wait_ms = (!g_luajit_hooked.load(std::memory_order_acquire) && i < 200)
        ? 10
        : (i < 100 ? 50 : 250);
    cv_lock.lock();
    g_watcher_cv.wait_for(cv_lock, std::chrono::milliseconds(wait_ms), [] {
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
