// ----- monethook Implementation -----

#include "monethook.h"
#ifdef __arm__
#include "backend32/inlineHook.h"
#elif defined(__aarch64__)
#include "backend64/And64InlineHook.hpp"
#endif
#include <algorithm>
#include <cstdio>
#include <elf.h>
#include <fstream>
#include <limits>
#include <link.h>
#include <sstream>
#include <sys/mman.h>
#include <unistd.h>

#ifdef __APPLE__
extern "C" void sys_icache_invalidate(const void* start, std::size_t len);
#endif

namespace {
bool find_mapping(std::uintptr_t start, std::uintptr_t end, int& protection)
{
  std::ifstream maps { "/proc/self/maps" };
  std::string line;
  while (std::getline(maps, line)) {
    unsigned long long mapped_start = 0, mapped_end = 0;
    char permissions[5] {};
    if (std::sscanf(line.c_str(), "%llx-%llx %4s", &mapped_start, &mapped_end, permissions) != 3)
      continue;
    if (mapped_start > start || mapped_end < end)
      continue;

    protection = 0;
    if (permissions[0] == 'r') protection |= PROT_READ;
    if (permissions[1] == 'w') protection |= PROT_WRITE;
    if (permissions[2] == 'x') protection |= PROT_EXEC;
    return true;
  }
  return false;
}

monethook::detail::memory_write_result write_memory(
    void* dest, const void* src, std::size_t size, void* previous, bool code)
{
  if (!dest || !src || size == 0)
    return {};

  const std::uintptr_t address = reinterpret_cast<std::uintptr_t>(dest);
  if (size > std::numeric_limits<std::uintptr_t>::max() - address)
    return {};

  static const std::size_t page_size = [] {
    const long value = sysconf(_SC_PAGESIZE);
    return value > 0 ? static_cast<std::size_t>(value) : 0;
  }();
  if (page_size == 0)
    return {};

  const std::uintptr_t page_start = address - address % page_size;
  const std::uintptr_t last_byte = address + size - 1;
  const std::uintptr_t last_page = last_byte - last_byte % page_size;
  if (page_size > std::numeric_limits<std::uintptr_t>::max() - last_page)
    return {};
  const std::uintptr_t page_end = last_page + page_size;

  int original_protection = 0;
  if (!find_mapping(page_start, page_end, original_protection)
      || !(original_protection & PROT_READ)
      || ((original_protection & PROT_EXEC) != 0) != code)
    return {};

  if (mprotect(reinterpret_cast<void*>(page_start), page_end - page_start,
          original_protection | PROT_WRITE) != 0)
    return {};

  if (previous)
    std::memcpy(previous, dest, size);
  std::memcpy(dest, src, size);

  if (code) {
#ifdef __APPLE__
    sys_icache_invalidate(dest, size);
#elif defined(__GNUC__)
    __builtin___clear_cache(static_cast<char*>(dest), static_cast<char*>(dest) + size);
#endif
  }

  if (mprotect(reinterpret_cast<void*>(page_start), page_end - page_start, original_protection) != 0)
    return { true, false };
  return { true, true };
}
}

monethook::detail::memory_write_result monethook::detail::write_code(void* dest, const void* src, std::size_t size)
{
  return write_memory(dest, src, size, nullptr, true);
}

monethook::detail::memory_write_result monethook::detail::write_got(
    void* dest, const void* src, std::size_t size, void* previous)
{
  return write_memory(dest, src, size, previous, false);
}

monethook::detail::hook_result monethook::detail::hook(void* symbol, void* replace, void** trampoline)
{
#ifdef __arm__
  ele7en_status status = registerInlineHook(reinterpret_cast<std::uint32_t>(symbol), reinterpret_cast<std::uint32_t>(replace), reinterpret_cast<std::uint32_t**>(trampoline));
  if (status != ELE7EN_OK) {
    if (status == ELE7EN_ERROR_ALREADY_REGISTERED || status == ELE7EN_ERROR_ALREADY_HOOKED) {
      return hook_result::already_hooked;
    }

    return hook_result::backend_error;
  }

  if (inlineHook(reinterpret_cast<std::uint32_t>(symbol)) != ELE7EN_OK)
    return hook_result::backend_error;

  return hook_result::success;

#elif defined(__aarch64__)
  A64HookError err = A64HookFunction(symbol, replace, trampoline);
  if (err != A64_HOOK_SUCCESS) {
    if (err == A64_HOOK_ALREADY_HOOKED) {
      return hook_result::already_hooked;
    }

    return hook_result::backend_error;
  }

  return hook_result::success;
#else
  return hook_result::backend_error;
#endif
}

monethook::detail::hook_result monethook::detail::unhook(void* symbol)
{
#ifdef __arm__
  ele7en_status status = inlineUnHook(reinterpret_cast<std::uint32_t>(symbol));
  if (status != ELE7EN_OK) {
    if (status == ELE7EN_ERROR_NOT_HOOKED) {
      return hook_result::not_hooked;
    }

    return hook_result::backend_error;
  }

  return hook_result::success;

#elif defined(__aarch64__)
  A64HookError err = A64UnHookFunction(symbol);
  if (err != A64_HOOK_SUCCESS) {
    if (err == A64_HOOK_NOT_HOOKED) {
      return hook_result::not_hooked;
    }

    return hook_result::backend_error;
  }

  return hook_result::success;
#else
  return hook_result::backend_error;
#endif
}

void monethook::library_map::snapshot()
{
  auto& map = get();
  map.clear();
  std::ifstream ifs { "/proc/self/maps" };
  segment seg {};
  char range_separator = 0, device_separator = 0, c_r = 0, c_w = 0, c_x = 0, c_s = 0;
  std::uint16_t temp_1 = 0, temp_2 = 0;
  std::string s, path;
  while (std::getline(ifs, s)) {
    std::istringstream iss { s };
    if (!(iss >> std::hex >> seg.start >> range_separator >> seg.end
            >> c_r >> c_w >> c_x >> c_s >> seg.offset >> temp_1 >> device_separator >> temp_2
            >> std::dec >> seg.inode >> std::ws)
        || range_separator != '-' || device_separator != ':' || seg.start >= seg.end)
      continue;
    std::getline(iss, path);

    if (path.empty()) {
      continue;
    }

    seg.dev_major = static_cast<std::uint8_t>(temp_1);
    seg.dev_minor = static_cast<std::uint8_t>(temp_2);
    seg.r = c_r == 'r';
    seg.w = c_w == 'w';
    seg.x = c_x == 'x';
    seg.s = c_s == 's';

    if (!map.count(path))
      map[path] = { seg.start, seg.end, { seg } };
    else {
      entry& e = map[path];
      if (seg.start < e.start) {
        e.start = seg.start;
      }
      if (seg.end > e.end) {
        e.end = seg.end;
      }

      e.segments.push_back(seg);
    }
  }
}

std::pair<monethook::scanner::result, std::uintptr_t> monethook::scanner::pattern_scan(std::uintptr_t start, std::uintptr_t end, std::string_view pattern)
{
  struct pattern_byte {
    std::uint8_t mask;
    std::uint8_t value;
  };

  auto not_found = [] {
    return std::pair { monethook::scanner::result::match_not_found, std::uintptr_t {} };
  };
  auto hex_value = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };

  std::vector<pattern_byte> bytes;
  bytes.reserve((pattern.size() + 2) / 3);
  pattern_byte current { 0, 0 };
  bool reading_low_nibble = false;
  for (char c : pattern) {
    if (c == ' ' || c == '\t' || c == '\n' || c == '\r')
      continue;

    const int nibble = c == '?' ? -1 : hex_value(c);
    if (c != '?' && nibble < 0)
      return not_found();

    if (!reading_low_nibble) {
      if (nibble >= 0) {
        current.mask |= 0xF0;
        current.value = static_cast<std::uint8_t>(nibble << 4);
      }
      reading_low_nibble = true;
      continue;
    }

    if (nibble >= 0) {
      current.mask |= 0x0F;
      current.value |= static_cast<std::uint8_t>(nibble);
    }
    bytes.push_back(current);
    current = { 0, 0 };
    reading_low_nibble = false;
  }

  if (reading_low_nibble || bytes.empty() || start >= end || bytes.size() > end - start)
    return not_found();

  const std::uintptr_t last_candidate = end - bytes.size();
  std::size_t anchor_index = bytes.size();
  unsigned anchor_bits = 0;
  for (std::size_t i = 0; i < bytes.size(); ++i) {
    unsigned bits = 0;
    for (std::uint8_t mask = bytes[i].mask; mask != 0; mask &= static_cast<std::uint8_t>(mask - 1))
      ++bits;
    if (bits > anchor_bits) {
      anchor_index = i;
      anchor_bits = bits;
    }
  }

  if (anchor_index == bytes.size())
    return { monethook::scanner::result::success, start };

  auto matches_at = [&](std::uintptr_t candidate) {
    for (std::size_t i = 0; i < bytes.size(); ++i) {
      const auto value = *reinterpret_cast<const std::uint8_t*>(candidate + i);
      if ((value & bytes[i].mask) != bytes[i].value)
        return false;
    }
    return true;
  };

  if (bytes[anchor_index].mask == 0xFF) {
    std::uintptr_t search_address = start + anchor_index;
    const std::uintptr_t last_anchor = last_candidate + anchor_index;
    while (search_address <= last_anchor) {
      const std::size_t search_size = last_anchor - search_address + 1;
      const auto* found = static_cast<const std::uint8_t*>(
          std::memchr(reinterpret_cast<const void*>(search_address), bytes[anchor_index].value, search_size));
      if (!found)
        break;
      const auto found_address = reinterpret_cast<std::uintptr_t>(found);
      const auto candidate = found_address - anchor_index;
      if (matches_at(candidate))
        return { monethook::scanner::result::success, candidate };
      search_address = found_address + 1;
    }
  } else {
    for (std::uintptr_t candidate = start; candidate <= last_candidate; ++candidate) {
      const auto anchor = *reinterpret_cast<const std::uint8_t*>(candidate + anchor_index);
      if ((anchor & bytes[anchor_index].mask) == bytes[anchor_index].value && matches_at(candidate))
        return { monethook::scanner::result::success, candidate };
    }
  }

  return not_found();
}

monethook::plt_scanner::plt_scanner(std::uintptr_t base, const char* path)
{
  lib = reinterpret_cast<unsigned char*>(base);
  ElfW(Dyn)* dyn = nullptr;
  std::uintptr_t dyn_size = 0;
  if (!lib || !path || !*path) {
    inited = false;
    return;
  }

  // main path: calculate dyn VA by reading headers from ELF file
  std::ifstream ifs { path, std::ios::binary };
  if (ifs.is_open() && ifs) {
    ElfW(Ehdr) hdr {};
    if (ifs.read(reinterpret_cast<char*>(&hdr), sizeof(hdr))
        && hdr.e_ident[EI_MAG0] == ELFMAG0 && hdr.e_ident[EI_MAG1] == ELFMAG1
        && hdr.e_ident[EI_MAG2] == ELFMAG2 && hdr.e_ident[EI_MAG3] == ELFMAG3
        && hdr.e_ident[EI_CLASS] == (sizeof(ElfW(Ehdr)) == sizeof(Elf64_Ehdr) ? ELFCLASS64 : ELFCLASS32)
        && hdr.e_phnum != 0
        && ifs.seekg(static_cast<std::ifstream::off_type>(hdr.e_phoff), std::ios::beg)) {
      ElfW(Addr) dyn_va = 0;

      ElfW(Phdr) pht;
      for (std::size_t i = 0; i < hdr.e_phnum; ++i) {
        if (!ifs.seekg(hdr.e_phoff + static_cast<std::ifstream::off_type>(i) * sizeof(pht), std::ios::beg)
            || !ifs.read(reinterpret_cast<char*>(&pht), sizeof(pht))) {
          break;
        }

        if (pht.p_type == PT_LOAD) {
          const auto load_start = static_cast<std::uintptr_t>(pht.p_vaddr);
          const auto load_size = static_cast<std::uintptr_t>(pht.p_memsz);
          if (load_size <= std::numeric_limits<std::uintptr_t>::max() - load_start) {
            min_va = std::min(min_va, load_start);
            max_va = std::max(max_va, load_start + load_size);
          }
        }

        if (pht.p_type != PT_DYNAMIC)
          continue;
        dyn_va = pht.p_vaddr;
        dyn_size = pht.p_memsz;
      }

      if (dyn_size >= sizeof(ElfW(Dyn))
          && min_va != std::numeric_limits<std::uintptr_t>::max() && max_va > min_va
          && dyn_va >= min_va && dyn_va - min_va <= max_va - min_va
          && dyn_size <= max_va - dyn_va)
        dyn = reinterpret_cast<ElfW(Dyn)*>(&lib[dyn_va - min_va]);
    }
  }
  ifs.clear();
  ifs.close();

  // fallback: assume phoff == vaddroff (in most cases true)
  if (!dyn && lib != nullptr) {
    ElfW(Addr) dyn_va = 0;

    auto* hdr = reinterpret_cast<ElfW(Ehdr)*>(lib);
    if (hdr->e_ident[EI_MAG0] == ELFMAG0 && hdr->e_ident[EI_MAG1] == ELFMAG1
        && hdr->e_ident[EI_MAG2] == ELFMAG2 && hdr->e_ident[EI_MAG3] == ELFMAG3
        && hdr->e_ident[EI_CLASS] == (sizeof(ElfW(Ehdr)) == sizeof(Elf64_Ehdr) ? ELFCLASS64 : ELFCLASS32)
        && hdr->e_phoff != 0 && hdr->e_phnum != 0) {
      auto* pht = reinterpret_cast<ElfW(Phdr)*>(&lib[hdr->e_phoff]);
      for (std::size_t i = 0; i < hdr->e_phnum; ++i, ++pht) {
        if (pht->p_type == PT_LOAD) {
          const auto load_start = static_cast<std::uintptr_t>(pht->p_vaddr);
          const auto load_size = static_cast<std::uintptr_t>(pht->p_memsz);
          if (load_size <= std::numeric_limits<std::uintptr_t>::max() - load_start) {
            min_va = std::min(min_va, load_start);
            max_va = std::max(max_va, load_start + load_size);
          }
        }

        if (pht->p_type != PT_DYNAMIC)
          continue;
        dyn_va = pht->p_vaddr;
        dyn_size = pht->p_memsz;
      }

      if (dyn_size >= sizeof(ElfW(Dyn))
          && min_va != std::numeric_limits<std::uintptr_t>::max() && max_va > min_va
          && dyn_va >= min_va && dyn_va - min_va <= max_va - min_va
          && dyn_size <= max_va - dyn_va)
        dyn = reinterpret_cast<ElfW(Dyn)*>(&lib[dyn_va - min_va]);
    }
  }

  if (!dyn) {
    inited = false;
    return;
  }

  image_size = max_va - min_va;
  auto pointer_offset = [&](ElfW(Addr) pointer, std::uintptr_t& offset) {
    const auto value = static_cast<std::uintptr_t>(pointer);
    if (value >= min_va && value < max_va) {
      offset = value - min_va;
      return true;
    }
    const auto runtime_base = reinterpret_cast<std::uintptr_t>(lib);
    if (value >= runtime_base && value - runtime_base < image_size) {
      offset = value - runtime_base;
      return true;
    }
    return false;
  };

  bool found_dynamic_terminator = false;
  const std::size_t dynamic_entries = dyn_size / sizeof(ElfW(Dyn));
  for (std::size_t i = 0; i < dynamic_entries; ++i, ++dyn) {
    if (dyn->d_tag == DT_NULL) {
      found_dynamic_terminator = true;
      break;
    }

    std::uintptr_t* pointer_target = nullptr;
    switch (dyn->d_tag) {
    case DT_SYMTAB: pointer_target = &symtab; break;
    case DT_HASH: pointer_target = &hashtab; break;
    case DT_STRTAB: pointer_target = &strtab; break;
    case DT_REL: pointer_target = &reltab; break;
    case DT_RELA: pointer_target = &relatab; break;
    case DT_JMPREL: pointer_target = &jmpreltab; break;
    case DT_GNU_HASH: pointer_target = &ghashtab; break;
    case DT_RELSZ: relsize = dyn->d_un.d_val; break;
    case DT_RELASZ: relasize = dyn->d_un.d_val; break;
    case DT_STRSZ: strsize = dyn->d_un.d_val; break;
    case DT_PLTREL: reltype = dyn->d_un.d_val; break;
    case DT_PLTRELSZ: jmprelsize = dyn->d_un.d_val; break;
    default: break;
    }

    if (pointer_target && !pointer_offset(dyn->d_un.d_ptr, *pointer_target)) {
      inited = false;
      return;
    }
  }
  if (!found_dynamic_terminator) {
    inited = false;
    return;
  }

  auto range_fits = [&](std::uintptr_t offset, std::size_t size) {
    return offset <= image_size && size <= image_size - offset;
  };
  auto invalidate = [&] { inited = false; };

  if (!symtab || !strtab || !strsize || !reltype
      || (reltype == DT_REL && (!reltab || !relsize))
      || (reltype == DT_RELA && (!relatab || !relasize))
      || (reltype != DT_REL && reltype != DT_RELA)
      || !jmpreltab || !jmprelsize || (!hashtab && !ghashtab)
      || !range_fits(strtab, strsize)) {
    invalidate();
    return;
  }

  if (hashtab) {
    if (!range_fits(hashtab, 2 * sizeof(ElfW(Word)))) {
      invalidate();
      return;
    }
    auto* hash_data = reinterpret_cast<ElfW(Word)*>(&lib[hashtab]);
    const std::size_t bucket_count = hash_data[0];
    symcnt = hash_data[1];
    if (bucket_count > (std::numeric_limits<std::size_t>::max() / sizeof(ElfW(Word))) - 2
        || symcnt > std::numeric_limits<std::size_t>::max() / sizeof(ElfW(Word)) - bucket_count - 2
        || !range_fits(hashtab, (2 + bucket_count + symcnt) * sizeof(ElfW(Word)))) {
      invalidate();
      return;
    }
  } else {
    if (!range_fits(ghashtab, 4 * sizeof(std::uint32_t))) {
      invalidate();
      return;
    }
    auto* header = reinterpret_cast<std::uint32_t*>(&lib[ghashtab]);
    const std::size_t bucket_count = header[0];
    const std::size_t symbol_offset = header[1];
    const std::size_t bloom_count = header[2];
    if (bucket_count == 0 || bloom_count == 0
        || bloom_count > std::numeric_limits<std::size_t>::max() / sizeof(ElfW(Addr))) {
      invalidate();
      return;
    }

    const std::size_t bloom_bytes = bloom_count * sizeof(ElfW(Addr));
    if (bucket_count > std::numeric_limits<std::size_t>::max() / sizeof(std::uint32_t)) {
      invalidate();
      return;
    }
    const std::size_t bucket_bytes = bucket_count * sizeof(std::uint32_t);
    const std::size_t header_bytes = 4 * sizeof(std::uint32_t);
    if (header_bytes > image_size - ghashtab || bloom_bytes > image_size - ghashtab - header_bytes
        || bucket_bytes > image_size - ghashtab - header_bytes - bloom_bytes) {
      invalidate();
      return;
    }

    const std::uintptr_t buckets_offset = ghashtab + header_bytes + bloom_bytes;
    const std::uintptr_t chains_offset = buckets_offset + bucket_bytes;
    const std::size_t chain_count = (image_size - chains_offset) / sizeof(std::uint32_t);
    auto* buckets = reinterpret_cast<std::uint32_t*>(&lib[buckets_offset]);
    bool has_hashed_symbols = false;
    std::uint32_t last_symbol = 0;
    for (std::size_t i = 0; i < bucket_count; ++i) {
      const std::uint32_t bucket = buckets[i];
      if (bucket == 0)
        continue;
      if (bucket < symbol_offset) {
        invalidate();
        return;
      }
      has_hashed_symbols = true;
      last_symbol = std::max(last_symbol, bucket);
    }

    if (!has_hashed_symbols) {
      symcnt = symbol_offset;
    } else {
      const std::size_t chain_start = static_cast<std::size_t>(last_symbol) - symbol_offset;
      if (chain_start >= chain_count) {
        invalidate();
        return;
      }
      auto* chains = reinterpret_cast<std::uint32_t*>(&lib[chains_offset]);
      bool found_end = false;
      for (std::size_t i = chain_start; i < chain_count; ++i) {
        if (chains[i] & 1) {
          if (i + 1 > std::numeric_limits<std::size_t>::max() - symbol_offset) {
            invalidate();
            return;
          }
          symcnt = symbol_offset + i + 1;
          found_end = true;
          break;
        }
      }
      if (!found_end) {
        invalidate();
        return;
      }
    }
  }

  const std::size_t relocation_entry_size = reltype == DT_RELA ? sizeof(ElfW(Rela)) : sizeof(ElfW(Rel));
  if (symcnt > std::numeric_limits<std::size_t>::max() / sizeof(ElfW(Sym))
      || !range_fits(symtab, symcnt * sizeof(ElfW(Sym)))
      || !range_fits(reltab, relsize) || !range_fits(relatab, relasize)
      || !range_fits(jmpreltab, jmprelsize)
      || relsize % sizeof(ElfW(Rel)) != 0 || relasize % sizeof(ElfW(Rela)) != 0
      || jmprelsize % relocation_entry_size != 0) {
    invalidate();
    return;
  }

  inited = true;
}

bool monethook::plt_scanner::ok()
{
  return inited;
}

std::uintptr_t monethook::plt_scanner::sym(const char* name)
{
  if (!inited || !name)
    return 0;

  bool found = false;
  std::size_t index = 0;
  auto* symbols = reinterpret_cast<ElfW(Sym)*>(&lib[symtab]);
  const char* strings = reinterpret_cast<const char*>(&lib[strtab]);
  for (std::size_t i = 0; i < symcnt; ++i) {
    const std::size_t name_offset = symbols[i].st_name;
    if (name_offset >= strsize)
      continue;
    const char* symbol_name = strings + name_offset;
    const std::size_t remaining = strsize - name_offset;
    if (!std::memchr(symbol_name, '\0', remaining))
      continue;
    if (std::strcmp(symbol_name, name) == 0) {
      found = true;
      index = i;
      break;
    }
  }

  if (!found)
    return 0;

  auto relocation_slot = [&](ElfW(Addr) virtual_address) -> std::uintptr_t {
    const auto address = static_cast<std::uintptr_t>(virtual_address);
    if (address < min_va || address >= max_va)
      return 0;
    const auto offset = address - min_va;
    if (offset > image_size || sizeof(ElfW(Addr)) > image_size - offset)
      return 0;
    return reinterpret_cast<std::uintptr_t>(&lib[offset]);
  };

  if (reltype == DT_RELA) {
    auto* rela = reinterpret_cast<ElfW(Rela)*>(&lib[relatab]);
    auto* jmprela = reinterpret_cast<ElfW(Rela)*>(&lib[jmpreltab]);

    for (std::size_t i = 0; i < relasize / sizeof(ElfW(Rela)); ++i, ++rela) {
#ifdef __arm__
      if (ELF32_R_SYM(rela->r_info) != index)
        continue;
#elif defined(__aarch64__)
      if (ELF64_R_SYM(rela->r_info) != index)
        continue;
#else
#error "Unknown platform"
#endif

      const auto slot = relocation_slot(rela->r_offset);
      if (slot) return slot;
    }

    for (std::size_t i = 0; i < jmprelsize / sizeof(ElfW(Rela)); ++i, ++jmprela) {
#ifdef __arm__
      if (ELF32_R_SYM(jmprela->r_info) != index)
        continue;
#elif defined(__aarch64__)
      if (ELF64_R_SYM(jmprela->r_info) != index)
        continue;
#else
#error "Unknown platform"
#endif

      const auto slot = relocation_slot(jmprela->r_offset);
      if (slot) return slot;
    }
  } else {
    auto* rel = reinterpret_cast<ElfW(Rel)*>(&lib[reltab]);
    auto* jmprel = reinterpret_cast<ElfW(Rel)*>(&lib[jmpreltab]);

    for (std::size_t i = 0; i < relsize / sizeof(ElfW(Rel)); ++i, ++rel) {
#ifdef __arm__
      if (ELF32_R_SYM(rel->r_info) != index)
        continue;
#elif defined(__aarch64__)
      if (ELF64_R_SYM(rel->r_info) != index)
        continue;
#else
#error "Unknown platform"
#endif

      const auto slot = relocation_slot(rel->r_offset);
      if (slot) return slot;
    }

    for (std::size_t i = 0; i < jmprelsize / sizeof(ElfW(Rel)); ++i, ++jmprel) {
#ifdef __arm__
      if (ELF32_R_SYM(jmprel->r_info) != index)
        continue;
#elif defined(__aarch64__)
      if (ELF64_R_SYM(jmprel->r_info) != index)
        continue;
#else
#error "Unknown platform"
#endif

      const auto slot = relocation_slot(jmprel->r_offset);
      if (slot) return slot;
    }
  }

  return 0;
}