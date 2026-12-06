// ----- monethook Implementation -----

#include "monethook.h"
#ifdef __arm__
#include "backend32/inlineHook.h"
#elif defined(__aarch64__)
#include "backend64/And64InlineHook.hpp"
#endif
#include <cstring>
#include <fstream>
#include <sstream>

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
  (void)symbol;
  (void)replace;
  (void)trampoline;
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
  (void)symbol;
  return hook_result::backend_error;
#endif
}

void monethook::library_map::snapshot()
{
  auto& map = get();
  map.clear();
  std::ifstream ifs { "/proc/self/maps" };
  std::string line, path, permissions, offset, device, inode;
  while (std::getline(ifs, line)) {
    std::istringstream iss { line };
    std::uintptr_t start = 0, end = 0;
    char range_separator = 0;
    if (!(iss >> std::hex >> start >> range_separator >> end >> permissions >> offset >> device >> inode >> std::ws)
        || range_separator != '-' || start >= end || permissions.size() != 4
        || device.find(':') == std::string::npos)
      continue;
    std::getline(iss, path);
    if (path.empty())
      continue;

    auto& entry = map[path];
    if (entry.segments.empty()) {
      entry.start = start;
      entry.end = end;
    } else {
      if (start < entry.start) entry.start = start;
      if (end > entry.end) entry.end = end;
    }
    entry.segments.push_back({ start, end, permissions[0] == 'r', permissions[2] == 'x' });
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
