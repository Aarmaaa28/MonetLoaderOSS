#pragma once

#include "lua.h"

#include <cstddef>
#include <string>

namespace dg_standalone::detail {

// Lua readers can return chunks of any size. Capture the complete stream so the
// inspector and Lua compiler receive identical bytes.
inline bool drain_lua_reader(lua_State* state, lua_Reader reader, void* data, std::string& output) noexcept
{
  constexpr std::size_t max_consecutive_empty_chunks = 64;
  output.clear();
  if (!reader) return false;

  try {
    std::size_t empty_chunks = 0;
    for (;;) {
      std::size_t size = 0;
      const char* chunk = reader(state, data, &size);
      if (!chunk) return true;
      if (size == 0) {
        if (++empty_chunks > max_consecutive_empty_chunks) {
          output.clear();
          return false;
        }
        continue;
      }
      empty_chunks = 0;
      if (size > output.max_size() - output.size()) {
        output.clear();
        return false;
      }
      output.append(chunk, size);
    }
  } catch (...) {
    output.clear();
    return false;
  }
}

struct memory_lua_reader_context {
  const char* data;
  std::size_t size;
  bool done;
};

inline const char* memory_lua_reader(lua_State*, void* user_data, std::size_t* size)
{
  auto* context = static_cast<memory_lua_reader_context*>(user_data);
  if (!context || context->done || context->size == 0) {
    if (size) *size = 0;
    return nullptr;
  }
  context->done = true;
  if (size) *size = context->size;
  return context->data;
}

} // namespace dg_standalone::detail
