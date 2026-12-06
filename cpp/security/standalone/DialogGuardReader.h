#pragma once

#include "lua.h"

#include <cstddef>
#include <string>

namespace dg_standalone::detail {

// Lua readers may return arbitrarily sized chunks. Capture every byte before replaying
// the stream so inspection and the original loader see the same input.
inline bool drain_lua_reader(lua_State* state, lua_Reader reader, void* data, std::string& output) noexcept
{
  output.clear();
  if (!reader) return false;
  try {
    for (;;) {
      std::size_t size = 0;
      const char* chunk = reader(state, data, &size);
      if (!chunk || size == 0) return true;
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
