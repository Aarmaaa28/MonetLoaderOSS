#pragma once

#include "raknet/BitStream.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>

namespace dg_standalone::detail {

inline constexpr std::size_t kDialogResponseHeaderSize = 6;
inline constexpr std::size_t kMaxDialogResponseSize = kDialogResponseHeaderSize + UINT8_MAX;

struct dialog_response_fields {
  std::uint16_t dialog_id { 0 };
  std::uint8_t button { 0 };
  std::uint16_t list_item { 0 };
  std::string_view input {};
  bool has_dialog_id { false };
  bool valid { false };
};

inline bool read_dialog_response(const unsigned char* data, std::size_t size,
    dialog_response_fields& fields) noexcept
{
  fields = {};
  if (!data || size < sizeof(fields.dialog_id)) return false;

  std::memcpy(&fields.dialog_id, data, sizeof(fields.dialog_id));
  fields.has_dialog_id = true;
  if (size < kDialogResponseHeaderSize || size > kMaxDialogResponseSize) return false;

  fields.button = data[sizeof(fields.dialog_id)];
  std::memcpy(&fields.list_item, data + sizeof(fields.dialog_id) + sizeof(fields.button),
      sizeof(fields.list_item));

  const std::size_t input_size = data[kDialogResponseHeaderSize - 1];
  if (size != kDialogResponseHeaderSize + input_size) return false;

  fields.input = { reinterpret_cast<const char*>(data + kDialogResponseHeaderSize), input_size };
  fields.valid = true;
  return true;
}

inline bool read_dialog_response(const RakNet::BitStream* stream,
    dialog_response_fields& fields) noexcept
{
  fields = {};
  if (!stream) return false;

  const int bits = stream->GetNumberOfBitsUsed();
  if (bits < 0 || (bits & 7) != 0) return false;
  return read_dialog_response(stream->GetData(), static_cast<std::size_t>(bits / 8), fields);
}

inline bool response_text_is(const dialog_response_fields& fields, std::string_view text) noexcept
{
  return fields.valid && fields.input.size() == text.size()
      && (text.empty() || std::memcmp(fields.input.data(), text.data(), text.size()) == 0);
}

inline bool rewrite_dialog_response_text(RakNet::BitStream* stream,
    const dialog_response_fields& fields, std::string_view replacement) noexcept
{
  if (!stream || !fields.valid || replacement.size() > UINT8_MAX
      || fields.input.size() > UINT8_MAX) return false;

  const int expected_old_bits = static_cast<int>(kDialogResponseHeaderSize + fields.input.size()) * 8;
  if (stream->GetNumberOfBitsUsed() != expected_old_bits || !stream->GetData()) return false;

  // Keep the dialog ID, button, and list item unchanged; replace only the input text.
  stream->SetWriteOffset(static_cast<int>(kDialogResponseHeaderSize - 1) * 8);
  stream->Write(static_cast<std::uint8_t>(replacement.size()));
  if (!replacement.empty())
    stream->Write(replacement.data(), static_cast<int>(replacement.size()));

  const int expected_new_bits = static_cast<int>(kDialogResponseHeaderSize + replacement.size()) * 8;
  return stream->GetNumberOfBitsUsed() == expected_new_bits;
}

} // namespace dg_standalone::detail
