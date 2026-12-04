#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace dg_standalone {

enum class endpoint_kind : int {
  generic_http = 0,
  discord_webhook = 1,
  telegram_bot_api = 2,
  slack_webhook = 3,
  teams_webhook = 4,
  relay_or_tunnel = 5,
  suspicious_ip_or_panel = 6
};

struct extracted_endpoint {
  endpoint_kind kind { endpoint_kind::generic_http };
  std::string url {};
  std::string extra_detail {}; // e.g. Telegram chat_id, bot token, or webhook ID
  std::string source_layer {}; // "plaintext", "luajit_bytecode", "deobf_escape", "deobf_b64", "deobf_xor", "runtime_lua", "runtime_tls", "runtime_http"
};

struct analysis_report {
  bool suspicious { false };
  bool is_bytecode { false };
  bool is_obfuscated { false };
  bool has_dialog_hook { false };
  bool has_exfiltration { false };
  std::string obfuscator_hint {};
  std::string reason {};
  std::vector<extracted_endpoint> endpoints {};
  std::vector<std::string> decoded_strings {};
};

namespace analyzer {

const char* endpoint_kind_name(endpoint_kind k);

// Parse LuaJIT 2.0/2.1 bytecode (\x1bLJ) constant pools (kgc strings + ktab strings)
// and standard Lua bytecode (\x1bLua) string constants without executing anything.
std::vector<std::string> extract_bytecode_strings(const char* data, std::size_t len);

// Run multi-pass static deobfuscation (Lua escapes, string.char, byte tables,
// string concat, table.concat, string.reverse, hex strings, Base64, single-byte XOR)
// and return decoded text layers + extracted string fragments.
std::vector<std::string> deobfuscate_layers(std::string_view input);

// Extract & classify all webhook URLs, Telegram bot URLs/tokens, chat_ids, and
// suspicious endpoints from arbitrary text or HTTP buffer.
std::vector<extracted_endpoint> extract_endpoints(std::string_view text, std::string_view source_layer);

// Full static analysis pipeline (bytecode + deobfuscation + endpoint extraction + stealer heuristics).
analysis_report analyze_chunk(const char* data, std::size_t len, std::string_view label);

// Inspect an outbound HTTP / TLS plaintext buffer and reconstruct full URL + classify endpoints.
std::vector<extracted_endpoint> analyze_http_payload(
    std::string_view payload,
    std::string_view fallback_host,
    bool is_tls,
    std::string_view source_layer,
    std::string* reconstructed_url_out = nullptr);

// Check if a hostname belongs to known webhook / exfiltration infrastructure.
bool is_known_exfil_host(std::string_view host);

} // namespace analyzer
} // namespace dg_standalone
