#include "dialog_guard_analyzer.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <unordered_set>

namespace {

constexpr std::size_t kMaxAnalyzeBytes = 2u * 1024u * 1024u;
constexpr std::size_t kMaxDecodedFragments = 512;

std::string to_lower_ascii(std::string_view sv)
{
  std::string out;
  out.reserve(sv.size());
  for (unsigned char c : sv) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

bool is_url_char(unsigned char c)
{
  if (c <= 0x20 || c >= 0x7f) {
    return false;
  }
  switch (c) {
  case '"':
  case '\'':
  case '<':
  case '>':
  case '`':
  case '\\':
  case ')':
  case ']':
  case '}':
  case ',':
  case ';':
    return false;
  default:
    return true;
  }
}

bool is_printable_ascii(std::string_view sv)
{
  if (sv.empty()) {
    return false;
  }
  std::size_t printable = 0;
  for (unsigned char c : sv) {
    if ((c >= 0x20 && c <= 0x7e) || c == '\n' || c == '\r' || c == '\t') {
      ++printable;
    } else {
      return false;
    }
  }
  return printable == sv.size();
}

int hex_val(char c)
{
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

bool read_uleb128(const unsigned char* data, std::size_t len, std::size_t& pos, std::uint64_t& out)
{
  out = 0;
  unsigned shift = 0;
  for (int i = 0; i < 10 && pos < len; ++i) {
    unsigned char b = data[pos++];
    out |= static_cast<std::uint64_t>(b & 0x7fu) << shift;
    if ((b & 0x80u) == 0) {
      return true;
    }
    shift += 7;
  }
  return false;
}

void push_unique_str(std::vector<std::string>& vec, std::unordered_set<std::string>& seen, std::string s)
{
  if (s.size() < 4 || vec.size() >= kMaxDecodedFragments) {
    return;
  }
  if (seen.insert(s).second) {
    vec.push_back(std::move(s));
  }
}

void parse_luajit_ktabk(const unsigned char* p, std::size_t end, std::size_t& pos,
    std::vector<std::string>& out, std::unordered_set<std::string>& seen)
{
  std::uint64_t ktype = 0;
  if (!read_uleb128(p, end, pos, ktype)) {
    pos = end;
    return;
  }
  if (ktype >= 5) { // BCDUMP_KTAB_STR
    std::uint64_t slen = ktype - 5;
    if (slen <= end - pos) {
      if (slen >= 4 && slen <= 8192) {
        std::string s(reinterpret_cast<const char*>(p + pos), static_cast<std::size_t>(slen));
        push_unique_str(out, seen, std::move(s));
      }
      pos += static_cast<std::size_t>(slen);
    } else {
      pos = end;
    }
  } else if (ktype == 3) { // BCDUMP_KTAB_INT
    std::uint64_t dummy = 0;
    if (!read_uleb128(p, end, pos, dummy)) pos = end;
  } else if (ktype == 4) { // BCDUMP_KTAB_NUM
    std::uint64_t lo = 0, hi = 0;
    if (!read_uleb128(p, end, pos, lo) || !read_uleb128(p, end, pos, hi)) pos = end;
  }
}

void carve_printable_strings(const unsigned char* p, std::size_t len,
    std::vector<std::string>& out, std::unordered_set<std::string>& seen)
{
  std::string cur;
  for (std::size_t i = 0; i < len; ++i) {
    unsigned char c = p[i];
    if ((c >= 0x20 && c <= 0x7e) || c == '\t') {
      cur.push_back(static_cast<char>(c));
      if (cur.size() > 4096) {
        push_unique_str(out, seen, cur);
        cur.clear();
      }
    } else {
      if (cur.size() >= 6) {
        push_unique_str(out, seen, cur);
      }
      cur.clear();
    }
  }
  if (cur.size() >= 6) {
    push_unique_str(out, seen, cur);
  }
}

std::string unescape_lua_literals(std::string_view in)
{
  std::string out;
  out.reserve(in.size());
  for (std::size_t i = 0; i < in.size(); ++i) {
    if (in[i] == '\\' && i + 1 < in.size()) {
      char next = in[i + 1];
      if (next == 'x' && i + 3 < in.size()) {
        int h1 = hex_val(in[i + 2]);
        int h2 = hex_val(in[i + 3]);
        if (h1 >= 0 && h2 >= 0) {
          unsigned char ch = static_cast<unsigned char>((h1 << 4) | h2);
          if (ch >= 0x20 && ch <= 0x7e) {
            out.push_back(static_cast<char>(ch));
            i += 3;
            continue;
          }
        }
      } else if (next >= '0' && next <= '9') {
        int val = 0;
        std::size_t digits = 0;
        while (digits < 3 && (i + 1 + digits) < in.size()
               && in[i + 1 + digits] >= '0' && in[i + 1 + digits] <= '9') {
          int cand = val * 10 + (in[i + 1 + digits] - '0');
          if (cand > 255) {
            break;
          }
          val = cand;
          ++digits;
        }
        if (digits > 0 && ((val >= 0x20 && val <= 0x7e) || val == '\n' || val == '\r' || val == '\t')) {
          out.push_back(static_cast<char>(val));
          i += digits;
          continue;
        }
      } else if (next == 'n') {
        out.push_back('\n');
        ++i;
        continue;
      } else if (next == 'r') {
        out.push_back('\r');
        ++i;
        continue;
      } else if (next == 't') {
        out.push_back('\t');
        ++i;
        continue;
      } else if (next == '\\' || next == '"' || next == '\'' || next == '/') {
        out.push_back(next);
        ++i;
        continue;
      }
    }
    out.push_back(in[i]);
  }
  return out;
}

bool eval_simple_int_expr(std::string_view expr, int& out_val)
{
  // Trim whitespace
  while (!expr.empty() && std::isspace(static_cast<unsigned char>(expr.front()))) expr.remove_prefix(1);
  while (!expr.empty() && std::isspace(static_cast<unsigned char>(expr.back()))) expr.remove_suffix(1);
  if (expr.empty()) return false;

  auto parse_term = [](std::string_view& s, long long& v) -> bool {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
    if (s.empty()) return false;
    bool neg = false;
    if (s.front() == '-') { neg = true; s.remove_prefix(1); }
    else if (s.front() == '+') { s.remove_prefix(1); }
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
    if (s.empty() || !std::isdigit(static_cast<unsigned char>(s.front()))) return false;

    std::size_t consumed = 0;
    std::string tmp(s.substr(0, std::min<std::size_t>(s.size(), 24)));
    char* endptr = nullptr;
    long long parsed = std::strtoll(tmp.c_str(), &endptr, 0);
    if (!endptr || endptr == tmp.c_str()) return false;
    consumed = static_cast<std::size_t>(endptr - tmp.c_str());
    s.remove_prefix(consumed);
    v = neg ? -parsed : parsed;
    return true;
  };

  long long acc = 0;
  if (!parse_term(expr, acc)) return false;

  while (!expr.empty()) {
    while (!expr.empty() && std::isspace(static_cast<unsigned char>(expr.front()))) expr.remove_prefix(1);
    if (expr.empty()) break;
    char op = expr.front();
    if (op != '+' && op != '-' && op != '*') return false;
    expr.remove_prefix(1);
    long long rhs = 0;
    if (!parse_term(expr, rhs)) return false;
    if (op == '+') acc += rhs;
    else if (op == '-') acc -= rhs;
    else acc *= rhs;
  }

  if (acc < 0 || acc > 255) return false;
  out_val = static_cast<int>(acc);
  return true;
}

std::string decode_byte_list_str(std::string_view list_body, bool* all_printable_out = nullptr)
{
  std::string decoded;
  std::size_t pos = 0;
  std::size_t count = 0;
  bool all_printable = true;
  while (pos < list_body.size()) {
    std::size_t comma = list_body.find(',', pos);
    std::string_view item = (comma == std::string_view::npos)
        ? list_body.substr(pos)
        : list_body.substr(pos, comma - pos);
    int b = 0;
    if (!eval_simple_int_expr(item, b)) {
      return {};
    }
    if (!((b >= 0x20 && b <= 0x7e) || b == '\n' || b == '\r' || b == '\t')) {
      all_printable = false;
    }
    decoded.push_back(static_cast<char>(static_cast<unsigned char>(b)));
    ++count;
    if (comma == std::string_view::npos) break;
    pos = comma + 1;
  }
  if (all_printable_out) {
    *all_printable_out = all_printable;
  }
  if (count < 4) {
    return {};
  }
  if (!all_printable && count < 16) {
    return {};
  }
  return decoded;
}

std::string fold_string_concats(std::string_view in)
{
  // Fold literal `"abc" .. "def"` and `'abc' .. 'def'` across whitespace
  std::string out;
  out.reserve(in.size());
  std::size_t i = 0;
  while (i < in.size()) {
    char q = in[i];
    if (q == '"' || q == '\'') {
      std::string combined;
      std::size_t cur = i;
      bool valid_chain = false;

      auto read_quoted = [&](std::size_t start, char quote, std::string& literal_out, std::size_t& after) -> bool {
        if (start >= in.size() || in[start] != quote) return false;
        std::size_t j = start + 1;
        while (j < in.size()) {
          if (in[j] == '\\' && j + 1 < in.size()) {
            literal_out.push_back(in[j]);
            literal_out.push_back(in[j + 1]);
            j += 2;
            continue;
          }
          if (in[j] == quote) {
            after = j + 1;
            return true;
          }
          if (in[j] == '\n' || in[j] == '\r') {
            return false;
          }
          literal_out.push_back(in[j]);
          ++j;
        }
        return false;
      };

      std::size_t after_first = 0;
      if (read_quoted(cur, q, combined, after_first)) {
        std::size_t scan = after_first;
        while (scan < in.size()) {
          std::size_t ws = scan;
          while (ws < in.size() && std::isspace(static_cast<unsigned char>(in[ws]))) ++ws;
          if (ws + 1 < in.size() && in[ws] == '.' && in[ws + 1] == '.') {
            std::size_t ws2 = ws + 2;
            while (ws2 < in.size() && std::isspace(static_cast<unsigned char>(in[ws2]))) ++ws2;
            if (ws2 < in.size() && (in[ws2] == '"' || in[ws2] == '\'')) {
              std::string next_lit;
              std::size_t after_next = 0;
              if (read_quoted(ws2, in[ws2], next_lit, after_next)) {
                combined += next_lit;
                scan = after_next;
                valid_chain = true;
                continue;
              }
            }
          }
          break;
        }

        if (valid_chain) {
          out.push_back('"');
          out += combined;
          out.push_back('"');
          i = scan;
          continue;
        }
      }
    }
    out.push_back(in[i]);
    ++i;
  }
  return out;
}

std::string decode_base64_token(std::string_view token)
{
  if (token.size() < 12 || token.size() > 8192) {
    return {};
  }
  static const std::array<int, 256> kDec = []() {
    std::array<int, 256> t {};
    t.fill(-1);
    for (int i = 'A'; i <= 'Z'; ++i) t[i] = i - 'A';
    for (int i = 'a'; i <= 'z'; ++i) t[i] = 26 + (i - 'a');
    for (int i = '0'; i <= '9'; ++i) t[i] = 52 + (i - '0');
    t[static_cast<unsigned char>('+')] = 62;
    t[static_cast<unsigned char>('-')] = 62; // URL-safe
    t[static_cast<unsigned char>('/')] = 63;
    t[static_cast<unsigned char>('_')] = 63; // URL-safe
    return t;
  }();

  std::string out;
  out.reserve((token.size() * 3) / 4);
  int val = 0;
  int valb = -8;
  for (unsigned char c : token) {
    if (c == '=') break;
    int d = kDec[c];
    if (d == -1) return {};
    val = (val << 6) + d;
    valb += 6;
    if (valb >= 0) {
      out.push_back(static_cast<char>((val >> valb) & 0xff));
      valb -= 8;
    }
  }
  if (out.size() < 6 || !is_printable_ascii(out)) {
    return {};
  }
  return out;
}

std::string decode_hex_token(std::string_view token)
{
  if (token.size() < 16 || (token.size() % 2) != 0 || token.size() > 4096) {
    return {};
  }
  std::string out;
  out.reserve(token.size() / 2);
  for (std::size_t i = 0; i < token.size(); i += 2) {
    int h1 = hex_val(token[i]);
    int h2 = hex_val(token[i + 1]);
    if (h1 < 0 || h2 < 0) return {};
    unsigned char ch = static_cast<unsigned char>((h1 << 4) | h2);
    if ((ch >= 0x20 && ch <= 0x7e) || ch == '\n' || ch == '\r' || ch == '\t') {
      out.push_back(static_cast<char>(ch));
    } else {
      return {};
    }
  }
  return out;
}

bool contains_high_signal_marker(std::string_view lower)
{
  static constexpr std::array<const char*, 12> kMarkers = {
    "http://", "https://", "discord.com", "discordapp.com", "api.telegram.org",
    "/api/webhooks", "webhook.site", "hooks.slack.com", "onsenddialogresponse",
    "samphasdialogrespond", "onsendrpc", "sendmessage"
  };
  for (const char* m : kMarkers) {
    if (lower.find(m) != std::string_view::npos) {
      return true;
    }
  }
  return false;
}

void try_single_byte_xor_decode(std::string_view blob,
    std::vector<std::string>& out, std::unordered_set<std::string>& seen)
{
  if (blob.size() < 16 || blob.size() > 2048) {
    return;
  }
  for (int key = 1; key <= 255; ++key) {
    std::string candidate;
    candidate.reserve(blob.size());
    bool ok = true;
    for (unsigned char c : blob) {
      unsigned char d = static_cast<unsigned char>(c ^ static_cast<unsigned char>(key));
      if ((d >= 0x20 && d <= 0x7e) || d == '\n' || d == '\r' || d == '\t') {
        candidate.push_back(static_cast<char>(d));
      } else {
        ok = false;
        break;
      }
    }
    if (ok) {
      std::string lower = to_lower_ascii(candidate);
      if (contains_high_signal_marker(lower)) {
        push_unique_str(out, seen, std::move(candidate));
      }
    }
  }
}

bool is_ipv4_host(std::string_view host)
{
  if (host.empty()) return false;
  int dots = 0;
  for (unsigned char c : host) {
    if (c == '.') ++dots;
    else if (!std::isdigit(c)) return false;
  }
  return dots == 3;
}

std::string_view extract_host_from_url(std::string_view url)
{
  auto scheme_end = url.find("://");
  if (scheme_end == std::string_view::npos) return {};
  auto rest = url.substr(scheme_end + 3);
  auto slash = rest.find('/');
  if (slash != std::string_view::npos) rest = rest.substr(0, slash);
  auto q = rest.find('?');
  if (q != std::string_view::npos) rest = rest.substr(0, q);
  auto at = rest.rfind('@');
  if (at != std::string_view::npos) rest = rest.substr(at + 1);
  auto colon = rest.rfind(':');
  if (colon != std::string_view::npos) rest = rest.substr(0, colon);
  return rest;
}

dg_standalone::endpoint_kind classify_url(std::string_view url)
{
  std::string lower = to_lower_ascii(url);
  std::string_view host = extract_host_from_url(lower);

  if (lower.find("/api/webhooks/") != std::string::npos
      || (lower.find("/api/v") != std::string::npos && lower.find("/webhooks/") != std::string::npos)) {
    if (host.find("discord") != std::string_view::npos
        || host.find("lewisakura") != std::string_view::npos
        || host.find("hyra.io") != std::string_view::npos) {
      return dg_standalone::endpoint_kind::discord_webhook;
    }
  }
  if (host.find("discord.com") != std::string_view::npos
      || host.find("discordapp.com") != std::string_view::npos) {
    if (lower.find("/webhooks/") != std::string::npos) {
      return dg_standalone::endpoint_kind::discord_webhook;
    }
  }

  if (host == "api.telegram.org" || lower.find("api.telegram.org/bot") != std::string::npos) {
    return dg_standalone::endpoint_kind::telegram_bot_api;
  }

  if (host == "hooks.slack.com" && (lower.find("/services/") != std::string::npos
      || lower.find("/workflows/") != std::string::npos
      || lower.find("/triggers/") != std::string::npos)) {
    return dg_standalone::endpoint_kind::slack_webhook;
  }

  if (host.find("webhook.office.com") != std::string_view::npos) {
    return dg_standalone::endpoint_kind::teams_webhook;
  }

  if (dg_standalone::analyzer::is_known_exfil_host(host)) {
    return dg_standalone::endpoint_kind::relay_or_tunnel;
  }

  if (is_ipv4_host(host)) {
    return dg_standalone::endpoint_kind::suspicious_ip_or_panel;
  }

  return dg_standalone::endpoint_kind::generic_http;
}

std::string find_telegram_chat_id(std::string_view text)
{
  std::string lower = to_lower_ascii(text);
  auto pos = lower.find("chat_id");
  while (pos != std::string::npos) {
    auto after = pos + 7;
    while (after < text.size() && (text[after] == '"' || text[after] == '\'' || text[after] == ':' || text[after] == '=' || std::isspace(static_cast<unsigned char>(text[after])))) {
      ++after;
    }
    if (after < text.size()) {
      std::size_t start = after;
      if (text[after] == '-' || text[after] == '@') ++after;
      while (after < text.size() && (std::isalnum(static_cast<unsigned char>(text[after])) || text[after] == '_')) {
        ++after;
      }
      if (after > start + 2) {
        return std::string(text.substr(start, after - start));
      }
    }
    pos = lower.find("chat_id", pos + 7);
  }
  return {};
}

} // namespace

const char* dg_standalone::analyzer::endpoint_kind_name(endpoint_kind k)
{
  switch (k) {
  case endpoint_kind::generic_http: return "http_url";
  case endpoint_kind::discord_webhook: return "discord_webhook";
  case endpoint_kind::telegram_bot_api: return "telegram_bot_api";
  case endpoint_kind::slack_webhook: return "slack_webhook";
  case endpoint_kind::teams_webhook: return "teams_webhook";
  case endpoint_kind::relay_or_tunnel: return "relay_or_tunnel";
  case endpoint_kind::suspicious_ip_or_panel: return "suspicious_ip";
  }
  return "http_url";
}

bool dg_standalone::analyzer::is_known_exfil_host(std::string_view host)
{
  std::string lower = to_lower_ascii(host);
  static constexpr std::array<const char*, 16> kHosts = {
    "discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com",
    "api.telegram.org", "hooks.slack.com", "webhook.office.com",
    "webhook.site", "pipedream.net", "trycloudflare.com", "ngrok.io",
    "ngrok-free.app", "webhookrelay.com", "webhook.lewisakura.moe",
    "webhook.lewisakura.dev", "pastefy.app"
  };
  for (const char* h : kHosts) {
    if (lower == h) return true;
    std::string dot_h = std::string(".") + h;
    if (lower.size() > dot_h.size()
        && lower.compare(lower.size() - dot_h.size(), dot_h.size(), dot_h) == 0) {
      return true;
    }
  }
  return false;
}

std::vector<std::string> dg_standalone::analyzer::extract_bytecode_strings(const char* data, std::size_t len)
{
  std::vector<std::string> out;
  std::unordered_set<std::string> seen;
  if (!data || len < 4) {
    return out;
  }

  std::size_t limit = std::min(len, kMaxAnalyzeBytes);
  const auto* p = reinterpret_cast<const unsigned char*>(data);

  // LuaJIT 2.0/2.1 bytecode: 0x1B 'L' 'J' versionB flagsU ...
  if (p[0] == 0x1B && p[1] == 'L' && p[2] == 'J' && limit >= 6) {
    std::size_t pos = 4; // skip magic + version
    std::uint64_t gflags = 0;
    if (read_uleb128(p, limit, pos, gflags)) {
      if ((gflags & 0x02u) == 0 && pos < limit) { // !BCDUMP_F_STRIP
        std::uint64_t name_len = 0;
        if (read_uleb128(p, limit, pos, name_len) && name_len <= limit - pos) {
          if (name_len >= 4 && name_len <= 4096) {
            push_unique_str(out, seen, std::string(reinterpret_cast<const char*>(p + pos), static_cast<std::size_t>(name_len)));
          }
          pos += static_cast<std::size_t>(name_len);
        }
      }

      while (pos < limit) {
        std::uint64_t proto_len = 0;
        if (!read_uleb128(p, limit, pos, proto_len) || proto_len == 0) {
          break;
        }
        std::size_t proto_end = (proto_len <= limit - pos) ? (pos + static_cast<std::size_t>(proto_len)) : limit;
        if (pos + 4 > proto_end) {
          break;
        }

        pos += 3; // flagsB, numparamsB, framesizeB
        unsigned char numuv = p[pos++];
        std::uint64_t numkgc = 0, numkn = 0, numbc = 0;
        if (read_uleb128(p, proto_end, pos, numkgc)
            && read_uleb128(p, proto_end, pos, numkn)
            && read_uleb128(p, proto_end, pos, numbc)) {
          if ((gflags & 0x02u) == 0 && pos < proto_end) {
            std::uint64_t dbg_len = 0;
            if (read_uleb128(p, proto_end, pos, dbg_len) && dbg_len > 0) {
              std::uint64_t fl = 0, nl = 0;
              read_uleb128(p, proto_end, pos, fl);
              read_uleb128(p, proto_end, pos, nl);
            }
          }

          std::size_t skip_bc = static_cast<std::size_t>(std::min<std::uint64_t>(numbc, proto_end - pos) * 4);
          std::size_t skip_uv = static_cast<std::size_t>(numuv) * 2;
          if (skip_bc <= proto_end - pos) pos += skip_bc; else pos = proto_end;
          if (skip_uv <= proto_end - pos) pos += skip_uv; else pos = proto_end;

          for (std::uint64_t k = 0; k < numkgc && pos < proto_end; ++k) {
            std::uint64_t kgc_type = 0;
            if (!read_uleb128(p, proto_end, pos, kgc_type)) break;
            if (kgc_type >= 5) { // BCDUMP_KGC_STR
              std::uint64_t slen = kgc_type - 5;
              if (slen <= proto_end - pos) {
                if (slen >= 4 && slen <= 16384) {
                  push_unique_str(out, seen,
                      std::string(reinterpret_cast<const char*>(p + pos), static_cast<std::size_t>(slen)));
                }
                pos += static_cast<std::size_t>(slen);
              } else {
                pos = proto_end;
              }
            } else if (kgc_type == 1) { // BCDUMP_KGC_TAB
              std::uint64_t narray = 0, nhash = 0;
              if (!read_uleb128(p, proto_end, pos, narray) || !read_uleb128(p, proto_end, pos, nhash)) break;
              for (std::uint64_t a = 0; a < narray && pos < proto_end; ++a) {
                parse_luajit_ktabk(p, proto_end, pos, out, seen);
              }
              for (std::uint64_t h = 0; h < nhash && pos < proto_end; ++h) {
                parse_luajit_ktabk(p, proto_end, pos, out, seen);
                parse_luajit_ktabk(p, proto_end, pos, out, seen);
              }
            } else if (kgc_type == 2 || kgc_type == 3) {
              std::uint64_t lo = 0, hi = 0;
              read_uleb128(p, proto_end, pos, lo);
              read_uleb128(p, proto_end, pos, hi);
            } else if (kgc_type == 4) {
              std::uint64_t a = 0, b = 0, c = 0, d = 0;
              read_uleb128(p, proto_end, pos, a);
              read_uleb128(p, proto_end, pos, b);
              read_uleb128(p, proto_end, pos, c);
              read_uleb128(p, proto_end, pos, d);
            }
          }
        }
        pos = proto_end;
      }
    }
  }

  // Fallback printable string carving (catches PUC Lua \x1bLua or custom-header LuaJIT bytecode)
  carve_printable_strings(p, limit, out, seen);
  return out;
}

std::vector<std::string> dg_standalone::analyzer::deobfuscate_layers(std::string_view input)
{
  std::vector<std::string> layers;
  std::unordered_set<std::string> seen;

  auto run_pass = [&](std::string_view src) {
    // 1. Unescape Lua decimal/hex escapes (\104\116\116\112, \x68\x74\x74\x70)
    std::string unescaped = unescape_lua_literals(src);
    if (unescaped != src) {
      push_unique_str(layers, seen, unescaped);
    }

    // 2. Fold literal concatenations ("https:" .. "//" .. "discord.com" .. "/api/webhooks/...")
    std::string folded = fold_string_concats(unescaped);
    if (folded != unescaped) {
      // Unescape again in case concatenation joined split escape sequences
      std::string folded2 = unescape_lua_literals(folded);
      push_unique_str(layers, seen, std::move(folded2));
    }

    const std::string& work = layers.empty() ? unescaped : folded;

    // 3. Evaluate numeric byte lists in (...) and {...}: catches string.char(...), v5(...), {104,116,116,112,...}
    for (std::size_t i = 0; i < work.size(); ++i) {
      char open = work[i];
      if (open == '(' || open == '{') {
        char close = (open == '(') ? ')' : '}';
        std::size_t j = work.find(close, i + 1);
        if (j != std::string::npos && j - i > 6 && j - i < 16384) {
          std::string_view inner = std::string_view(work).substr(i + 1, j - i - 1);
          // Only parse if it contains commas and digits (fast reject normal calls/blocks)
          if (inner.find(',') != std::string_view::npos) {
            bool all_printable = true;
            std::string dec = decode_byte_list_str(inner, &all_printable);
            if (!dec.empty()) {
              if (dec.size() >= 16) {
                try_single_byte_xor_decode(dec, layers, seen);
              }
              if (all_printable) {
                push_unique_str(layers, seen, std::move(dec));
              }
            }
          }
        }
      }
    }

    // 4. table.concat({"a","b",...})
    {
      std::string lower_w = to_lower_ascii(work);
      std::size_t pos = lower_w.find("table.concat");
      while (pos != std::string::npos) {
        std::size_t brace = work.find('{', pos);
        std::size_t end_brace = (brace != std::string::npos) ? work.find('}', brace) : std::string::npos;
        if (brace != std::string::npos && end_brace != std::string::npos && end_brace - brace < 16384) {
          std::string joined;
          std::size_t k = brace + 1;
          while (k < end_brace) {
            if (work[k] == '"' || work[k] == '\'') {
              char q = work[k++];
              while (k < end_brace && work[k] != q) {
                if (work[k] == '\\' && k + 1 < end_brace) ++k;
                joined.push_back(work[k++]);
              }
            }
            ++k;
          }
          if (joined.size() >= 6) {
            push_unique_str(layers, seen, std::move(joined));
          }
        }
        pos = lower_w.find("table.concat", pos + 12);
      }
    }

    // 5. Quoted/long tokens: check Base64, Hex, Reversed strings, and single-byte XOR
    for (std::size_t i = 0; i < work.size(); ++i) {
      if (work[i] == '"' || work[i] == '\'') {
        char q = work[i];
        std::size_t j = i + 1;
        std::string lit;
        while (j < work.size() && work[j] != q && lit.size() < 8192) {
          if (work[j] == '\\' && j + 1 < work.size()) {
            lit.push_back(work[j + 1]);
            j += 2;
          } else {
            lit.push_back(work[j]);
            ++j;
          }
        }
        if (j < work.size() && work[j] == q) {
          if (lit.size() >= 12) {
            if (auto b64 = decode_base64_token(lit); !b64.empty()) {
              push_unique_str(layers, seen, std::move(b64));
            }
            if (auto hx = decode_hex_token(lit); !hx.empty()) {
              push_unique_str(layers, seen, std::move(hx));
            }
            std::string rev(lit.rbegin(), lit.rend());
            std::string rev_lower = to_lower_ascii(rev);
            if (contains_high_signal_marker(rev_lower)) {
              push_unique_str(layers, seen, std::move(rev));
            }
            if (lit.size() >= 16) {
              try_single_byte_xor_decode(lit, layers, seen);
            }
          }
          i = j;
        }
      }
    }

    // 6. Bare Base64 tokens (outside quotes or inside decoded buffers)
    for (std::size_t i = 0; i < work.size(); ++i) {
      unsigned char c = static_cast<unsigned char>(work[i]);
      if (std::isalnum(c) || c == '+' || c == '/' || c == '_' || c == '-') {
        std::size_t j = i;
        while (j < work.size()) {
          unsigned char cj = static_cast<unsigned char>(work[j]);
          if (std::isalnum(cj) || cj == '+' || cj == '/' || cj == '_' || cj == '-' || cj == '=') {
            ++j;
          } else {
            break;
          }
        }
        std::size_t tlen = j - i;
        if (tlen >= 20 && tlen <= 4096) {
          if (auto b64 = decode_base64_token(std::string_view(work).substr(i, tlen)); !b64.empty()) {
            std::string lower_b = to_lower_ascii(b64);
            if (contains_high_signal_marker(lower_b)) {
              push_unique_str(layers, seen, std::move(b64));
            }
          }
        }
        i = j;
      }
    }
  };

  run_pass(input);

  // Second pass over newly decoded fragments to peel nested obfuscation (e.g., Base64 inside escapes)
  std::size_t first_pass_count = layers.size();
  for (std::size_t idx = 0; idx < first_pass_count; ++idx) {
    std::string copy = layers[idx];
    run_pass(copy);
  }

  return layers;
}

std::vector<dg_standalone::extracted_endpoint> dg_standalone::analyzer::extract_endpoints(
    std::string_view text, std::string_view source_layer)
{
  std::vector<extracted_endpoint> eps;
  std::unordered_set<std::string> seen_urls;
  std::string chat_id = find_telegram_chat_id(text);

  // 1. Scan for http:// and https:// URLs (case-insensitive scheme)
  std::string lower = to_lower_ascii(text);
  for (const char* scheme : { "https://", "http://" }) {
    std::size_t slen = std::strlen(scheme);
    std::size_t pos = lower.find(scheme);
    while (pos != std::string::npos) {
      std::size_t end = pos + slen;
      while (end < text.size() && is_url_char(static_cast<unsigned char>(text[end]))) {
        ++end;
      }
      if (end > pos + slen + 3) {
        std::string url(text.substr(pos, end - pos));
        // Trim trailing punctuation like '.'
        while (!url.empty() && (url.back() == '.' || url.back() == ':')) {
          url.pop_back();
        }
        if (url.size() > slen + 3 && seen_urls.insert(url).second) {
          extracted_endpoint ep;
          ep.url = std::move(url);
          ep.kind = classify_url(ep.url);
          ep.source_layer = std::string(source_layer);
          if (ep.kind == endpoint_kind::telegram_bot_api && !chat_id.empty()) {
            ep.extra_detail = "chat_id=" + chat_id;
          }
          eps.push_back(std::move(ep));
        }
      }
      pos = lower.find(scheme, end);
    }
  }

  // 2. Scan for standalone Discord webhook paths without scheme (e.g., discord.com/api/webhooks/123/tok)
  for (const char* marker : { "discord.com/api/", "discordapp.com/api/" }) {
    std::size_t pos = lower.find(marker);
    while (pos != std::string::npos) {
      std::size_t end = pos;
      while (end < text.size() && is_url_char(static_cast<unsigned char>(text[end]))) {
        ++end;
      }
      std::string fragment(text.substr(pos, end - pos));
      if (to_lower_ascii(fragment).find("/webhooks/") != std::string::npos) {
        std::string full = "https://" + fragment;
        if (seen_urls.insert(full).second) {
          extracted_endpoint ep;
          ep.url = std::move(full);
          ep.kind = endpoint_kind::discord_webhook;
          ep.source_layer = std::string(source_layer);
          eps.push_back(std::move(ep));
        }
      }
      pos = lower.find(marker, end);
    }
  }

  // 3. Scan for standalone Telegram Bot tokens (digits:AA... >= 25 chars) when URL is built dynamically
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] >= '0' && text[i] <= '9') {
      std::size_t d_end = i;
      while (d_end < text.size() && text[d_end] >= '0' && text[d_end] <= '9') ++d_end;
      std::size_t d_len = d_end - i;
      if (d_len >= 6 && d_len <= 14 && d_end + 3 < text.size()
          && text[d_end] == ':' && text[d_end + 1] == 'A' && text[d_end + 2] == 'A') {
        std::size_t t_end = d_end + 3;
        while (t_end < text.size()) {
          unsigned char c = static_cast<unsigned char>(text[t_end]);
          if (std::isalnum(c) || c == '_' || c == '-') ++t_end;
          else break;
        }
        if (t_end - d_end >= 28) {
          std::string token(text.substr(i, t_end - i));
          std::string canonical = "https://api.telegram.org/bot" + token + "/sendMessage";
          // Avoid duplicating if full bot URL already captured
          bool already_has_token = false;
          for (const auto& existing : eps) {
            if (existing.url.find(token) != std::string::npos) {
              already_has_token = true;
              break;
            }
          }
          if (!already_has_token && seen_urls.insert(canonical).second) {
            extracted_endpoint ep;
            ep.kind = endpoint_kind::telegram_bot_api;
            ep.url = std::move(canonical);
            ep.extra_detail = chat_id.empty() ? ("bot_token=" + token) : ("bot_token=" + token + " chat_id=" + chat_id);
            ep.source_layer = std::string(source_layer);
            eps.push_back(std::move(ep));
          }
        }
      }
      i = d_end;
    }
  }

  return eps;
}

std::vector<dg_standalone::extracted_endpoint> dg_standalone::analyzer::analyze_http_payload(
    std::string_view payload,
    std::string_view fallback_host,
    bool is_tls,
    std::string_view source_layer,
    std::string* reconstructed_url_out)
{
  std::vector<extracted_endpoint> all_eps;
  std::unordered_set<std::string> seen;

  // Parse HTTP request line: METHOD /path HTTP/1.x
  auto line_end = payload.find("\r\n");
  if (line_end == std::string_view::npos) line_end = payload.find('\n');
  if (line_end != std::string_view::npos && line_end > 8) {
    std::string_view req_line = payload.substr(0, line_end);
    auto sp1 = req_line.find(' ');
    auto sp2 = (sp1 != std::string_view::npos) ? req_line.find(' ', sp1 + 1) : std::string_view::npos;
    if (sp1 != std::string_view::npos && sp2 != std::string_view::npos && sp2 > sp1 + 1) {
      std::string_view method = req_line.substr(0, sp1);
      std::string_view target = req_line.substr(sp1 + 1, sp2 - sp1 - 1);
      bool is_http_method = (method == "POST" || method == "GET" || method == "PUT"
          || method == "PATCH" || method == "DELETE" || method == "HEAD");
      if (is_http_method) {
        std::string host(fallback_host);
        // Extract Host: header if present
        std::string lower_hdr = to_lower_ascii(payload.substr(0, std::min<std::size_t>(payload.size(), 4096)));
        auto hpos = lower_hdr.find("\nhost:");
        if (hpos != std::string::npos) {
          auto hstart = hpos + 6;
          while (hstart < payload.size() && (payload[hstart] == ' ' || payload[hstart] == '\t')) ++hstart;
          auto hend = hstart;
          while (hend < payload.size() && payload[hend] != '\r' && payload[hend] != '\n') ++hend;
          if (hend > hstart) {
            host = std::string(payload.substr(hstart, hend - hstart));
          }
        }

        std::string full_url;
        if (target.rfind("http://", 0) == 0 || target.rfind("https://", 0) == 0) {
          full_url = std::string(target);
        } else if (!host.empty()) {
          full_url = std::string(is_tls ? "https://" : "http://") + host;
          if (!target.empty() && target.front() != '/') full_url.push_back('/');
          full_url += std::string(target);
        }

        if (!full_url.empty()) {
          if (reconstructed_url_out) *reconstructed_url_out = full_url;
          extracted_endpoint ep;
          ep.url = full_url;
          ep.kind = classify_url(full_url);
          ep.source_layer = std::string(source_layer);
          std::string chat_id = find_telegram_chat_id(payload);
          if (ep.kind == endpoint_kind::telegram_bot_api && !chat_id.empty()) {
            ep.extra_detail = "chat_id=" + chat_id;
          }
          if (seen.insert(ep.url).second) {
            all_eps.push_back(std::move(ep));
          }
        }
      }
    }
  }

  for (auto& ep : extract_endpoints(payload, source_layer)) {
    if (seen.insert(ep.url).second) {
      all_eps.push_back(std::move(ep));
    }
  }
  return all_eps;
}

dg_standalone::analysis_report dg_standalone::analyzer::analyze_chunk(
    const char* data, std::size_t len, std::string_view label)
{
  (void)label;
  analysis_report rep;
  if (!data || len == 0) {
    return rep;
  }

  std::size_t scan_len = std::min(len, kMaxAnalyzeBytes);
  std::unordered_set<std::string> seen_urls;

  auto merge_eps = [&](const std::vector<extracted_endpoint>& list) {
    for (const auto& ep : list) {
      if (seen_urls.insert(ep.url).second) {
        rep.endpoints.push_back(ep);
      }
    }
  };

  std::string corpus;
  // Detect LuaJIT or standard Lua bytecode
  if (scan_len >= 4 && static_cast<unsigned char>(data[0]) == 0x1B
      && ((data[1] == 'L' && data[2] == 'J') || (data[1] == 'L' && data[2] == 'u' && data[3] == 'a'))) {
    rep.is_bytecode = true;
    rep.decoded_strings = extract_bytecode_strings(data, scan_len);
    for (const auto& s : rep.decoded_strings) {
      corpus += s;
      corpus.push_back('\n');
    }
    merge_eps(extract_endpoints(corpus, "luajit_bytecode"));
  } else {
    corpus.assign(data, scan_len);
    merge_eps(extract_endpoints(corpus, "plaintext"));
  }

  // Multi-pass deobfuscation on text OR extracted bytecode strings
  auto deob_layers = deobfuscate_layers(corpus);
  if (!deob_layers.empty()) {
    rep.is_obfuscated = true;
    for (const auto& layer : deob_layers) {
      merge_eps(extract_endpoints(layer, "deobfuscated"));
      corpus.push_back('\n');
      corpus += layer;
    }
    if (rep.decoded_strings.size() < kMaxDecodedFragments) {
      for (auto& s : deob_layers) {
        rep.decoded_strings.push_back(std::move(s));
        if (rep.decoded_strings.size() >= kMaxDecodedFragments) break;
      }
    }
  }

  std::string lower = to_lower_ascii(corpus);

  // Obfuscator signatures (MoonSec / IronBrew / Luraph / Prometheus / generic VM)
  if (lower.find("moonsec") != std::string::npos || lower.find("..:::moonsec") != std::string::npos) {
    rep.is_obfuscated = true;
    rep.obfuscator_hint = "MoonSec";
  } else if (lower.find("luraph") != std::string::npos) {
    rep.is_obfuscated = true;
    rep.obfuscator_hint = "Luraph";
  } else if (lower.find("ironbrew") != std::string::npos) {
    rep.is_obfuscated = true;
    rep.obfuscator_hint = "IronBrew";
  }

  auto has_any = [&](std::initializer_list<const char*> needles) {
    for (const char* n : needles) {
      if (lower.find(n) != std::string::npos) return true;
    }
    return false;
  };

  rep.has_dialog_hook = has_any({
      "onsendrpc", "onsenddialogresponse", "samphasdialogrespond",
      "sampsetdialogclientside", "sampgetcurrentdialogeditboxtext", "sampgetcurrentdialogid"
  });

  bool has_net_api = has_any({
      "socket.http", "ssl.https", "requests", "http.request",
      "asynchttprequest", "downloadurltofile", "effil", "io.popen", "ffi.cdef"
  });

  bool has_webhook_endpoint = false;
  for (const auto& ep : rep.endpoints) {
    if (ep.kind == endpoint_kind::discord_webhook
        || ep.kind == endpoint_kind::telegram_bot_api
        || ep.kind == endpoint_kind::slack_webhook
        || ep.kind == endpoint_kind::teams_webhook
        || ep.kind == endpoint_kind::relay_or_tunnel
        || ep.kind == endpoint_kind::suspicious_ip_or_panel) {
      has_webhook_endpoint = true;
      break;
    }
  }

  rep.has_exfiltration = has_net_api || has_webhook_endpoint;

  if (has_webhook_endpoint && rep.has_dialog_hook) {
    rep.suspicious = true;
    rep.reason = "dialog hook + webhook/C2 endpoint";
  } else if (has_webhook_endpoint) {
    rep.suspicious = true;
    rep.reason = "embedded webhook/Telegram/C2 endpoint";
  } else if (rep.has_dialog_hook && rep.has_exfiltration) {
    rep.suspicious = true;
    rep.reason = "dialog hook + network/obfuscation API";
  } else if (rep.is_bytecode && rep.has_dialog_hook) {
    rep.suspicious = true;
    rep.reason = "compiled LuaJIT bytecode with dialog symbol";
  }

  return rep;
}
