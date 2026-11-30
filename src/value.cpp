// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "xacml.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cwchar>
#include <cwctype>
#include <locale.h>
#include <wctype.h>
#if defined(__APPLE__)
#include <xlocale.h>
#endif

namespace iya::pep::engine {
namespace {

const char *XS = "http://www.w3.org/2001/XMLSchema#";
const char *LEGACY =
    "http://www.w3.org/TR/2002/WD-xquery-operators-20020816#";
constexpr int64_t MAX_YEAR = 999999999;

bool AllDigits(const std::string &text) {
  if (text.empty()) return false;
  for (unsigned char c : text) {
    if (c < '0' || c > '9') return false;
  }
  return true;
}

void AppendUtf8(std::string &out, uint32_t cp) {
  if (cp <= 0x7F) {
    out.push_back(static_cast<char>(cp));
  } else if (cp <= 0x7FF) {
    out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else if (cp <= 0xFFFF) {
    out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else {
    out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  }
}

uint32_t DecodeUtf8(const std::string &s, size_t &i) {
  unsigned char c = static_cast<unsigned char>(s[i]);
  if (c < 0x80) {
    i++;
    return c;
  }
  if ((c & 0xE0) == 0xC0 && i + 1 < s.size()) {
    uint32_t cp = ((c & 0x1F) << 6) | (static_cast<unsigned char>(s[i + 1]) & 0x3F);
    i += 2;
    return cp;
  }
  if ((c & 0xF0) == 0xE0 && i + 2 < s.size()) {
    uint32_t cp = ((c & 0x0F) << 12) | ((static_cast<unsigned char>(s[i + 1]) & 0x3F) << 6) |
                  (static_cast<unsigned char>(s[i + 2]) & 0x3F);
    i += 3;
    return cp;
  }
  if ((c & 0xF8) == 0xF0 && i + 3 < s.size()) {
    uint32_t cp = ((c & 0x07) << 18) | ((static_cast<unsigned char>(s[i + 1]) & 0x3F) << 12) |
                  ((static_cast<unsigned char>(s[i + 2]) & 0x3F) << 6) |
                  (static_cast<unsigned char>(s[i + 3]) & 0x3F);
    i += 4;
    return cp;
  }
  i++;
  return c;
}

bool IsWhite(uint32_t cp) {
  if (cp == 0x09 || cp == 0x0A || cp == 0x0B || cp == 0x0C || cp == 0x0D || cp == 0x20 ||
      cp == 0x85 || cp == 0xA0 || cp == 0x1680 || cp == 0x2028 || cp == 0x2029 || cp == 0x202F ||
      cp == 0x205F || cp == 0x3000) {
    return true;
  }
  return cp >= 0x2000 && cp <= 0x200A;
}

std::string Trim(const std::string &in) {
  std::vector<uint32_t> cps;
  for (size_t i = 0; i < in.size();) cps.push_back(DecodeUtf8(in, i));
  size_t a = 0;
  size_t b = cps.size();
  while (a < b && IsWhite(cps[a])) a++;
  while (b > a && IsWhite(cps[b - 1])) b--;
  std::string out;
  for (size_t i = a; i < b; i++) AppendUtf8(out, cps[i]);
  return out;
}

// A UTF-8 C locale of the library's own, made once (a function-local static is
// initialised once, safely, by C++11) and passed to towlower_l. The host's
// global locale is never read or changed: calling setlocale from a library
// changes it for the whole application and races with every other thread.
locale_t Utf8Ctype() {
  static const locale_t made = [] {
    locale_t made_here = newlocale(LC_CTYPE_MASK, "C.UTF-8", static_cast<locale_t>(0));
    if (made_here == static_cast<locale_t>(0)) made_here = newlocale(LC_CTYPE_MASK, "en_US.UTF-8", static_cast<locale_t>(0));
    return made_here;
  }();
  return made;
}

std::string ToLower(const std::string &in) {
  locale_t ctype = Utf8Ctype();
  std::string out;
  for (size_t i = 0; i < in.size();) {
    uint32_t cp = DecodeUtf8(in, i);
    uint32_t lower = cp;
    if (ctype != static_cast<locale_t>(0)) {
      lower = static_cast<uint32_t>(towlower_l(static_cast<wint_t>(cp), ctype));
    } else if (cp >= 'A' && cp <= 'Z') {
      lower = cp - 'A' + 'a';  // no UTF-8 locale on this system: ASCII only
    }
    AppendUtf8(out, lower);
  }
  return out;
}

std::string ToUpperAscii(const std::string &in) {
  std::string out = in;
  for (char &c : out) {
    if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
  }
  return out;
}

int64_t DivEuclid(int64_t a, int64_t b) {
  int64_t q = a / b;
  int64_t r = a % b;
  if (r < 0) q -= (b > 0 ? 1 : -1);
  return q;
}

int64_t RemEuclid(int64_t a, int64_t b) {
  int64_t r = a % b;
  if (r < 0) r += (b < 0 ? -b : b);
  return r;
}

std::optional<__int128> ParseInteger(const std::string &text) {
  if (text.empty()) return std::nullopt;
  size_t i = 0;
  bool neg = false;
  if (text[0] == '+' || text[0] == '-') {
    neg = text[0] == '-';
    i = 1;
  }
  if (i >= text.size() || !AllDigits(text.substr(i))) return std::nullopt;
  unsigned __int128 mag = 0;
  const unsigned __int128 limit = (static_cast<unsigned __int128>(1) << 127);
  for (; i < text.size(); i++) {
    unsigned digit = static_cast<unsigned>(text[i] - '0');
    if (mag > (limit / 10)) return std::nullopt;
    mag = mag * 10 + digit;
    if (!neg && mag >= limit) return std::nullopt;
    if (neg && mag > limit) return std::nullopt;
  }
  if (neg) {
    if (mag == limit) return static_cast<__int128>(limit);
    return -static_cast<__int128>(mag);
  }
  return static_cast<__int128>(mag);
}

std::optional<double> ParseDouble(const std::string &text) {
  if (text == "INF" || text == "+INF") return INFINITY;
  if (text == "-INF") return -INFINITY;
  if (text == "NaN") return NAN;
  size_t i = 0;
  if (!text.empty() && (text[0] == '+' || text[0] == '-')) i = 1;
  std::string body = text.substr(i);
  auto epos = body.find_first_of("eE");
  std::string mantissa = epos == std::string::npos ? body : body.substr(0, epos);
  std::optional<std::string> exponent;
  if (epos != std::string::npos) exponent = body.substr(epos + 1);
  bool mantissa_ok = false;
  auto dot = mantissa.find('.');
  if (dot == std::string::npos) {
    mantissa_ok = AllDigits(mantissa);
  } else {
    std::string whole = mantissa.substr(0, dot);
    std::string fraction = mantissa.substr(dot + 1);
    mantissa_ok = (AllDigits(whole) && (fraction.empty() || AllDigits(fraction))) ||
                  (whole.empty() && AllDigits(fraction));
  }
  bool exponent_ok = true;
  if (exponent) {
    std::string e = *exponent;
    if (!e.empty() && (e[0] == '+' || e[0] == '-')) e = e.substr(1);
    exponent_ok = AllDigits(e);
  }
  if (!mantissa_ok || !exponent_ok) return std::nullopt;
  char *end = nullptr;
  double v = std::strtod(text.c_str(), &end);
  if (end != text.c_str() + text.size()) return std::nullopt;
  return v;
}

std::optional<std::pair<int64_t, std::string>> DigitsN(const std::string &text, size_t n) {
  if (text.size() < n) return std::nullopt;
  std::string head = text.substr(0, n);
  if (!AllDigits(head)) return std::nullopt;
  return std::make_pair(std::stoll(head), text.substr(n));
}

std::optional<std::optional<int32_t>> ParseTimezone(const std::string &text) {
  if (text.empty()) return std::optional<int32_t>{};
  if (text == "Z") return std::optional<int32_t>{0};
  if (text[0] != '+' && text[0] != '-') return std::nullopt;
  int sign = text[0] == '+' ? 1 : -1;
  auto hours = DigitsN(text.substr(1), 2);
  if (!hours || hours->second.empty() || hours->second[0] != ':') return std::nullopt;
  auto minutes = DigitsN(hours->second.substr(1), 2);
  if (!minutes || !minutes->second.empty()) return std::nullopt;
  return std::optional<int32_t>{sign * static_cast<int32_t>(hours->first * 60 + minutes->first)};
}

std::optional<std::tuple<int64_t, int64_t, int64_t, std::string>> ParseDatePart(const std::string &text) {
  bool negative = false;
  std::string rest = text;
  if (!rest.empty() && rest[0] == '-') {
    negative = true;
    rest = rest.substr(1);
  }
  size_t year_len = 0;
  while (year_len < rest.size() && rest[year_len] >= '0' && rest[year_len] <= '9') year_len++;
  if (year_len < 4) return std::nullopt;
  int64_t year = 0;
  try {
    year = std::stoll(rest.substr(0, year_len));
  } catch (...) {
    return std::nullopt;
  }
  if (year > MAX_YEAR) return std::nullopt;
  rest = rest.substr(year_len);
  if (rest.empty() || rest[0] != '-') return std::nullopt;
  auto month = DigitsN(rest.substr(1), 2);
  if (!month || month->second.empty() || month->second[0] != '-') return std::nullopt;
  auto day = DigitsN(month->second.substr(1), 2);
  if (!day) return std::nullopt;
  return std::make_tuple(negative ? -year : year, month->first, day->first, day->second);
}

std::optional<std::tuple<int64_t, int64_t, double, std::string>> ParseTimePart(const std::string &text) {
  auto hour = DigitsN(text, 2);
  if (!hour || hour->second.empty() || hour->second[0] != ':') return std::nullopt;
  auto minute = DigitsN(hour->second.substr(1), 2);
  if (!minute || minute->second.empty() || minute->second[0] != ':') return std::nullopt;
  std::string rest = minute->second.substr(1);
  if (rest.size() < 2 || !AllDigits(rest.substr(0, 2))) return std::nullopt;
  size_t end = 2;
  if (rest.size() > 2 && rest[2] == '.') {
    size_t fraction = 0;
    size_t k = 3;
    while (k < rest.size() && rest[k] >= '0' && rest[k] <= '9') {
      fraction++;
      k++;
    }
    if (fraction == 0) return std::nullopt;
    end = 3 + fraction;
  }
  double second = 0;
  try {
    second = std::stod(rest.substr(0, end));
  } catch (...) {
    return std::nullopt;
  }
  return std::make_tuple(hour->first, minute->first, second, rest.substr(end));
}

std::optional<Temporal> ParseTemporal(const std::string &text, Shape shape) {
  int64_t year = 1970, month = 1, day = 1, hour = 0, minute = 0;
  double second = 0;
  std::string rest;
  if (shape == Shape::Date) {
    auto p = ParseDatePart(text);
    if (!p) return std::nullopt;
    year = std::get<0>(*p);
    month = std::get<1>(*p);
    day = std::get<2>(*p);
    rest = std::get<3>(*p);
  } else if (shape == Shape::Time) {
    auto p = ParseTimePart(text);
    if (!p) return std::nullopt;
    hour = std::get<0>(*p);
    minute = std::get<1>(*p);
    second = std::get<2>(*p);
    rest = std::get<3>(*p);
  } else {
    auto p = ParseDatePart(text);
    if (!p) return std::nullopt;
    year = std::get<0>(*p);
    month = std::get<1>(*p);
    day = std::get<2>(*p);
    rest = std::get<3>(*p);
    if (rest.empty() || rest[0] != 'T') return std::nullopt;
    auto t = ParseTimePart(rest.substr(1));
    if (!t) return std::nullopt;
    hour = std::get<0>(*t);
    minute = std::get<1>(*t);
    second = std::get<2>(*t);
    rest = std::get<3>(*t);
  }
  auto tz = ParseTimezone(rest);
  if (!tz) return std::nullopt;
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 24 || minute > 59 || second >= 61.0) {
    return std::nullopt;
  }
  Temporal t;
  t.shape = shape;
  t.year = year;
  t.month = static_cast<uint8_t>(month);
  t.day = static_cast<uint8_t>(day);
  t.hour = static_cast<uint8_t>(hour);
  t.minute = static_cast<uint8_t>(minute);
  t.second = second;
  t.tz = *tz;
  return t;
}

std::optional<int64_t> ParseYearMonth(const std::string &text) {
  bool negative = false;
  std::string rest = text;
  if (!rest.empty() && rest[0] == '-') {
    negative = true;
    rest = rest.substr(1);
  }
  if (rest.empty() || rest[0] != 'P') return std::nullopt;
  rest = rest.substr(1);
  int64_t months = 0;
  bool any = false;
  for (auto [unit, scale] : {std::pair<char, int64_t>{'Y', 12}, {'M', 1}}) {
    size_t n = 0;
    while (n < rest.size() && rest[n] >= '0' && rest[n] <= '9') n++;
    if (n > 0 && n < rest.size() && rest[n] == unit) {
      int64_t value = 0;
      try {
        value = std::stoll(rest.substr(0, n));
      } catch (...) {
        return std::nullopt;
      }
      if (value > INT64_MAX / scale) return std::nullopt;
      int64_t add = value * scale;
      if (months > INT64_MAX - add) return std::nullopt;
      months += add;
      rest = rest.substr(n + 1);
      any = true;
    }
  }
  if (!any || !rest.empty()) return std::nullopt;
  return negative ? -months : months;
}

std::optional<double> ParseDayTime(const std::string &text) {
  bool negative = false;
  std::string rest = text;
  if (!rest.empty() && rest[0] == '-') {
    negative = true;
    rest = rest.substr(1);
  }
  if (rest.empty() || rest[0] != 'P') return std::nullopt;
  rest = rest.substr(1);
  double seconds = 0;
  bool any = false;
  auto take = [&](char unit, double scale, bool fraction) -> bool {
    size_t n = 0;
    while (n < rest.size() && rest[n] >= '0' && rest[n] <= '9') n++;
    if (n == 0) return true;
    size_t end = n;
    if (fraction && n < rest.size() && rest[n] == '.') {
      size_t f = 0;
      size_t k = n + 1;
      while (k < rest.size() && rest[k] >= '0' && rest[k] <= '9') {
        f++;
        k++;
      }
      if (f == 0) return true;
      end = n + 1 + f;
    }
    if (end >= rest.size() || rest[end] != unit) return true;
    double value = 0;
    try {
      value = fraction ? std::stod(rest.substr(0, end)) : static_cast<double>(std::stoll(rest.substr(0, end)));
    } catch (...) {
      return false;
    }
    seconds += value * scale;
    any = true;
    rest = rest.substr(end + 1);
    return true;
  };
  if (!take('D', 86400.0, false)) return std::nullopt;
  if (!rest.empty() && rest[0] == 'T') {
    rest = rest.substr(1);
    if (rest.empty()) return std::nullopt;
    if (!take('H', 3600.0, false) || !take('M', 60.0, false) || !take('S', 1.0, true)) return std::nullopt;
  }
  if (!any || !rest.empty()) return std::nullopt;
  return negative ? -seconds : seconds;
}

std::optional<std::vector<uint8_t>> ParseHex(const std::string &text) {
  if (text.size() % 2 != 0) return std::nullopt;
  auto digit = [](unsigned char b) -> int {
    if (b >= '0' && b <= '9') return b - '0';
    if (b >= 'a' && b <= 'f') return b - 'a' + 10;
    if (b >= 'A' && b <= 'F') return b - 'A' + 10;
    return -1;
  };
  std::vector<uint8_t> out;
  for (size_t i = 0; i < text.size(); i += 2) {
    int hi = digit(static_cast<unsigned char>(text[i]));
    int lo = digit(static_cast<unsigned char>(text[i + 1]));
    if (hi < 0 || lo < 0) return std::nullopt;
    out.push_back(static_cast<uint8_t>((hi << 4) | lo));
  }
  return out;
}

std::optional<std::vector<uint8_t>> ParseBase64(const std::string &lexical) {
  std::string text;
  for (size_t i = 0; i < lexical.size();) {
    size_t before = i;
    uint32_t cp = DecodeUtf8(lexical, i);
    if (!IsWhite(cp)) text.append(lexical, before, i - before);
  }
  if (text.size() % 4 != 0) return std::nullopt;
  size_t body_len = 0;
  bool any = false;
  for (size_t i = 0; i < text.size(); i++) {
    if (text[i] != '=') {
      body_len = i + 1;
      any = true;
    }
  }
  if (!any) body_len = 0;
  if (text.size() - body_len > 2) return std::nullopt;
  auto sextet = [](unsigned char b) -> int {
    if (b >= 'A' && b <= 'Z') return b - 'A';
    if (b >= 'a' && b <= 'z') return b - 'a' + 26;
    if (b >= '0' && b <= '9') return b - '0' + 52;
    if (b == '+') return 62;
    if (b == '/') return 63;
    return -1;
  };
  std::vector<uint8_t> out;
  uint32_t buffer = 0;
  uint32_t bits = 0;
  for (size_t i = 0; i < body_len; i++) {
    int s = sextet(static_cast<unsigned char>(text[i]));
    if (s < 0) return std::nullopt;
    buffer = (buffer << 6) | static_cast<uint32_t>(s);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<uint8_t>(buffer >> bits));
      buffer &= (1u << bits) - 1;
    }
  }
  return out;
}

bool HasSpaceOrAt(const std::string &text) {
  for (size_t i = 0; i < text.size();) {
    uint32_t cp = DecodeUtf8(text, i);
    if (IsWhite(cp) || cp == '@') return true;
  }
  return false;
}

std::optional<Value> ParseRfc822(const std::string &text) {
  auto at = text.rfind('@');
  if (at == std::string::npos || at == 0 || at + 1 == text.size()) return std::nullopt;
  std::string local = text.substr(0, at);
  std::string domain = text.substr(at + 1);
  if (HasSpaceOrAt(local) || HasSpaceOrAt(domain)) return std::nullopt;
  Value v;
  v.kind = VKind::Rfc822;
  v.s = local;
  v.s2 = ToLower(domain);
  return v;
}

std::optional<std::vector<Rdn>> ParseX500(const std::string &text) {
  if (text.empty()) return std::nullopt;
  std::vector<std::string> parts;
  std::string current;
  bool escaped = false;
  bool quoted = false;
  for (char c : text) {
    if (escaped) {
      escaped = false;
    } else if (c == '\\') {
      escaped = true;
    } else if (c == '"') {
      quoted = !quoted;
    } else if (c == ',' && !quoted) {
      parts.push_back(std::move(current));
      current.clear();
      continue;
    }
    current.push_back(c);
  }
  parts.push_back(std::move(current));
  std::vector<Rdn> rdns;
  for (const std::string &part : parts) {
    std::string piece = Trim(part);
    auto equals = piece.find('=');
    if (equals == std::string::npos || equals == 0) return std::nullopt;
    Rdn rdn;
    rdn.attribute = ToLower(Trim(piece.substr(0, equals)));
    rdn.value = Trim(piece.substr(equals + 1));
    rdns.push_back(std::move(rdn));
  }
  return rdns;
}

std::optional<int64_t> JsParseInt(const std::string &raw) {
  std::string text = raw;
  size_t i = 0;
  while (i < text.size() && (text[i] == ' ' || text[i] == '\t' || text[i] == '\n' || text[i] == '\r')) i++;
  text = text.substr(i);
  int sign = 1;
  if (!text.empty() && text[0] == '-') {
    sign = -1;
    text = text.substr(1);
  } else if (!text.empty() && text[0] == '+') {
    text = text.substr(1);
  }
  size_t n = 0;
  while (n < text.size() && text[n] >= '0' && text[n] <= '9') n++;
  if (n == 0) return std::nullopt;
  try {
    return sign * std::stoll(text.substr(0, n));
  } catch (...) {
    return std::nullopt;
  }
}

std::optional<Ports> ParsePorts(const std::string &text) {
  Ports ports;
  if (text.empty()) return ports;
  auto dash = text.find('-');
  if (dash == std::string::npos) {
    auto single = JsParseInt(text);
    if (!single) return std::nullopt;
    ports.low = single;
    ports.high = single;
    return ports;
  }
  auto end = [&](const std::string &part) -> std::optional<int64_t> {
    if (part.empty()) return std::nullopt;
    return JsParseInt(part);
  };
  std::string left = text.substr(0, dash);
  std::string right = text.substr(dash + 1);
  if (!left.empty()) {
    auto v = end(left);
    if (!v) return std::nullopt;
    ports.low = v;
  }
  if (!right.empty()) {
    auto v = end(right);
    if (!v) return std::nullopt;
    ports.high = v;
  }
  return ports;
}

std::optional<Value> ParseDns(const std::string &text) {
  auto colon = text.find(':');
  std::string host = colon == std::string::npos ? text : text.substr(0, colon);
  std::string ports = colon == std::string::npos ? "" : text.substr(colon + 1);
  if (host.empty()) return std::nullopt;
  for (size_t i = 0; i < host.size();) {
    if (IsWhite(DecodeUtf8(host, i))) return std::nullopt;
  }
  auto parsed = ParsePorts(ports);
  if (!parsed) return std::nullopt;
  Value v;
  v.kind = VKind::Dns;
  v.s = ToLower(host);
  v.ports = *parsed;
  return v;
}

std::optional<Value> ParseIp(const std::string &text) {
  if (text.empty()) return std::nullopt;
  std::string address;
  std::string rest;
  if (text[0] == '[') {
    auto close = text.find(']');
    if (close == std::string::npos) return std::nullopt;
    address = text.substr(1, close - 1);
    rest = text.substr(close + 1);
  } else {
    auto colon = text.find(':');
    if (colon == std::string::npos) {
      address = text;
    } else {
      address = text.substr(0, colon);
      rest = text.substr(colon);
    }
  }
  std::optional<std::string> mask;
  auto slash = address.find('/');
  if (slash != std::string::npos) {
    mask = address.substr(slash + 1);
    address = address.substr(0, slash);
  }
  std::string port_text = rest;
  if (!port_text.empty() && port_text[0] == ':') port_text = port_text.substr(1);
  auto ports = ParsePorts(port_text);
  if (!ports) return std::nullopt;
  Value v;
  v.kind = VKind::Ip;
  v.ip.address = ToLower(address);
  v.ip.mask = mask;
  v.ip.ports = *ports;
  return v;
}

std::string EncodeBase64(const std::vector<uint8_t> &bytes) {
  static const char *alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  for (size_t i = 0; i < bytes.size(); i += 3) {
    size_t n = std::min<size_t>(3, bytes.size() - i);
    uint32_t acc = 0;
    for (size_t j = 0; j < n; j++) acc |= static_cast<uint32_t>(bytes[i + j]) << (16 - 8 * j);
    for (size_t j = 0; j < 4; j++) {
      if (j <= n) out.push_back(alphabet[(acc >> (18 - 6 * j)) & 63]);
      else out.push_back('=');
    }
  }
  return out;
}

std::string WriteHostPorts(const std::string &host, const Ports &ports) {
  if (!ports.low && !ports.high) return host;
  auto show = [](std::optional<int64_t> p) { return p ? std::to_string(*p) : std::string(); };
  if (ports.low == ports.high) return host + ":" + show(ports.low);
  return host + ":" + show(ports.low) + "-" + show(ports.high);
}

std::string WriteTemporal(const Temporal &t) {
  std::string year;
  if (std::llabs(t.year) < 1000 && t.year >= 0) {
    char buf[8];
    std::snprintf(buf, sizeof(buf), "%04lld", static_cast<long long>(t.year));
    year = buf;
  } else if (t.year < 0 && t.year > -100) {
    std::string raw = std::to_string(t.year);
    if (raw.size() < 4) year = std::string(4 - raw.size(), '0') + raw;
    else year = raw;
  } else {
    year = std::to_string(t.year);
  }
  std::string seconds = (t.second < 10.0 ? "0" : "") + JsNumber(t.second);
  char date[64];
  std::snprintf(date, sizeof(date), "%s-%02d-%02d", year.c_str(), t.month, t.day);
  char timeb[64];
  std::snprintf(timeb, sizeof(timeb), "%02d:%02d:%s", t.hour, t.minute, seconds.c_str());
  std::string body;
  if (t.shape == Shape::Date) body = date;
  else if (t.shape == Shape::Time) body = timeb;
  else body = std::string(date) + "T" + timeb;
  if (!t.tz) return body;
  if (*t.tz == 0) return body + "Z";
  int m = *t.tz;
  char zone[16];
  std::snprintf(zone, sizeof(zone), "%c%02d:%02d", m < 0 ? '-' : '+', std::abs(m) / 60, std::abs(m) % 60);
  return body + zone;
}

std::string WriteDayTime(double total) {
  std::string sign = total < 0.0 ? "-" : "";
  double rest = std::fabs(total);
  double days = std::floor(rest / 86400.0);
  rest -= days * 86400.0;
  double hours = std::floor(rest / 3600.0);
  rest -= hours * 3600.0;
  double minutes = std::floor(rest / 60.0);
  rest -= minutes * 60.0;
  return sign + "P" + JsNumber(days) + "DT" + JsNumber(hours) + "H" + JsNumber(minutes) + "M" +
         JsNumber(rest) + "S";
}

std::string WriteDouble(double v) {
  if (v == INFINITY) return "INF";
  if (v == -INFINITY) return "-INF";
  if (std::isnan(v)) return "NaN";
  if (std::floor(v) == v && std::fabs(v) < 1e21) {
    if (v == 0.0) return "0.0";
    char buf[128];
    std::snprintf(buf, sizeof(buf), "%.1f", v);
    return buf;
  }
  return JsNumber(v);
}

double Instant(const Temporal &t, int32_t assumed) {
  double seconds = 0;
  if (t.shape != Shape::Time) {
    seconds += static_cast<double>(DaysFromCivil(t.year, t.month, t.day) * 86400);
  }
  seconds += static_cast<double>(t.hour) * 3600.0 + static_cast<double>(t.minute) * 60.0 + t.second;
  seconds -= static_cast<double>(t.tz.value_or(assumed)) * 60.0;
  return seconds;
}

std::optional<int> CompareTemporal(const Temporal &a, const Temporal &b) {
  auto order = [](double x, double y) -> std::optional<int> {
    if (std::isnan(x) || std::isnan(y)) return std::nullopt;
    if (x < y) return -1;
    if (x > y) return 1;
    return 0;
  };
  if (a.tz.has_value() == b.tz.has_value()) return order(Instant(a, 0), Instant(b, 0));
  auto east = order(Instant(a, 14 * 60), Instant(b, 14 * 60));
  auto west = order(Instant(a, -14 * 60), Instant(b, -14 * 60));
  if (!east || !west || *east != *west) return std::nullopt;
  return east;
}

int64_t DaysInMonth(int64_t year, int64_t month) {
  static const int64_t lengths[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
  bool leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
  if (month == 2 && leap) return 29;
  int64_t index = month - 1;
  if (index < 0) index = 0;
  if (index > 11) index = 11;
  return lengths[index];
}

std::vector<uint16_t> Utf16(const std::string &s) {
  std::vector<uint16_t> out;
  for (size_t i = 0; i < s.size();) {
    uint32_t cp = DecodeUtf8(s, i);
    if (cp <= 0xFFFF) {
      out.push_back(static_cast<uint16_t>(cp));
    } else {
      cp -= 0x10000;
      out.push_back(static_cast<uint16_t>(0xD800 + (cp >> 10)));
      out.push_back(static_cast<uint16_t>(0xDC00 + (cp & 0x3FF)));
    }
  }
  return out;
}

const Type FAMILY[16] = {
    Type::String, Type::Boolean, Type::Integer, Type::Double, Type::Time, Type::Date, Type::DateTime,
    Type::DayTimeDuration, Type::YearMonthDuration, Type::AnyUri, Type::HexBinary, Type::Base64Binary,
    Type::Rfc822Name, Type::X500Name, Type::DnsName, Type::IpAddress};

}  // namespace

const std::string *Value::Text() const {
  if (kind == VKind::String || kind == VKind::AnyUri) return &s;
  return nullptr;
}

Bag Bag::Empty(Type ty) { return Bag{ty, {}}; }

Bag Bag::One(Type ty, Value v) {
  Bag b;
  b.ty = ty;
  b.values.push_back(std::move(v));
  return b;
}

Bag Bag::Boolean(bool b) {
  Value v;
  v.kind = VKind::Boolean;
  v.b = b;
  return One(Type::Boolean, std::move(v));
}

Bag Bag::From(Type ty, std::vector<Value> values) {
  Bag b;
  b.ty = ty;
  b.values = std::move(values);
  return b;
}

const char *StatusUri(Status s) {
  switch (s) {
    case Status::MissingAttribute:
      return "urn:oasis:names:tc:xacml:1.0:status:missing-attribute";
    case Status::SyntaxError:
      return "urn:oasis:names:tc:xacml:1.0:status:syntax-error";
    case Status::ProcessingError:
      return "urn:oasis:names:tc:xacml:1.0:status:processing-error";
  }
  return "urn:oasis:names:tc:xacml:1.0:status:processing-error";
}

Type TypeFromUri(const std::string &uri) {
  if (uri.compare(0, std::char_traits<char>::length(XS), XS) == 0) {
    std::string name = uri.substr(std::char_traits<char>::length(XS));
    if (name == "string") return Type::String;
    if (name == "boolean") return Type::Boolean;
    if (name == "integer") return Type::Integer;
    if (name == "double") return Type::Double;
    if (name == "time") return Type::Time;
    if (name == "date") return Type::Date;
    if (name == "dateTime") return Type::DateTime;
    if (name == "dayTimeDuration") return Type::DayTimeDuration;
    if (name == "yearMonthDuration") return Type::YearMonthDuration;
    if (name == "anyURI") return Type::AnyUri;
    if (name == "hexBinary") return Type::HexBinary;
    if (name == "base64Binary") return Type::Base64Binary;
    return Type::Other;
  }
  if (uri == "urn:oasis:names:tc:xacml:1.0:data-type:rfc822Name") return Type::Rfc822Name;
  if (uri == "urn:oasis:names:tc:xacml:1.0:data-type:x500Name") return Type::X500Name;
  if (uri == "urn:oasis:names:tc:xacml:2.0:data-type:dnsName") return Type::DnsName;
  if (uri == "urn:oasis:names:tc:xacml:2.0:data-type:ipAddress") return Type::IpAddress;
  if (uri == "urn:oasis:names:tc:xacml:3.0:data-type:xpathExpression") return Type::XPathExpression;
  const size_t legacy_len = std::char_traits<char>::length(LEGACY);
  if (uri.compare(0, legacy_len, LEGACY) == 0) {
    std::string name = uri.substr(legacy_len);
    if (name == "dayTimeDuration") return Type::DayTimeDuration;
    if (name == "yearMonthDuration") return Type::YearMonthDuration;
  }
  return Type::Other;
}

const char *TypeUri(Type t) {
  switch (t) {
    case Type::String: return "http://www.w3.org/2001/XMLSchema#string";
    case Type::Boolean: return "http://www.w3.org/2001/XMLSchema#boolean";
    case Type::Integer: return "http://www.w3.org/2001/XMLSchema#integer";
    case Type::Double: return "http://www.w3.org/2001/XMLSchema#double";
    case Type::Time: return "http://www.w3.org/2001/XMLSchema#time";
    case Type::Date: return "http://www.w3.org/2001/XMLSchema#date";
    case Type::DateTime: return "http://www.w3.org/2001/XMLSchema#dateTime";
    case Type::DayTimeDuration: return "http://www.w3.org/2001/XMLSchema#dayTimeDuration";
    case Type::YearMonthDuration: return "http://www.w3.org/2001/XMLSchema#yearMonthDuration";
    case Type::AnyUri: return "http://www.w3.org/2001/XMLSchema#anyURI";
    case Type::HexBinary: return "http://www.w3.org/2001/XMLSchema#hexBinary";
    case Type::Base64Binary: return "http://www.w3.org/2001/XMLSchema#base64Binary";
    case Type::Rfc822Name: return "urn:oasis:names:tc:xacml:1.0:data-type:rfc822Name";
    case Type::X500Name: return "urn:oasis:names:tc:xacml:1.0:data-type:x500Name";
    case Type::DnsName: return "urn:oasis:names:tc:xacml:2.0:data-type:dnsName";
    case Type::IpAddress: return "urn:oasis:names:tc:xacml:2.0:data-type:ipAddress";
    case Type::XPathExpression: return "urn:oasis:names:tc:xacml:3.0:data-type:xpathExpression";
    case Type::Other: return nullptr;
  }
  return nullptr;
}

const char *TypeName(Type t) {
  switch (t) {
    case Type::String: return "string";
    case Type::Boolean: return "boolean";
    case Type::Integer: return "integer";
    case Type::Double: return "double";
    case Type::Time: return "time";
    case Type::Date: return "date";
    case Type::DateTime: return "dateTime";
    case Type::DayTimeDuration: return "dayTimeDuration";
    case Type::YearMonthDuration: return "yearMonthDuration";
    case Type::AnyUri: return "anyURI";
    case Type::HexBinary: return "hexBinary";
    case Type::Base64Binary: return "base64Binary";
    case Type::Rfc822Name: return "rfc822Name";
    case Type::X500Name: return "x500Name";
    case Type::DnsName: return "dnsName";
    case Type::IpAddress: return "ipAddress";
    case Type::XPathExpression: return "xpathExpression";
    case Type::Other: return "";
  }
  return "";
}

bool TypeOrdered(Type t) {
  switch (t) {
    case Type::String:
    case Type::Integer:
    case Type::Double:
    case Type::Time:
    case Type::Date:
    case Type::DateTime:
    case Type::DayTimeDuration:
    case Type::YearMonthDuration:
      return true;
    default:
      return false;
  }
}

const char *CanonicalUri(const std::string &uri) {
  Type t = TypeFromUri(uri);
  if (t == Type::DayTimeDuration || t == Type::YearMonthDuration) {
    const char *canon = TypeUri(t);
    return canon ? canon : uri.c_str();
  }
  return uri.c_str();
}

std::string I128ToString(__int128 v) {
  if (v == 0) return "0";
  bool neg = v < 0;
  unsigned __int128 u;
  if (neg) {
    if (v == static_cast<__int128>(static_cast<unsigned __int128>(1) << 127)) {
      u = static_cast<unsigned __int128>(1) << 127;
    } else {
      u = static_cast<unsigned __int128>(-v);
    }
  } else {
    u = static_cast<unsigned __int128>(v);
  }
  std::string s;
  while (u) {
    s.push_back(static_cast<char>('0' + static_cast<int>(u % 10)));
    u /= 10;
  }
  if (neg) s.push_back('-');
  std::reverse(s.begin(), s.end());
  return s;
}

std::optional<Value> ParseValue(Type ty, const std::string &lexical) {
  std::string text = Trim(lexical);
  Value v;
  switch (ty) {
    case Type::String:
      v.kind = VKind::String;
      v.s = lexical;
      return v;
    case Type::Boolean:
      v.kind = VKind::Boolean;
      if (text == "true" || text == "1") {
        v.b = true;
        return v;
      }
      if (text == "false" || text == "0") {
        v.b = false;
        return v;
      }
      return std::nullopt;
    case Type::Integer: {
      auto n = ParseInteger(text);
      if (!n) return std::nullopt;
      v.kind = VKind::Integer;
      v.i = *n;
      return v;
    }
    case Type::Double: {
      auto n = ParseDouble(text);
      if (!n) return std::nullopt;
      v.kind = VKind::Double;
      v.d = *n;
      return v;
    }
    case Type::Date:
    case Type::Time:
    case Type::DateTime: {
      Shape shape = ty == Type::Date ? Shape::Date : ty == Type::Time ? Shape::Time : Shape::DateTime;
      auto t = ParseTemporal(text, shape);
      if (!t) return std::nullopt;
      v.kind = VKind::Temporal;
      v.temporal = *t;
      return v;
    }
    case Type::YearMonthDuration: {
      auto n = ParseYearMonth(text);
      if (!n) return std::nullopt;
      v.kind = VKind::YearMonth;
      v.months = *n;
      return v;
    }
    case Type::DayTimeDuration: {
      auto n = ParseDayTime(text);
      if (!n) return std::nullopt;
      v.kind = VKind::DayTime;
      v.d = *n;
      return v;
    }
    case Type::AnyUri:
      v.kind = VKind::AnyUri;
      v.s = text;
      return v;
    case Type::HexBinary: {
      auto n = ParseHex(text);
      if (!n) return std::nullopt;
      v.kind = VKind::Hex;
      v.bytes = std::move(*n);
      return v;
    }
    case Type::Base64Binary: {
      auto n = ParseBase64(lexical);
      if (!n) return std::nullopt;
      v.kind = VKind::Base64;
      v.bytes = std::move(*n);
      return v;
    }
    case Type::Rfc822Name:
      return ParseRfc822(text);
    case Type::X500Name: {
      auto n = ParseX500(text);
      if (!n) return std::nullopt;
      v.kind = VKind::X500;
      v.rdns = std::move(*n);
      return v;
    }
    case Type::DnsName:
      return ParseDns(text);
    case Type::IpAddress:
      return ParseIp(text);
    case Type::XPathExpression:
      v.kind = VKind::XPath;
      v.s = text;
      return v;
    case Type::Other:
      return std::nullopt;
  }
  return std::nullopt;
}

std::optional<std::string> WriteValue(Type ty, const Value &value) {
  if ((ty == Type::String || ty == Type::AnyUri) && value.Text()) return *value.Text();
  if (ty == Type::Boolean && value.kind == VKind::Boolean) return value.b ? "true" : "false";
  if (ty == Type::Integer && value.kind == VKind::Integer) return I128ToString(value.i);
  if (ty == Type::Double && value.kind == VKind::Double) return WriteDouble(value.d);
  if ((ty == Type::Date || ty == Type::Time || ty == Type::DateTime) && value.kind == VKind::Temporal) {
    return WriteTemporal(value.temporal);
  }
  if (ty == Type::YearMonthDuration && value.kind == VKind::YearMonth) {
    std::string sign = value.months < 0 ? "-" : "";
    uint64_t m = value.months < 0 ? static_cast<uint64_t>(-value.months) : static_cast<uint64_t>(value.months);
    return sign + "P" + std::to_string(m / 12) + "Y" + std::to_string(m % 12) + "M";
  }
  if (ty == Type::DayTimeDuration && value.kind == VKind::DayTime) return WriteDayTime(value.d);
  if (ty == Type::HexBinary && value.kind == VKind::Hex) {
    std::string out;
    char buf[3];
    for (uint8_t b : value.bytes) {
      std::snprintf(buf, sizeof(buf), "%02X", b);
      out += buf;
    }
    return out;
  }
  if (ty == Type::Base64Binary && value.kind == VKind::Base64) return EncodeBase64(value.bytes);
  if (ty == Type::Rfc822Name && value.kind == VKind::Rfc822) return value.s + "@" + value.s2;
  if (ty == Type::X500Name && value.kind == VKind::X500) {
    std::string out;
    for (size_t i = 0; i < value.rdns.size(); i++) {
      if (i) out += ",";
      out += ToUpperAscii(value.rdns[i].attribute) + "=" + value.rdns[i].value;
    }
    return out;
  }
  if (ty == Type::DnsName && value.kind == VKind::Dns) return WriteHostPorts(value.s, value.ports);
  if (ty == Type::IpAddress && value.kind == VKind::Ip) {
    if (value.ip.mask && !value.ip.mask->empty()) return value.ip.address + "/" + *value.ip.mask;
    return value.ip.address;
  }
  if (ty == Type::XPathExpression && value.kind == VKind::XPath) return value.s;
  return std::nullopt;
}

bool X500Equal(const std::vector<Rdn> &a, const std::vector<Rdn> &b) {
  if (a.size() != b.size()) return false;
  for (size_t i = 0; i < a.size(); i++) {
    if (a[i].attribute != b[i].attribute) return false;
    if (ToLower(a[i].value) != ToLower(b[i].value)) return false;
  }
  return true;
}

bool ValuesEqual(const Value &a, const Value &b) {
  if (a.kind == VKind::Double && b.kind == VKind::Double) {
    return (std::isnan(a.d) && std::isnan(b.d)) || a.d == b.d;
  }
  if (a.kind == VKind::Temporal && b.kind == VKind::Temporal) {
    auto c = CompareTemporal(a.temporal, b.temporal);
    return c && *c == 0;
  }
  if (a.kind == VKind::X500 && b.kind == VKind::X500) return X500Equal(a.rdns, b.rdns);
  if (a.kind != b.kind) return false;
  switch (a.kind) {
    case VKind::String:
    case VKind::AnyUri:
    case VKind::XPath:
      return a.s == b.s;
    case VKind::Boolean:
      return a.b == b.b;
    case VKind::Integer:
      return a.i == b.i;
    case VKind::YearMonth:
      return a.months == b.months;
    case VKind::DayTime:
      return a.d == b.d;
    case VKind::Hex:
    case VKind::Base64:
      return a.bytes == b.bytes;
    case VKind::Rfc822:
      return a.s == b.s && a.s2 == b.s2;
    case VKind::Dns:
      return a.s == b.s && a.ports == b.ports;
    case VKind::Ip:
      return a.ip.address == b.ip.address && a.ip.mask == b.ip.mask && a.ip.ports == b.ip.ports;
    default:
      return false;
  }
}

std::optional<int> CompareValues(const Value &a, const Value &b) {
  if (a.kind == VKind::String && b.kind == VKind::String) {
    auto x = Utf16(a.s);
    auto y = Utf16(b.s);
    if (x < y) return -1;
    if (x > y) return 1;
    return 0;
  }
  if (a.kind == VKind::Integer && b.kind == VKind::Integer) {
    if (a.i < b.i) return -1;
    if (a.i > b.i) return 1;
    return 0;
  }
  if (a.kind == VKind::Double && b.kind == VKind::Double) {
    if (std::isnan(a.d) || std::isnan(b.d)) return std::nullopt;
    if (a.d < b.d) return -1;
    if (a.d > b.d) return 1;
    return 0;
  }
  if (a.kind == VKind::Temporal && b.kind == VKind::Temporal) return CompareTemporal(a.temporal, b.temporal);
  if (a.kind == VKind::YearMonth && b.kind == VKind::YearMonth) {
    if (a.months < b.months) return -1;
    if (a.months > b.months) return 1;
    return 0;
  }
  if (a.kind == VKind::DayTime && b.kind == VKind::DayTime) {
    if (std::isnan(a.d) || std::isnan(b.d)) return std::nullopt;
    if (a.d < b.d) return -1;
    if (a.d > b.d) return 1;
    return 0;
  }
  return std::nullopt;
}

std::string JsNumber(double v) {
  if (std::isnan(v)) return "NaN";
  if (std::isinf(v)) return v > 0 ? "Infinity" : "-Infinity";
  if (v == 0.0) return "0";
  char buf[128];
  auto result = std::to_chars(buf, buf + sizeof(buf), std::fabs(v), std::chars_format::scientific);
  if (result.ec != std::errc()) return "NaN";
  std::string scientific(buf, result.ptr);
  auto epos = scientific.find_first_of("eE");
  if (epos == std::string::npos) return scientific;
  std::string mantissa = scientific.substr(0, epos);
  int64_t exponent = 0;
  try {
    exponent = std::stoll(scientific.substr(epos + 1));
  } catch (...) {
    return scientific;
  }
  std::string digits;
  for (char c : mantissa) {
    if (c != '.') digits.push_back(c);
  }
  int64_t k = static_cast<int64_t>(digits.size());
  int64_t n = exponent + 1;
  std::string body;
  if (k <= n && n <= 21) {
    body = digits + std::string(static_cast<size_t>(n - k), '0');
  } else if (0 < n && n <= 21) {
    body = digits.substr(0, static_cast<size_t>(n)) + "." + digits.substr(static_cast<size_t>(n));
  } else if (-6 < n && n <= 0) {
    body = "0." + std::string(static_cast<size_t>(-n), '0') + digits;
  } else {
    int64_t e = n - 1;
    char sign = e >= 0 ? '+' : '-';
    std::string abs_e = std::to_string(e >= 0 ? e : -e);
    if (k == 1) body = digits + "e" + sign + abs_e;
    else body = digits.substr(0, 1) + "." + digits.substr(1) + "e" + sign + abs_e;
  }
  return v < 0 ? "-" + body : body;
}

int64_t DaysFromCivil(int64_t year, int64_t month, int64_t day) {
  int64_t y = month <= 2 ? year - 1 : year;
  int64_t era = DivEuclid(y, 400);
  int64_t yoe = y - era * 400;
  int64_t mp = (month + 9) % 12;
  if (mp < 0) mp += 12;
  int64_t doy = (153 * mp + 2) / 5 + day - 1;
  int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return era * 146097 + doe - 719468;
}

void CivilFromDays(int64_t days, int64_t &year, int64_t &month, int64_t &day) {
  int64_t z = days + 719468;
  int64_t era = DivEuclid(z, 146097);
  int64_t doe = z - era * 146097;
  int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  int64_t mp = (5 * doy + 2) / 153;
  day = doy - (153 * mp + 2) / 5 + 1;
  month = mp < 10 ? mp + 3 : mp - 9;
  year = yoe + era * 400 + (month <= 2 ? 1 : 0);
}

std::optional<Temporal> AddMonths(const Temporal &t, int64_t months) {
  if (t.year > INT64_MAX / 12 || t.year < INT64_MIN / 12) return std::nullopt;
  int64_t total = t.year * 12 + static_cast<int64_t>(t.month) - 1;
  if ((months > 0 && total > INT64_MAX - months) || (months < 0 && total < INT64_MIN - months)) {
    return std::nullopt;
  }
  total += months;
  int64_t year = DivEuclid(total, 12);
  if (std::llabs(year) > MAX_YEAR) return std::nullopt;
  int64_t month = RemEuclid(total, 12) + 1;
  int64_t day = std::min<int64_t>(t.day, DaysInMonth(year, month));
  Temporal out = t;
  out.year = year;
  out.month = static_cast<uint8_t>(month);
  out.day = static_cast<uint8_t>(day);
  return out;
}

std::optional<Temporal> AddSeconds(const Temporal &t, double seconds) {
  double date = 0;
  if (t.shape != Shape::Time) {
    date = static_cast<double>(DaysFromCivil(t.year, t.month, t.day) * 86400);
  }
  double total = date + static_cast<double>(t.hour) * 3600.0 + static_cast<double>(t.minute) * 60.0 +
                 t.second + seconds;
  if (!std::isfinite(total) || std::fabs(total) > static_cast<double>(MAX_YEAR) * 366.0 * 86400.0) {
    return std::nullopt;
  }
  double days = std::floor(total / 86400.0);
  double rest = total - days * 86400.0;
  double hour = std::floor(rest / 3600.0);
  rest -= hour * 3600.0;
  double minute = std::floor(rest / 60.0);
  double second = rest - minute * 60.0;
  int64_t year = 0, month = 0, day = 0;
  CivilFromDays(static_cast<int64_t>(days), year, month, day);
  Temporal out;
  out.shape = t.shape;
  out.year = year;
  out.month = static_cast<uint8_t>(month);
  out.day = static_cast<uint8_t>(day);
  out.hour = static_cast<uint8_t>(hour);
  out.minute = static_cast<uint8_t>(minute);
  out.second = second;
  out.tz = t.tz;
  return out;
}

Temporal NowTemporal(int64_t seconds, Shape shape) {
  int64_t days = DivEuclid(seconds, 86400);
  int64_t of_day = RemEuclid(seconds, 86400);
  int64_t year = 0, month = 0, day = 0;
  CivilFromDays(days, year, month, day);
  Temporal t;
  t.shape = shape;
  t.year = year;
  t.month = static_cast<uint8_t>(month);
  t.day = static_cast<uint8_t>(day);
  t.hour = static_cast<uint8_t>(of_day / 3600);
  t.minute = static_cast<uint8_t>((of_day % 3600) / 60);
  t.second = static_cast<double>(of_day % 60);
  t.tz = 0;
  if (shape == Shape::Date) {
    t.hour = 0;
    t.minute = 0;
    t.second = 0;
  } else if (shape == Shape::Time) {
    t.year = 1970;
    t.month = 1;
    t.day = 1;
  }
  return t;
}

std::string TrimText(const std::string &text) { return Trim(text); }

std::string ToLowerText(const std::string &text) { return ToLower(text); }

const char *DecisionName(Decision d) {
  switch (d) {
    case Decision::Permit: return "Permit";
    case Decision::Deny: return "Deny";
    case Decision::NotApplicable: return "NotApplicable";
    case Decision::Indeterminate: return "Indeterminate";
  }
  return "Indeterminate";
}

}  // namespace iya::pep::engine
