// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// XML Schema regular expressions, translated for RE2.
//
// - An XML Schema regex is anchored: `bc` matches `bc` and not `abcd`. The
//   pattern is wrapped as `^(?:...)$`, so a top-level alternation cannot
//   escape the anchors.
// - `\i`, `\I`, `\c` and `\C` (XML name characters) become ASCII classes, as
//   in the reference engine.
// - `\d`, `\w` and `\s` are Unicode, as the Rust PEP's regex crate has them.
//   RE2 reads them as ASCII, so they are written out as Unicode classes.
// - RE2 runs in time linear in the input and has no recursion that grows with
//   it. It refuses backreferences and lookaround, as the regex crate does.
// - Character class subtraction (`[a-z-[aeiou]]`) is refused rather than
//   approximated. A negated class escape inside a class (`[\W]`) cannot be
//   written as a union, so it is refused too. A refused pattern is an
//   Indeterminate.

#include "xacml.hpp"

#include <re2/re2.h>

namespace iya::pep::engine {

struct XsdRegex {
  explicit XsdRegex(const std::string &translated, const re2::RE2::Options &options) : re(translated, options) {}
  re2::RE2 re;
};

namespace {

// The members of the regex crate's Unicode \w and \s, as RE2 class items.
const char *kWordItems = "\\p{L}\\p{M}\\p{Nd}\\p{Nl}\\p{Pc}\\x{200C}\\x{200D}";
const char *kSpaceItems =
    "\\t\\n\\x0B\\f\\r \\x{85}\\x{A0}\\x{1680}\\x{2000}-\\x{200A}\\x{2028}\\x{2029}\\x{202F}\\x{205F}\\x{3000}";

bool HasClassSubtraction(const std::string &pattern) {
  const auto *bytes = reinterpret_cast<const unsigned char *>(pattern.data());
  size_t n = pattern.size();
  for (size_t i = 0; i < n; i++) {
    if (bytes[i] != '[') continue;
    size_t end = n;
    for (size_t j = i + 1; j < n; j++) {
      if (bytes[j] == ']') {
        end = j;
        break;
      }
    }
    for (size_t j = i + 1; j + 1 < end; j++) {
      if (bytes[j] == '-' && bytes[j + 1] == '[') return true;
    }
  }
  return false;
}

}  // namespace

std::optional<std::string> TranslateXsd(const std::string &pattern) {
  if (HasClassSubtraction(pattern)) return std::nullopt;
  std::string out = "^(?:";
  bool in_class = false;
  size_t class_start = 0;
  for (size_t i = 0; i < pattern.size(); i++) {
    char c = pattern[i];
    if (c != '\\') {
      if (!in_class && c == '[') {
        in_class = true;
        out.push_back(c);
        if (i + 1 < pattern.size() && pattern[i + 1] == '^') {
          out.push_back('^');
          i++;
        }
        class_start = out.size();
        continue;
      }
      // A `]` first in a class is a member, as RE2 and the regex crate read it.
      if (in_class && c == ']' && out.size() > class_start) in_class = false;
      out.push_back(c);
      continue;
    }
    if (i + 1 >= pattern.size()) {
      out.push_back('\\');
      break;
    }
    char n = pattern[++i];
    if (in_class) {
      switch (n) {
        case 'i': out += "A-Za-z_:"; break;
        case 'c': out += "A-Za-z0-9_:.\\-"; break;
        case 'd': out += "\\p{Nd}"; break;
        case 'D': out += "\\P{Nd}"; break;
        case 'w': out += kWordItems; break;
        case 's': out += kSpaceItems; break;
        case 'I':
        case 'C':
        case 'W':
        case 'S':
          return std::nullopt;
        default:
          out.push_back('\\');
          out.push_back(n);
      }
      continue;
    }
    switch (n) {
      case 'i': out += "[A-Za-z_:]"; break;
      case 'I': out += "[^A-Za-z_:]"; break;
      case 'c': out += "[A-Za-z0-9_:.\\-]"; break;
      case 'C': out += "[^A-Za-z0-9_:.\\-]"; break;
      case 'd': out += "\\p{Nd}"; break;
      case 'D': out += "\\P{Nd}"; break;
      case 'w': out += std::string("[") + kWordItems + "]"; break;
      case 'W': out += std::string("[^") + kWordItems + "]"; break;
      case 's': out += std::string("[") + kSpaceItems + "]"; break;
      case 'S': out += std::string("[^") + kSpaceItems + "]"; break;
      default:
        out.push_back('\\');
        out.push_back(n);
    }
  }
  out += ")$";
  return out;
}

std::shared_ptr<const XsdRegex> CompileXsd(const std::string &pattern) {
  auto translated = TranslateXsd(pattern);
  if (!translated) return nullptr;
  re2::RE2::Options options;
  options.set_encoding(re2::RE2::Options::EncodingUTF8);
  options.set_log_errors(false);
  options.set_never_capture(true);
  try {
    auto compiled = std::make_shared<const XsdRegex>(*translated, options);
    if (!compiled->re.ok()) return nullptr;
    return compiled;
  } catch (...) {
    return nullptr;
  }
}

bool XsdMatch(const XsdRegex &compiled, const std::string &subject) {
  return re2::RE2::FullMatch(subject, compiled.re);
}

}  // namespace iya::pep::engine
