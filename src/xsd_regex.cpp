// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "xacml.hpp"

#include <regex>

namespace iya::pep::engine {
namespace {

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

std::optional<std::string> CompileXsd(const std::string &pattern) {
  if (HasClassSubtraction(pattern)) return std::nullopt;
  std::string translated = "^(?:";
  for (size_t i = 0; i < pattern.size(); i++) {
    char c = pattern[i];
    if (c != '\\') {
      translated.push_back(c);
      continue;
    }
    if (i + 1 >= pattern.size()) {
      translated.push_back('\\');
      break;
    }
    char n = pattern[++i];
    if (n == 'i') translated += "[A-Za-z_:]";
    else if (n == 'I') translated += "[^A-Za-z_:]";
    else if (n == 'c') translated += "[A-Za-z0-9_:.\\-]";
    else if (n == 'C') translated += "[^A-Za-z0-9_:.\\-]";
    else {
      translated.push_back('\\');
      translated.push_back(n);
    }
  }
  translated += ")$";
  try {
    std::regex re(translated, std::regex::ECMAScript | std::regex::optimize);
    (void)re;
  } catch (...) {
    return std::nullopt;
  }
  return translated;
}

bool XsdMatch(const std::string &translated, const std::string &subject) {
  try {
    std::regex re(translated, std::regex::ECMAScript);
    return std::regex_match(subject, re);
  } catch (...) {
    return false;
  }
}

}  // namespace iya::pep::engine
