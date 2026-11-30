// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#ifndef IYA_PEP_TEST_HARNESS_HPP
#define IYA_PEP_TEST_HARNESS_HPP

#include "iya/json.hpp"

#include <cstdio>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace iya::pep::testing {

struct Named {
  const char *name;
  void (*fn)();
};

inline std::vector<Named> &Registry() {
  static std::vector<Named> tests;
  return tests;
}

struct Reg {
  Reg(const char *name, void (*fn)()) { Registry().push_back(Named{name, fn}); }
};

inline bool JEq(const J &a, const J &b) {
  if (a.type != b.type) return false;
  switch (a.type) {
    case JType::Null:
      return true;
    case JType::Bool:
      return a.b == b.b;
    case JType::Int:
      return a.i == b.i;
    case JType::Float:
      return a.d == b.d;
    case JType::String:
      return a.s == b.s;
    case JType::Array:
      if (a.a.size() != b.a.size()) return false;
      for (size_t i = 0; i < a.a.size(); i++)
        if (!JEq(a.a[i], b.a[i])) return false;
      return true;
    case JType::Object:
      if (a.o.size() != b.o.size()) return false;
      for (const auto &kv : a.o) {
        const J *other = b.find(kv.first);
        if (!other || !JEq(kv.second, *other)) return false;
      }
      return true;
  }
  return false;
}

inline const J *Field(const J &value, const char *key) {
  if (value.type != JType::Object) return nullptr;
  return value.find(key);
}

inline std::string Str(const J &value, const char *key) {
  const J *found = Field(value, key);
  if (!found || found->type != JType::String) return {};
  return found->s;
}

inline void Fail(const std::string &what) { throw std::runtime_error(what); }

inline int Run(const std::string &only) {
  int ran = 0;
  for (const Named &test : Registry()) {
    if (!only.empty() && only != test.name) continue;
    try {
      test.fn();
    } catch (const std::exception &ex) {
      std::fprintf(stderr, "%s failed: %s\n", test.name, ex.what());
      return 1;
    }
    ran++;
    if (!only.empty()) std::printf("%s ok\n", test.name);
  }
  if (ran == 0) {
    std::fprintf(stderr, "no test named %s\n", only.c_str());
    return 2;
  }
  if (only.empty()) std::printf("%d tests ok\n", ran);
  return 0;
}

}  // namespace iya::pep::testing

#define CHECK(cond)                                                                                      \
  do {                                                                                                   \
    if (!(cond)) {                                                                                       \
      std::ostringstream _os;                                                                            \
      _os << __FILE__ << ":" << __LINE__ << " " << #cond;                                               \
      iya::pep::testing::Fail(_os.str());                                                                \
    }                                                                                                    \
  } while (0)

#define CHECK_MSG(cond, msg)                                                                             \
  do {                                                                                                   \
    if (!(cond)) {                                                                                       \
      std::ostringstream _os;                                                                            \
      _os << __FILE__ << ":" << __LINE__ << " " << (msg);                                               \
      iya::pep::testing::Fail(_os.str());                                                                \
    }                                                                                                    \
  } while (0)

#define TEST(name)                                                                                       \
  static void name();                                                                                    \
  static iya::pep::testing::Reg reg_##name(#name, &name);                                                \
  static void name()

#endif
