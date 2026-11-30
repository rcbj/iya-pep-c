// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "authzen.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <unordered_map>
#include <vector>

#include <re2/re2.h>

namespace iya::pep {
namespace {

const char *kRecipient = "urn:oasis:names:tc:xacml:1.0:subject-category:recipient-subject";
const char *kIntermediary = "urn:oasis:names:tc:xacml:1.0:subject-category:intermediary-subject";
const char *kCodebase = "urn:oasis:names:tc:xacml:1.0:subject-category:codebase";
const char *kRequestingMachine = "urn:oasis:names:tc:xacml:1.0:subject-category:requesting-machine";
const char *kSubjectId = "urn:oasis:names:tc:xacml:1.0:subject:subject-id";
const char *kResourceId = "urn:oasis:names:tc:xacml:1.0:resource:resource-id";
const char *kActionId = "urn:oasis:names:tc:xacml:1.0:action:action-id";
const char *kCurrentTime = "urn:oasis:names:tc:xacml:1.0:environment:current-time";
const char *kCurrentDate = "urn:oasis:names:tc:xacml:1.0:environment:current-date";
const char *kCurrentDateTime = "urn:oasis:names:tc:xacml:1.0:environment:current-dateTime";
const char *kBoolean = "http://www.w3.org/2001/XMLSchema#boolean";
const char *kInteger = "http://www.w3.org/2001/XMLSchema#integer";
const char *kDouble = "http://www.w3.org/2001/XMLSchema#double";
const char *kTime = "http://www.w3.org/2001/XMLSchema#time";
const char *kDate = "http://www.w3.org/2001/XMLSchema#date";
const char *kDateTime = "http://www.w3.org/2001/XMLSchema#dateTime";
const char *kDayTime = "http://www.w3.org/2001/XMLSchema#dayTimeDuration";
const char *kYearMonth = "http://www.w3.org/2001/XMLSchema#yearMonthDuration";
const char *kAnyUri = "http://www.w3.org/2001/XMLSchema#anyURI";
const char *kHex = "http://www.w3.org/2001/XMLSchema#hexBinary";
const char *kBase64 = "http://www.w3.org/2001/XMLSchema#base64Binary";
const char *kRfc822 = "urn:oasis:names:tc:xacml:1.0:data-type:rfc822Name";
const char *kX500 = "urn:oasis:names:tc:xacml:1.0:data-type:x500Name";
const char *kDns = "urn:oasis:names:tc:xacml:2.0:data-type:dnsName";
const char *kIp = "urn:oasis:names:tc:xacml:2.0:data-type:ipAddress";
const char *kProtocol = "urn:sts:xacml:protocol";
const char *kRealm = "urn:sts:xacml:realm";
const char *kSubjectType = "urn:sts:xacml:authzen:subject-type";
const char *kResourceType = "urn:sts:xacml:authzen:resource-type";
const char *kCaller = "urn:sts:xacml:authzen:caller";
const char *kApplication = "urn:sts:xacml:authzen:application";
const char *kSupplied = "urn:sts:xacml:authzen:supplied";
const char *kLog = "urn:sts:xacml:obligation:log";
const char *kMissing = "urn:oasis:names:tc:xacml:1.0:status:missing-attribute";
const char *kObPrefix = "urn:sts:xacml:authzen:obligation:";
constexpr size_t kMaxPath = 6;
constexpr size_t kMaxAttr = 512;
constexpr size_t kMaxText = 1024;
constexpr size_t kMaxValue = 8192;
constexpr size_t kMaxBag = 256;
constexpr size_t kMaxNest = 8;
constexpr double kMaxSafe = 9007199254740991.0;

const char *kObjects[][2] = {{"subject", engine::ACCESS_SUBJECT},
                              {"resource", engine::RESOURCE},
                              {"action", engine::ACTION},
                              {"context", engine::ENVIRONMENT}};
const char *kRowMembers[] = {"object", "property", "attributeId", "category", "dataType", "multiplicity", "description"};
const char *kCategories[][2] = {{"access-subject", engine::ACCESS_SUBJECT},
                                 {"recipient-subject", kRecipient},
                                 {"intermediary-subject", kIntermediary},
                                 {"codebase", kCodebase},
                                 {"requesting-machine", kRequestingMachine},
                                 {"resource", engine::RESOURCE},
                                 {"action", engine::ACTION},
                                 {"environment", engine::ENVIRONMENT}};
const char *kTypes[][2] = {{"string", engine::STRING},
                            {"boolean", kBoolean},
                            {"integer", kInteger},
                            {"double", kDouble},
                            {"time", kTime},
                            {"date", kDate},
                            {"dateTime", kDateTime},
                            {"dayTimeDuration", kDayTime},
                            {"yearMonthDuration", kYearMonth},
                            {"anyURI", kAnyUri},
                            {"hexBinary", kHex},
                            {"base64Binary", kBase64},
                            {"rfc822Name", kRfc822},
                            {"x500Name", kX500},
                            {"dnsName", kDns},
                            {"ipAddress", kIp}};
const char *kSubjectCats[] = {engine::ACCESS_SUBJECT, kRecipient, kIntermediary, kCodebase, kRequestingMachine};
const char *kAdapterIds[] = {kSubjectId, kResourceId, kActionId, kCurrentTime, kCurrentDate, kCurrentDateTime};
const char *kAdapterCtx[] = {"supported_obligations", "approval", "application"};
const char *kBinding[] = {"client_id", "acr", "amr", "auth_time", "cnf", "jti", "subject_token_type", "actor_token_type",
                          "subject_token", "act", "may_act"};

bool InList(const char *const *list, size_t n, const std::string &s) {
  for (size_t i = 0; i < n; i++)
    if (s == list[i]) return true;
  return false;
}

uint32_t CodePoint(const std::string &text, size_t &i) {
  unsigned char c = static_cast<unsigned char>(text[i]);
  if (c < 0x80) {
    i++;
    return c;
  }
  if ((c & 0xE0) == 0xC0 && i + 1 < text.size()) {
    uint32_t cp = ((c & 0x1F) << 6) | (static_cast<unsigned char>(text[i + 1]) & 0x3F);
    i += 2;
    return cp;
  }
  if ((c & 0xF0) == 0xE0 && i + 2 < text.size()) {
    uint32_t cp = ((c & 0x0F) << 12) | ((static_cast<unsigned char>(text[i + 1]) & 0x3F) << 6) |
                  (static_cast<unsigned char>(text[i + 2]) & 0x3F);
    i += 3;
    return cp;
  }
  if ((c & 0xF8) == 0xF0 && i + 3 < text.size()) {
    uint32_t cp = ((c & 0x07) << 18) | ((static_cast<unsigned char>(text[i + 1]) & 0x3F) << 12) |
                  ((static_cast<unsigned char>(text[i + 2]) & 0x3F) << 6) |
                  (static_cast<unsigned char>(text[i + 3]) & 0x3F);
    i += 4;
    return cp;
  }
  i++;
  return c;
}

bool JsSpace(uint32_t cp) {
  if (cp == 0xFEFF || cp == 0x20 || cp == 0x09 || cp == 0x0A || cp == 0x0B || cp == 0x0C || cp == 0x0D || cp == 0x85 ||
      cp == 0xA0 || cp == 0x1680 || cp == 0x2028 || cp == 0x2029 || cp == 0x202F || cp == 0x205F || cp == 0x3000)
    return true;
  return cp >= 0x2000 && cp <= 0x200A;
}

size_t Utf16Len(const std::string &text) {
  size_t n = 0;
  for (size_t i = 0; i < text.size();) {
    uint32_t cp = CodePoint(text, i);
    n += cp > 0xFFFF ? 2 : 1;
  }
  return n;
}

std::string Clip(const std::string &text, size_t limit) {
  std::string out;
  size_t used = 0;
  for (size_t i = 0; i < text.size();) {
    size_t at = i;
    uint32_t cp = CodePoint(text, i);
    size_t units = cp > 0xFFFF ? 2 : 1;
    if (used + units > limit) break;
    out.append(text, at, i - at);
    used += units;
  }
  return out;
}

std::string JsTrim(const std::string &text) {
  size_t a = 0;
  while (a < text.size()) {
    size_t i = a;
    if (!JsSpace(CodePoint(text, i))) break;
    a = i;
  }
  size_t b = text.size();
  while (b > a) {
    size_t i = a;
    size_t last = a;
    while (i < b) {
      last = i;
      CodePoint(text, i);
    }
    size_t j = last;
    if (!JsSpace(CodePoint(text, j))) break;
    b = last;
  }
  return text.substr(a, b - a);
}

// The submatches of a full match: [0] is the whole text, and a group that
// took no part is empty.
using Caps = std::vector<std::optional<std::string>>;

// RE2, not std::regex: a value runs to kMaxValue characters, and std::regex
// recurses once per repetition. Each fixed pattern is compiled once.
bool ReFull(const char *source, const std::string &text, Caps *caps = nullptr) {
  static std::mutex mu;
  static std::unordered_map<std::string, std::shared_ptr<const re2::RE2>> compiled;
  std::shared_ptr<const re2::RE2> re;
  {
    std::lock_guard<std::mutex> lock(mu);
    auto found = compiled.find(source);
    if (found != compiled.end()) re = found->second;
    else {
      re2::RE2::Options options;
      options.set_log_errors(false);
      re = std::make_shared<const re2::RE2>(source, options);
      compiled.emplace(source, re);
    }
  }
  if (!re->ok()) return false;
  int groups = re->NumberOfCapturingGroups();
  std::vector<re2::StringPiece> parts(static_cast<size_t>(groups) + 1);
  if (!re->Match(text, 0, text.size(), re2::RE2::ANCHOR_BOTH, parts.data(), groups + 1)) return false;
  if (caps) {
    caps->clear();
    for (const auto &part : parts) {
      if (part.data() == nullptr) caps->emplace_back(std::nullopt);
      else caps->emplace_back(std::string(part.data(), part.size()));
    }
  }
  return true;
}

std::optional<uint64_t> ArrayIndex(const std::string &key) {
  if (key.empty()) return std::nullopt;
  for (char c : key)
    if (c < '0' || c > '9') return std::nullopt;
  if (key.size() > 1 && key[0] == '0') return std::nullopt;
  try {
    size_t used = 0;
    unsigned long long n = std::stoull(key, &used, 10);
    if (used != key.size() || n >= 4294967295ULL) return std::nullopt;
    return static_cast<uint64_t>(n);
  } catch (...) {
    return std::nullopt;
  }
}

const J *StrOrNull(const J &obj, const char *name) {
  const J *v = obj.find(name);
  if (!v || v->type != JType::String) return nullptr;
  return v;
}

std::string Member(const J &obj, const char *name) {
  const J *v = StrOrNull(obj, name);
  if (!v) return {};
  return JsTrim(v->s);
}

Refusal RowBad(const std::string &message) {
  return Refusal{400, "STS-AUTHZEN-0010", message};
}

bool IsBareName(const std::string &id) { return ReFull("^[A-Za-z][A-Za-z0-9;-]*$", id); }
bool IsSegment(const std::string &s) { return ReFull("^[A-Za-z0-9_$@:\\-]{1,64}$", s); }

std::optional<Refusal> Reserved(const std::string &id, const std::string &category) {
  std::string lower = id;
  for (char &c : lower) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  }
  if (lower.rfind("urn:sts:xacml:", 0) == 0) {
    return Refusal{400, "STS-AUTHZEN-0011",
                   "\"" + id +
                       "\" is in urn:sts:xacml:, where the trusted facts live; a request-supplied value suppresses the PIP, so a row onto it would let a caller forge one"};
  }
  if (InList(kAdapterIds, 6, id)) {
    return Refusal{400, "STS-AUTHZEN-0011",
                   "\"" + id +
                       "\" is written from subject.id, action.name or resource.id, or supplied by the PDP, and from nothing else"};
  }
  if (InList(kSubjectCats, 5, category) && IsBareName(id)) {
    return Refusal{400, "STS-AUTHZEN-0012",
                   "\"" + id +
                       "\" in a subject category names a directory attribute, which the directory answers; map the property onto an identifier of your own, such as urn:example:" +
                       id};
  }
  return std::nullopt;
}

Refusal EvalBad(const char *code, const std::string &message) { return Refusal{400, code, message}; }

const char *TypeLabel(const std::string &uri) {
  for (auto &row : kTypes)
    if (uri == row[1]) return row[0];
  return nullptr;
}

std::string TypeLabelOwned(const std::string &uri) {
  const char *n = TypeLabel(uri);
  return n ? n : uri;
}

const char *JsonKind(const J &v) {
  if (v.type == JType::String) return "string";
  if (v.type == JType::Int || v.type == JType::Float) return "number";
  if (v.type == JType::Bool) return "boolean";
  return "object";
}

bool AsNumber(const J &v, double &out) {
  if (v.type == JType::Int) {
    out = static_cast<double>(v.i);
    return true;
  }
  if (v.type == JType::Float && std::isfinite(v.d)) {
    out = v.d;
    return true;
  }
  return false;
}

bool ValidDouble(const std::string &t) {
  if (t == "INF" || t == "+INF" || t == "-INF" || t == "NaN") return true;
  if (!ReFull("^[+-]?([0-9]+(\\.[0-9]*)?|\\.[0-9]+)([eE][+-]?[0-9]+)?$", t)) return false;
  char *end = nullptr;
  std::strtod(t.c_str(), &end);
  return end && *end == '\0';
}

bool TemporalOk(const char *source, const std::string &text, bool dated, bool timed) {
  Caps caps;
  if (!ReFull(source, text, &caps)) return false;
  auto ival = [&](size_t i) -> std::optional<int64_t> {
    if (i >= caps.size() || !caps[i]) return std::nullopt;
    try {
      return std::stoll(*caps[i]);
    } catch (...) {
      return std::nullopt;
    }
  };
  size_t next = 1;
  if (dated) {
    auto month = ival(2);
    auto day = ival(3);
    if (!ival(1) || !month || !day) return false;
    if (*month < 1 || *month > 12 || *day < 1 || *day > 31) return false;
    next = 4;
  }
  if (timed) {
    auto hour = ival(next);
    auto minute = ival(next + 1);
    if (!hour || !minute) return false;
    if (next + 2 >= caps.size() || !caps[next + 2]) return false;
    double second = 0;
    try {
      second = std::stod(*caps[next + 2]);
    } catch (...) {
      return false;
    }
    if (*hour > 24 || *minute > 59 || second >= 61.0) return false;
  }
  return true;
}

bool ValidYearMonth(const std::string &t) {
  Caps caps;
  if (!ReFull("^-?P(?:([0-9]+)Y)?(?:([0-9]+)M)?$", t, &caps)) return false;
  int n = 0;
  for (size_t i = 1; i <= 2 && i < caps.size(); i++) {
    if (!caps[i]) continue;
    try {
      std::stoll(*caps[i]);
    } catch (...) {
      return false;
    }
    n++;
  }
  return n > 0;
}

bool ValidDayTime(const std::string &t) {
  Caps caps;
  const char *source = "^-?P(?:([0-9]+)D)?(?:T(?:([0-9]+)H)?(?:([0-9]+)M)?(?:([0-9]+(?:\\.[0-9]+)?)S)?)?$";
  if (!ReFull(source, t, &caps)) return false;
  if (!t.empty() && t.back() == 'T') return false;
  bool any = false;
  for (size_t i = 1; i <= 4 && i < caps.size(); i++)
    if (caps[i]) any = true;
  if (!any) return false;
  for (size_t i = 1; i <= 3 && i < caps.size(); i++) {
    if (!caps[i]) continue;
    try {
      std::stoll(*caps[i]);
    } catch (...) {
      return false;
    }
  }
  return true;
}

bool ValidBase64(const std::string &text) {
  std::string compact;
  for (char c : text)
    if (!std::isspace(static_cast<unsigned char>(c))) compact.push_back(c);
  size_t pad = 0;
  while (pad < compact.size() && compact[compact.size() - 1 - pad] == '=') pad++;
  if (compact.size() % 4 != 0 || pad > 2) return false;
  for (size_t i = 0; i < compact.size() - pad; i++) {
    char c = compact[i];
    if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '+' || c == '/')) return false;
  }
  return true;
}

bool ValidRfc822(const std::string &t) {
  auto at = t.rfind('@');
  if (at == std::string::npos || at == 0 || at + 1 >= t.size()) return false;
  auto clean = [](const std::string &s) {
    for (char c : s)
      if (std::isspace(static_cast<unsigned char>(c)) || c == '@') return false;
    return !s.empty();
  };
  return clean(t.substr(0, at)) && clean(t.substr(at + 1));
}

bool ValidX500(const std::string &t) {
  if (t.empty()) return false;
  std::vector<std::string> pieces{std::string()};
  bool escaped = false;
  bool quoted = false;
  for (char c : t) {
    if (escaped) {
      escaped = false;
      pieces.back().push_back(c);
    } else if (c == '\\') {
      escaped = true;
      pieces.back().push_back(c);
    } else if (c == '"') {
      quoted = !quoted;
      pieces.back().push_back(c);
    } else if (c == ',' && !quoted) {
      pieces.emplace_back();
    } else {
      pieces.back().push_back(c);
    }
  }
  for (const auto &p : pieces) {
    size_t a = 0;
    while (a < p.size() && std::isspace(static_cast<unsigned char>(p[a]))) a++;
    size_t b = p.size();
    while (b > a && std::isspace(static_cast<unsigned char>(p[b - 1]))) b--;
    std::string s = p.substr(a, b - a);
    auto eq = s.find('=');
    if (eq == std::string::npos || eq == 0) return false;
  }
  return true;
}

bool ValidPorts(const std::string &ports) {
  if (ports.empty() || ports.find('-') != std::string::npos) return true;
  size_t i = 0;
  while (i < ports.size() && std::isspace(static_cast<unsigned char>(ports[i]))) i++;
  if (i < ports.size() && (ports[i] == '-' || ports[i] == '+')) i++;
  if (i >= ports.size() || ports[i] < '0' || ports[i] > '9') return false;
  return true;
}

bool ValidDns(const std::string &t) {
  auto colon = t.find(':');
  std::string host = colon == std::string::npos ? t : t.substr(0, colon);
  std::string ports = colon == std::string::npos ? std::string() : t.substr(colon + 1);
  if (host.empty()) return false;
  for (char c : host)
    if (std::isspace(static_cast<unsigned char>(c))) return false;
  return ValidPorts(ports);
}

bool ValidIp(const std::string &t) {
  if (t.empty()) return false;
  std::string rest;
  if (t[0] == '[') {
    auto close = t.find(']');
    if (close == std::string::npos) return false;
    rest = t.substr(close + 1);
  } else {
    auto colon = t.find(':');
    rest = colon == std::string::npos ? std::string() : t.substr(colon);
  }
  if (!rest.empty() && rest[0] == ':') rest = rest.substr(1);
  return ValidPorts(rest);
}

struct Reading {
  std::string required[5];
  std::string application;
  std::optional<std::vector<std::string>> supported;
  std::vector<std::string> supplied;
  struct Attr {
    const Row *row = nullptr;
    std::vector<std::string> values;
  };
  std::vector<Attr> attributes;
};

std::optional<std::vector<std::string>> DeclaredObligations(const J &value, Refusal *err) {
  auto bad = [&]() {
    *err = EvalBad("STS-AUTHZEN-0003", "context.supported_obligations is an array of at most 32 obligation type names.");
    return std::nullopt;
  };
  if (value.type != JType::Array || value.a.size() > 32) return bad();
  std::vector<std::string> out;
  for (const auto &item : value.a) {
    if (item.type != JType::String || Utf16Len(item.s) > 64) return bad();
    out.push_back(item.s);
  }
  return out;
}

std::optional<std::vector<std::string>> RowValues(const Row &row, const J &value, const std::string &named, Refusal *err) {
  std::string shown = Clip(named, 200);
  if (value.type == JType::Object) {
    *err = EvalBad("STS-AUTHZEN-0008", shown + " is an object, which reaches a request only through rows for its own members (" +
                                          shown + ".<member>).");
    return std::nullopt;
  }
  if (value.type == JType::Array && !row.bag) {
    *err = EvalBad("STS-AUTHZEN-0007", shown + " is an array, and its row sends a single value.");
    return std::nullopt;
  }
  std::vector<const J *> items;
  if (value.type == JType::Array) {
    for (const auto &item : value.a) items.push_back(&item);
  } else {
    items.push_back(&value);
  }
  if (items.size() > kMaxBag) {
    *err = EvalBad("STS-AUTHZEN-0007", shown + " carries more than " + std::to_string(kMaxBag) + " values.");
    return std::nullopt;
  }
  std::vector<std::string> out;
  for (const J *item : items) {
    if (item->type == JType::Null) {
      *err = EvalBad("STS-AUTHZEN-0005", shown + " holds a null, which is not a value.");
      return std::nullopt;
    }
    if (item->type == JType::Object || item->type == JType::Array) {
      *err = EvalBad("STS-AUTHZEN-0008", shown + " holds an object or an array; a bag holds scalars.");
      return std::nullopt;
    }
    auto text = Lexical(row.data_type, *item);
    if (!text) {
      *err = EvalBad("STS-AUTHZEN-0006", std::string(shown) + " is a JSON " + JsonKind(*item) + ", which does not reach its row's " +
                                             TypeLabelOwned(row.data_type) + ".");
      return std::nullopt;
    }
    if (!LexicallyValid(row.data_type, *text)) {
      *err = EvalBad("STS-AUTHZEN-0006", shown + " is not a valid " + TypeLabelOwned(row.data_type) + ".");
      return std::nullopt;
    }
    out.push_back(*text);
  }
  return out;
}

bool Walk(const std::vector<Row> &rows, const std::string &object, const std::string &shown, const J &members,
          const std::string &prefix, size_t depth, std::vector<std::string> &supplied, std::vector<Reading::Attr> &attributes,
          Refusal *err) {
  if (members.type != JType::Object) return true;
  for (const auto &key : KeysInJsOrder(members)) {
    std::string path = prefix.empty() ? key : prefix + "." + key;
    std::string named = shown + path;
    const J *value = members.find(key);
    const Row *row = nullptr;
    for (const auto &candidate : rows)
      if (candidate.object == object && candidate.property == path) row = &candidate;
    bool branch = false;
    if (!row) {
      std::string branch_prefix = path + ".";
      for (const auto &candidate : rows) {
        if (candidate.object == object && candidate.property.compare(0, branch_prefix.size(), branch_prefix) == 0) branch = true;
      }
    }
    if (!row && !(branch && value && value->type == JType::Object)) {
      *err = EvalBad("STS-AUTHZEN-0004",
                     Clip(named, 200) +
                         " is not in this realm's AuthZEN attribute catalogue, and an undeclared property is refused in every mode.");
      return false;
    }
    if (!value || value->type == JType::Null) {
      *err = EvalBad("STS-AUTHZEN-0005",
                     Clip(named, 200) + " is null, which is neither absent nor empty: leave it out, or send a value.");
      return false;
    }
    supplied.push_back(named);
    if (row) {
      auto values = RowValues(*row, *value, named, err);
      if (!values) return false;
      attributes.push_back(Reading::Attr{row, *values});
    } else {
      if (depth + 1 > kMaxNest) {
        *err = EvalBad("STS-AUTHZEN-0008", Clip(named, 200) + " is nested too deeply.");
        return false;
      }
      if (!Walk(rows, object, shown, *value, path, depth + 1, supplied, attributes, err)) return false;
    }
  }
  return true;
}

void AddAttr(engine::Request &request, const std::string &category, const std::string &id, const std::vector<std::string> &values,
             const std::string &data_type) {
  engine::Category *cat = nullptr;
  for (auto &one : request.categories)
    if (one.category == category) cat = &one;
  if (!cat) {
    request.categories.push_back(engine::Category{category, false, {}});
    cat = &request.categories.back();
  }
  engine::Attribute attribute;
  attribute.attribute_id = id;
  attribute.include_in_result = true;
  for (const auto &value : values) attribute.values.push_back(engine::AttributeValue{data_type, value});
  cat->attributes.push_back(std::move(attribute));
}

void AddText(engine::Request &request, const std::string &category, const std::string &id, const std::vector<std::string> &values) {
  AddAttr(request, category, id, values, engine::STRING);
}

std::vector<std::string> One(const std::string &value) {
  if (value.empty()) return {};
  return {value};
}

void AddFga(engine::Request &request, const std::string &application) {
  bool include = true;
  for (const auto &cat : request.categories) {
    if (!cat.attributes.empty()) {
      include = cat.attributes.front().include_in_result;
      break;
    }
  }
  auto put = [&](const char *category, const char *id, const std::string &value) {
    engine::Attribute attribute;
    attribute.attribute_id = id;
    attribute.include_in_result = include;
    if (!value.empty()) attribute.values.push_back(engine::AttributeValue::String(value));
    for (auto &cat : request.categories) {
      if (cat.category == category) {
        cat.attributes.push_back(std::move(attribute));
        return;
      }
    }
    request.categories.push_back(engine::Category{category, false, {attribute}});
  };
  put(engine::RESOURCE, "urn:sts:xacml:fga:application", application);
  put(engine::ENVIRONMENT, "urn:sts:xacml:fga:stage", "access");
}

std::pair<std::vector<Handed>, std::vector<std::string>> ProfileObligations(const engine::Response &response) {
  struct Spec {
    const char *name;
    const char *required[2];
    int nreq;
    const char *arrays[2];
    int narr;
  };
  const Spec specs[] = {{"step-up", {"acr_value", nullptr}, 1, {"amr_values", nullptr}, 1},
                         {"notification", {"to", "body"}, 2, {"to", nullptr}, 1},
                         {"session_termination", {"subject", nullptr}, 1, {nullptr, nullptr}, 0}};
  std::vector<Handed> handed;
  std::vector<std::string> problems;
  for (const auto &obligation : response.obligations) {
    if (obligation.id == kLog) continue;
    std::string named;
    if (obligation.id.compare(0, std::char_traits<char>::length(kObPrefix), kObPrefix) == 0)
      named = obligation.id.substr(std::char_traits<char>::length(kObPrefix));
    const Spec *spec = nullptr;
    for (const auto &one : specs)
      if (named == one.name) spec = &one;
    std::string kind = spec ? spec->name : "custom";
    J properties = J::obj();
    if (kind == "custom") properties.set("xacml_obligation", J::str(obligation.id));
    auto is_array_name = [&](const std::string &name) {
      if (!spec) return false;
      for (int i = 0; i < spec->narr; i++)
        if (name == spec->arrays[i]) return true;
      return false;
    };
    for (const auto &assignment : obligation.assignments) {
      auto colon = assignment.attribute_id.rfind(':');
      std::string name = colon == std::string::npos ? assignment.attribute_id : assignment.attribute_id.substr(colon + 1);
      if (name.empty()) continue;
      J value = J::str(assignment.value);
      J *held = properties.find(name);
      if (!held) {
        if (is_array_name(name)) {
          J arr = J::arr();
          arr.a.push_back(value);
          properties.set(name, std::move(arr));
        } else {
          properties.set(name, value);
        }
      } else if (held->type == JType::Array) {
        held->a.push_back(value);
      } else {
        J first = *held;
        J arr = J::arr();
        arr.a.push_back(first);
        arr.a.push_back(value);
        *held = std::move(arr);
      }
    }
    std::vector<std::string> missing;
    if (spec) {
      for (int i = 0; i < spec->nreq; i++) {
        const J *v = properties.find(spec->required[i]);
        if (!v || (v->type == JType::String && v->s.empty())) missing.emplace_back(spec->required[i]);
      }
    }
    if (!missing.empty()) {
      std::string joined;
      for (size_t i = 0; i < missing.size(); i++) {
        if (i) joined += ", ";
        joined += missing[i];
      }
      problems.push_back(obligation.id + " is a " + kind + " obligation without " + joined);
      continue;
    }
    Handed one;
    one.kind = kind;
    one.obligation = J::obj();
    one.obligation.set("id", J::str("obligation-" + std::to_string(handed.size() + 1)));
    one.obligation.set("type", J::str(kind));
    one.obligation.set("properties", properties);
    handed.push_back(std::move(one));
  }
  return {handed, problems};
}

}  // namespace

std::string NumberText(double n) { return engine::JsNumber(n); }

std::vector<std::string> KeysInJsOrder(const J &object) {
  std::vector<std::pair<uint64_t, std::string>> indexed;
  std::vector<std::string> rest;
  if (object.type == JType::Object) {
    for (const auto &kv : object.o) {
      auto idx = ArrayIndex(kv.first);
      if (idx) indexed.emplace_back(*idx, kv.first);
      else rest.push_back(kv.first);
    }
  }
  std::sort(indexed.begin(), indexed.end(), [](const auto &a, const auto &b) { return a.first < b.first; });
  std::vector<std::string> keys;
  for (const auto &one : indexed) keys.push_back(one.second);
  keys.insert(keys.end(), rest.begin(), rest.end());
  return keys;
}

std::optional<std::string> Lexical(const std::string &data_type, const J &value) {
  if (value.type == JType::String) {
    if (Utf16Len(value.s) > kMaxValue) return std::nullopt;
    return value.s;
  }
  if (value.type == JType::Bool) {
    if (data_type != kBoolean) return std::nullopt;
    return value.b ? std::string("true") : std::string("false");
  }
  double n = 0;
  if (!AsNumber(value, n) || !std::isfinite(n)) return std::nullopt;
  if (value.type == JType::Int) {
    if (data_type == kInteger) {
      if (std::llabs(value.i) > static_cast<long long>(kMaxSafe)) return std::nullopt;
      return std::to_string(value.i);
    }
    if (data_type == kDouble) return NumberText(static_cast<double>(value.i));
    return std::nullopt;
  }
  if (data_type == kInteger) {
    if (n != std::trunc(n) || std::fabs(n) > kMaxSafe) return std::nullopt;
    return NumberText(n);
  }
  if (data_type == kDouble) return NumberText(n);
  return std::nullopt;
}

bool LexicallyValid(const std::string &data_type, const std::string &text) {
  if (data_type == kBoolean) {
    std::string t = text;
    size_t a = 0;
    while (a < t.size() && std::isspace(static_cast<unsigned char>(t[a]))) a++;
    size_t b = t.size();
    while (b > a && std::isspace(static_cast<unsigned char>(t[b - 1]))) b--;
    t = t.substr(a, b - a);
    return t == "true" || t == "false" || t == "1" || t == "0";
  }
  auto trim = [](std::string t) {
    size_t a = 0;
    while (a < t.size() && std::isspace(static_cast<unsigned char>(t[a]))) a++;
    size_t b = t.size();
    while (b > a && std::isspace(static_cast<unsigned char>(t[b - 1]))) b--;
    return t.substr(a, b - a);
  };
  std::string t = trim(text);
  if (data_type == kInteger) return ReFull("^[+-]?[0-9]+$", t);
  if (data_type == kDouble) return ValidDouble(t);
  if (data_type == kDate)
    return TemporalOk("^(-?[0-9]{4,})-([0-9]{2})-([0-9]{2})(?:Z|[+-][0-9]{2}:[0-9]{2})?$", text, true, false);
  if (data_type == kTime)
    return TemporalOk("^([0-9]{2}):([0-9]{2}):([0-9]{2}(?:\\.[0-9]+)?)(?:Z|[+-][0-9]{2}:[0-9]{2})?$", text, false, true);
  if (data_type == kDateTime)
    return TemporalOk(
        "^(-?[0-9]{4,})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2}(?:\\.[0-9]+)?)(?:Z|[+-][0-9]{2}:[0-9]{2})?$",
        text, true, true);
  if (data_type == kYearMonth) return ValidYearMonth(t);
  if (data_type == kDayTime) return ValidDayTime(t);
  if (data_type == kHex) {
    if (t.size() % 2 != 0) return false;
    for (char c : t)
      if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
    return true;
  }
  if (data_type == kBase64) return ValidBase64(text);
  if (data_type == kRfc822) return ValidRfc822(t);
  if (data_type == kX500) return ValidX500(t);
  if (data_type == kDns) return ValidDns(t);
  if (data_type == kIp) return ValidIp(t);
  return true;
}

bool Row::Read(const J &value, Row &out, Refusal *err) {
  const J *decoded = &value;
  J held;
  if (value.type == JType::String) {
    try {
      held = Parse(value.s);
    } catch (const std::exception &e) {
      *err = RowBad(std::string("a catalogue row given as text must be JSON: ") + e.what());
      return false;
    }
    decoded = &held;
  }
  if (decoded->type != JType::Object) {
    *err = RowBad(
        "a catalogue row is a JSON object: object, property, attributeId, and optionally category, dataType, multiplicity and description");
    return false;
  }
  std::vector<std::string> unknown;
  for (const auto &key : KeysInJsOrder(*decoded)) {
    bool known = false;
    for (const char *name : kRowMembers)
      if (key == name) known = true;
    if (!known) unknown.push_back("\"" + Clip(key, 40) + "\"");
  }
  if (!unknown.empty()) {
    std::string joined;
    for (size_t i = 0; i < unknown.size(); i++) {
      if (i) joined += ", ";
      joined += unknown[i];
    }
    std::string members;
    for (size_t i = 0; i < 7; i++) {
      if (i) members += ", ";
      members += kRowMembers[i];
    }
    *err = RowBad("a catalogue row has no member " + joined + "; its members are " + members);
    return false;
  }
  std::string object = Member(*decoded, "object");
  const char *default_category = nullptr;
  for (auto &one : kObjects)
    if (object == one[0]) default_category = one[1];
  if (!default_category) {
    *err = RowBad("object is one of subject, resource, action, context");
    return false;
  }
  std::string property = Member(*decoded, "property");
  std::vector<std::string> segments;
  if (!property.empty()) {
    size_t at = 0;
    while (at <= property.size()) {
      auto dot = property.find('.', at);
      if (dot == std::string::npos) {
        segments.push_back(property.substr(at));
        break;
      }
      segments.push_back(property.substr(at, dot - at));
      at = dot + 1;
    }
  }
  bool segments_ok = !segments.empty() && segments.size() <= kMaxPath;
  for (const auto &s : segments)
    if (!IsSegment(s)) segments_ok = false;
  if (!segments_ok) {
    *err = RowBad(
        "property is a member name or a dotted path of at most 6 names, each of letters, digits, _ $ @ : or -");
    return false;
  }
  if (object == "context" && InList(kAdapterCtx, 3, segments[0])) {
    *err = Refusal{400, "STS-AUTHZEN-0011",
                   "context." + segments[0] + " is read by the adapter itself and is never a policy property"};
    return false;
  }
  if (object == "context" && InList(kBinding, 11, segments[0])) {
    *err = Refusal{400, "STS-AUTHZEN-0011",
                   "context." + segments[0] +
                       " is read by the token-exchange binding's fixed rules, which a row may add to but never override"};
    return false;
  }
  std::string attribute_id = Member(*decoded, "attributeId");
  bool spaced = false;
  for (size_t i = 0; i < attribute_id.size();) {
    if (JsSpace(CodePoint(attribute_id, i))) spaced = true;
  }
  if (attribute_id.empty() || Utf16Len(attribute_id) > kMaxAttr || spaced) {
    *err = RowBad("attributeId is a non-empty identifier without white space, of at most 512 characters");
    return false;
  }
  std::string category_given = Member(*decoded, "category");
  const char *category = default_category;
  if (!category_given.empty()) {
    category = nullptr;
    for (auto &one : kCategories)
      if (category_given == one[0] || category_given == one[1]) category = one[1];
    if (!category) {
      *err = RowBad(
          "category is one of access-subject, recipient-subject, intermediary-subject, codebase, requesting-machine, resource, action, environment, or its XACML URI");
      return false;
    }
  }
  std::string type_given = Member(*decoded, "dataType");
  if (type_given.empty()) type_given = "string";
  const char *data_type = nullptr;
  for (auto &one : kTypes)
    if (type_given == one[0] || type_given == one[1]) data_type = one[1];
  if (!data_type) {
    *err = RowBad(
        "dataType is one of string, boolean, integer, double, time, date, dateTime, dayTimeDuration, yearMonthDuration, anyURI, hexBinary, base64Binary, rfc822Name, x500Name, dnsName, ipAddress, or its URI");
    return false;
  }
  std::string multiplicity = Member(*decoded, "multiplicity");
  bool bag = false;
  if (multiplicity.empty() || multiplicity == "single") bag = false;
  else if (multiplicity == "bag") bag = true;
  else {
    *err = RowBad("multiplicity is single or bag");
    return false;
  }
  if (auto refusal = Reserved(attribute_id, category)) {
    *err = *refusal;
    return false;
  }
  out.object = object;
  out.property.clear();
  for (size_t i = 0; i < segments.size(); i++) {
    if (i) out.property.push_back('.');
    out.property += segments[i];
  }
  out.attribute_id = attribute_id;
  out.category = category;
  out.data_type = data_type;
  out.bag = bag;
  return true;
}

bool Catalogue::FromPull(const J &body, Catalogue &out, Refusal *err) {
  const J *rows = body.find("rows");
  if (!rows || rows->type != JType::Array) {
    if (err)
      *err = Refusal{500, "STS-AUTHZEN-0010",
                     "The catalogue pull's answer is not an AuthZEN catalogue: it has no rows array."};
    return false;
  }
  out = Catalogue();
  for (const auto &value : rows->a) {
    Row row;
    Refusal ignored;
    if (Row::Read(value, row, &ignored)) {
      bool dup = false;
      for (const auto &have : out.rows)
        if (have.object == row.object && have.property == row.property) dup = true;
      if (!dup) out.rows.push_back(std::move(row));
    }
  }
  const J *settings = body.find("settings");
  const J *profile = settings && settings->type == JType::Object ? settings->find("obligationsProfile") : nullptr;
  out.obligations_profile = profile && profile->type == JType::Bool && profile->b;
  const J *fga = body.find("fgaApplications");
  if (fga && fga->type == JType::Array) {
    for (const auto &item : fga->a)
      if (item.type == JType::String) out.fga_applications.push_back(item.s);
  }
  return true;
}

MapResult MapEvaluation(const J &body, const Catalogue &catalogue, const Trusted &trusted) {
  MapResult result;
  if (body.type != JType::Object) {
    result.refusal = EvalBad("STS-AUTHZEN-0001",
                             "An access evaluation is a JSON object with subject, action, resource and, optionally, context.");
    return result;
  }
  const char *entities[] = {"subject", "action", "resource"};
  const char *members[][2] = {{"type", "id"}, {"name", nullptr}, {"type", "id"}};
  std::vector<std::string> required;
  for (int e = 0; e < 3; e++) {
    const J *object = body.find(entities[e]);
    if (!object) {
      std::string wanted = std::string(entities[e]) + "." + members[e][0];
      if (members[e][1]) wanted += std::string(" and ") + entities[e] + "." + members[e][1];
      result.refusal = EvalBad("STS-AUTHZEN-0002", "The request has no " + std::string(entities[e]) + "; AuthZEN requires " + wanted + ".");
      return result;
    }
    if (object->type != JType::Object) {
      result.refusal = EvalBad("STS-AUTHZEN-0003", std::string(entities[e]) + " is a JSON object.");
      return result;
    }
    for (int m = 0; m < 2; m++) {
      if (!members[e][m]) continue;
      const J *member = object->find(members[e][m]);
      std::string label = std::string(entities[e]) + "." + members[e][m];
      if (!member || member->type == JType::Null || (member->type == JType::String && member->s.empty())) {
        result.refusal = EvalBad("STS-AUTHZEN-0002", label + " is required, as a non-empty string.");
        return result;
      }
      if (member->type != JType::String || Utf16Len(member->s) > kMaxText) {
        result.refusal = EvalBad("STS-AUTHZEN-0003", label + " is a string of at most 1024 characters.");
        return result;
      }
      required.push_back(member->s);
    }
    const J *properties = object->find("properties");
    if (properties && properties->type != JType::Object) {
      result.refusal = EvalBad("STS-AUTHZEN-0003", std::string(entities[e]) + ".properties is a JSON object.");
      return result;
    }
  }
  const J *context = body.find("context");
  J empty = J::obj();
  const J *ctx = &empty;
  if (context) {
    if (context->type != JType::Object) {
      result.refusal = EvalBad("STS-AUTHZEN-0003", "context is a JSON object.");
      return result;
    }
    ctx = context;
  }
  std::string application;
  if (const J *app = ctx->find("application")) {
    if (app->type == JType::String && !app->s.empty() && Utf16Len(app->s) <= kMaxText) application = app->s;
    else {
      result.refusal = EvalBad("STS-AUTHZEN-0003",
                               "context.application is a non-empty string naming an application this caller may ask about.");
      return result;
    }
  }
  std::optional<std::vector<std::string>> supported;
  if (const J *declared = ctx->find("supported_obligations")) {
    Refusal err;
    supported = DeclaredObligations(*declared, &err);
    if (!supported) {
      result.refusal = err;
      return result;
    }
  }
  bool approval = false;
  if (const J *value = ctx->find("approval")) {
    const J *id = value->type == JType::Object ? value->find("id") : nullptr;
    bool well = id && id->type == JType::String && !id->s.empty() && Utf16Len(id->s) <= kMaxText;
    if (!well) {
      result.refusal = EvalBad("STS-AUTHZEN-0003",
                               "context.approval is the approval object a completed access request returned, with its id.");
      return result;
    }
    approval = true;
  }
  Reading reading;
  for (int i = 0; i < 5; i++) reading.required[i] = required[static_cast<size_t>(i)];
  reading.application = application;
  reading.supported = supported;
  reading.supplied = {"subject.type", "subject.id", "action.name", "resource.type", "resource.id"};
  if (!application.empty()) reading.supplied.push_back("context.application");
  if (supported) reading.supplied.push_back("context.supported_obligations");
  if (approval) reading.supplied.push_back("context.approval");
  for (const char *entity : {"subject", "action", "resource"}) {
    const J *object = body.find(entity);
    const J *properties = object ? object->find("properties") : nullptr;
    if (properties && properties->type == JType::Object) {
      if (!Walk(catalogue.rows, entity, std::string(entity) + ".properties.", *properties, "", 0, reading.supplied,
                reading.attributes, &result.refusal))
        return result;
    }
  }
  J rest = J::obj();
  for (const auto &kv : ctx->o) {
    if (!InList(kAdapterCtx, 3, kv.first)) rest.set(kv.first, kv.second);
  }
  if (!Walk(catalogue.rows, "context", "context.", rest, "", 0, reading.supplied, reading.attributes, &result.refusal))
    return result;
  if (!reading.application.empty() && reading.application != trusted.application) {
    result.refusal = Refusal{403, "STS-AUTHZEN-0025",
                             "context.application \"" + Clip(reading.application, 120) +
                                 "\" is not an application this PEP may ask about."};
    return result;
  }
  engine::Request request;
  request.return_policy_id_list = true;
  request.combined_decision = false;
  AddText(request, engine::ACCESS_SUBJECT, kSubjectId, {reading.required[1]});
  AddText(request, engine::ACCESS_SUBJECT, kSubjectType, One(reading.required[0]));
  AddText(request, engine::ACTION, kActionId, {reading.required[2]});
  AddText(request, engine::RESOURCE, kResourceId, {reading.required[4]});
  AddText(request, engine::RESOURCE, kResourceType, One(reading.required[3]));
  AddText(request, engine::ENVIRONMENT, kProtocol, {"authzen"});
  AddText(request, engine::ENVIRONMENT, kRealm, One(trusted.realm));
  AddText(request, engine::ENVIRONMENT, kCaller, One(trusted.caller));
  AddText(request, engine::ENVIRONMENT, kApplication, One(trusted.application));
  AddText(request, engine::ENVIRONMENT, kSupplied, reading.supplied);
  for (const auto &mapped : reading.attributes)
    AddAttr(request, mapped.row->category, mapped.row->attribute_id, mapped.values, mapped.row->data_type);
  if (trusted.fga) AddFga(request, trusted.application);
  result.ok = true;
  result.mapped.request = std::move(request);
  result.mapped.supported_obligations = reading.supported;
  return result;
}

Outcome MakeOutcomeWithFault(const engine::Response &response, bool fault, const std::vector<std::string> *supported, bool profile) {
  Outcome out;
  out.fault = fault;
  out.xacml_decision = response.decision;
  for (const auto &obligation : response.obligations) {
    if (obligation.id == kLog) out.discharged.push_back(obligation.id);
    else out.undischargeable.push_back(obligation.id);
  }
  bool permit = response.decision == engine::Decision::Permit;
  out.decision = !fault && permit && out.undischargeable.empty();
  std::string said = engine::DecisionName(response.decision);
  if (fault) out.why = "The PDP could not evaluate the request (it said " + said + ").";
  else if (!permit)
    out.why = "The policy said " + said + ", and anything that is not Permit is a refusal.";
  else if (out.undischargeable.empty())
    out.why = "The policy said Permit.";
  else {
    std::string joined;
    for (size_t i = 0; i < out.undischargeable.size(); i++) {
      if (i) joined += ", ";
      joined += out.undischargeable[i];
    }
    out.why = "The policy said Permit, but the decision carries obligation(s) this PEP cannot discharge (" + joined +
              "); a PEP that cannot fulfil an obligation must not grant the access.";
  }
  if (!fault && profile && supported) {
    auto converted = ProfileObligations(response);
    out.obligation_problems = converted.second;
    bool all = !converted.first.empty() && out.obligation_problems.empty();
    if (all) {
      for (const auto &one : converted.first) {
        bool found = false;
        for (const auto &name : *supported)
          if (name == one.kind) found = true;
        if (!found) all = false;
      }
    }
    if (all) {
      out.handed = std::move(converted.first);
      out.undischargeable.clear();
      if (permit) {
        out.decision = true;
        out.why = "The policy said Permit, with obligations the caller declared it carries out.";
      }
    }
  }
  return out;
}

Outcome MakeOutcome(const engine::Response &response, const std::vector<std::string> *supported, bool profile) {
  bool fault = response.decision == engine::Decision::Indeterminate && response.status_code != kMissing;
  return MakeOutcomeWithFault(response, fault, supported, profile);
}

}  // namespace iya::pep
