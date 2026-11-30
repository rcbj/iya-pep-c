// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "iya/pep.hpp"

#include "http.hpp"

#include <cctype>

namespace iya::pep {
namespace {

bool NameChars(const std::string &name) {
  for (unsigned char c : name) {
    if (std::isalnum(c) || c == '.' || c == '_' || c == '-') continue;
    return false;
  }
  return !name.empty();
}

bool HttpUrl(const std::string &url) {
  URL u;
  if (!ParseURL(url, u) || u.host.empty()) return false;
  if (!u.query.empty() || !u.fragment.empty()) return false;
  return true;
}

const J *Field(const J &section, const char *key) {
  if (section.type != JType::Object) return nullptr;
  return section.find(key);
}

std::string Text(const J &section, const char *key, const std::string &fallback) {
  const J *v = Field(section, key);
  if (!v || v->type == JType::Null) return fallback;
  if (v->type != JType::String) throw PepError("config", std::string("pep.") + key + " must be a string");
  return v->s;
}

uint64_t Number(const J &section, const char *key, uint64_t fallback) {
  const J *v = Field(section, key);
  if (!v || v->type == JType::Null) return fallback;
  if (v->type != JType::Int || v->i < 0) {
    throw PepError("config", std::string("pep.") + key + " must be a non-negative integer");
  }
  return static_cast<uint64_t>(v->i);
}

bool Flag(const J &section, const char *key, bool fallback) {
  const J *v = Field(section, key);
  if (!v || v->type == JType::Null) return fallback;
  if (v->type != JType::Bool) throw PepError("config", std::string("pep.") + key + " must be true or false");
  return v->b;
}

void CheckInterval(const char *key, uint64_t value, uint64_t minimum) {
  if (value < minimum || value > 86400000) {
    throw PepError("config", std::string("pep.") + key + " must be from " + std::to_string(minimum) + " to 86400000");
  }
}

bool SameJ(const J &a, const J &b) {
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
        if (!SameJ(a.a[i], b.a[i])) return false;
      return true;
    case JType::Object:
      if (a.o.size() != b.o.size()) return false;
      for (size_t i = 0; i < a.o.size(); i++) {
        if (a.o[i].first != b.o[i].first || !SameJ(a.o[i].second, b.o[i].second)) return false;
      }
      return true;
  }
  return false;
}

const char *kKnown[] = {"name",
                        "mode",
                        "assertionKey",
                        "clientId",
                        "pdpUrl",
                        "application",
                        "pollIntervalMs",
                        "fallbackPollMs",
                        "heartbeatIntervalMs",
                        "decisionRecords",
                        "permitCacheMs",
                        "permitCacheMaxEntries",
                        "signals",
                        "supportedObligations",
                        "tlsCa",
                        "timeoutMs"};

}  // namespace

PepError::PepError(const char *c, std::string m) : std::runtime_error(std::string(c) + ": " + m), code(c), message(std::move(m)) {}

const char *ModeName(Mode mode) { return mode == Mode::Central ? "central" : "local"; }

const char *EventStreamName(EventStream state) {
  switch (state) {
    case EventStream::Requested:
      return "requested";
    case EventStream::Excluded:
      return "excluded";
    case EventStream::Down:
      return "down";
    case EventStream::None:
      return "none";
  }
  return "none";
}

PepConfig PepConfig::New(const std::string &name, Mode mode, const std::string &assertion_key, const std::string &pdp_url,
                         const std::string &application) {
  PepConfig config;
  config.name = name;
  config.mode = mode;
  config.assertion_key = assertion_key;
  config.pdp_url = pdp_url;
  config.application = application;
  return config;
}

PepConfig PepConfig::FromJson(const J &section, const std::string &default_pdp_url, const std::string &default_application) {
  if (section.type != JType::Object) throw PepError("config", "pep must be an object");
  for (const auto &kv : section.o) {
    bool known = false;
    for (const char *name : kKnown)
      if (kv.first == name) known = true;
    if (!known) throw PepError("config", "pep." + kv.first + " is not a setting");
  }
  std::string mode_text = Text(section, "mode", "local");
  Mode mode;
  if (mode_text == "central") mode = Mode::Central;
  else if (mode_text == "local") mode = Mode::Local;
  else throw PepError("config", "pep.mode is \"" + mode_text + "\"; it must be central or local");
  PepConfig config = New(Text(section, "name", ""), mode, Text(section, "assertionKey", ""),
                         Text(section, "pdpUrl", default_pdp_url), Text(section, "application", default_application));
  config.client_id = Text(section, "clientId", kDefaultClientId);
  config.poll_interval_ms = Number(section, "pollIntervalMs", kDefaultPollIntervalMs);
  config.fallback_poll_ms = Number(section, "fallbackPollMs", kDefaultFallbackPollMs);
  config.heartbeat_interval_ms = Number(section, "heartbeatIntervalMs", kDefaultHeartbeatIntervalMs);
  config.decision_records = Flag(section, "decisionRecords", true);
  config.permit_cache_ms = Number(section, "permitCacheMs", 0);
  config.permit_cache_max_entries = Number(section, "permitCacheMaxEntries", kDefaultPermitCacheMaxEntries);
  config.signals = Flag(section, "signals", false);
  const J *obligations = Field(section, "supportedObligations");
  if (obligations && obligations->type != JType::Null) {
    if (obligations->type != JType::Array) throw PepError("config", "pep.supportedObligations must be an array");
    for (const J &item : obligations->a) {
      if (item.type != JType::String) throw PepError("config", "pep.supportedObligations must be strings");
      config.supported_obligations.push_back(item.s);
    }
  }
  config.tls_ca = Text(section, "tlsCa", "");
  config.timeout_ms = Number(section, "timeoutMs", kDefaultTimeoutMs);
  config.Validate();
  return config;
}

void PepConfig::Validate() const {
  if (name.empty() || name.size() > 128 || !NameChars(name)) {
    throw PepError("config", "pep.name must be 1 to 128 characters of [A-Za-z0-9._-]");
  }
  if (assertion_key.empty()) throw PepError("config", "pep.assertionKey must name the PEP's private key file");
  if (client_id.empty()) throw PepError("config", "pep.clientId must not be empty");
  if (!HttpUrl(pdp_url)) {
    throw PepError("config", "pep.pdpUrl \"" + pdp_url + "\" is not an http(s) URL without a query");
  }
  if (application.empty()) throw PepError("config", "pep.application must name the application the PEP is bound to");
  CheckInterval("pollIntervalMs", poll_interval_ms, 1000);
  CheckInterval("fallbackPollMs", fallback_poll_ms, 1000);
  CheckInterval("heartbeatIntervalMs", heartbeat_interval_ms, 1000);
  CheckInterval("timeoutMs", timeout_ms, 100);
  if (permit_cache_ms > kMaxPermitCacheMs) {
    throw PepError("config", "pep.permitCacheMs must be at most " + std::to_string(kMaxPermitCacheMs));
  }
  if (permit_cache_max_entries < 1 || permit_cache_max_entries > kMaxPermitCacheMaxEntries) {
    throw PepError("config", "pep.permitCacheMaxEntries must be 1 to " + std::to_string(kMaxPermitCacheMaxEntries));
  }
  if (permit_cache_ms > 0 && mode == Mode::Local) {
    throw PepError("config", "pep.permitCacheMs is for central mode; a local PEP decides in process");
  }
}

std::string PepConfig::Base() const {
  std::string url = pdp_url;
  while (!url.empty() && url.back() == '/') url.pop_back();
  return url;
}

std::string PepConfig::Realm() const {
  URL u;
  if (!ParseURL(pdp_url, u)) return {};
  std::string path = u.path;
  std::vector<std::string> parts;
  std::string cur;
  for (char c : path) {
    if (c == '/') {
      if (!cur.empty()) parts.push_back(cur);
      cur.clear();
    } else {
      cur.push_back(c);
    }
  }
  if (!cur.empty()) parts.push_back(cur);
  for (size_t i = 0; i < parts.size(); i++) {
    if (parts[i] == "realm") return i + 1 < parts.size() ? parts[i + 1] : std::string();
  }
  return {};
}

Subject Subject::User(std::string id, J properties) {
  Subject subject;
  subject.kind = "user";
  subject.id = std::move(id);
  subject.properties = std::move(properties);
  return subject;
}

Access Access::Of(std::string action, std::string resource_type, std::string resource_id) {
  Access access;
  access.action = std::move(action);
  access.resource_type = std::move(resource_type);
  access.resource_id = std::move(resource_id);
  return access;
}

bool Obligation::operator==(const Obligation &o) const { return id == o.id && kind == o.kind && SameJ(properties, o.properties); }

bool Decision::operator==(const Decision &o) const {
  return kind == o.kind && why == o.why && obligations == o.obligations && advice == o.advice;
}

Decision Decision::Permit(std::vector<Obligation> obligations, std::vector<Obligation> advice) {
  Decision decision;
  decision.kind = DecisionKind::Permit;
  decision.obligations = std::move(obligations);
  decision.advice = std::move(advice);
  return decision;
}

Decision Decision::Deny(std::string why) {
  Decision decision;
  decision.kind = DecisionKind::Deny;
  decision.why = std::move(why);
  return decision;
}

Decision Decision::Unavailable(std::string why) {
  Decision decision;
  decision.kind = DecisionKind::Unavailable;
  decision.why = std::move(why);
  return decision;
}

}  // namespace iya::pep
