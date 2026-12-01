// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "iya_pep.h"

#include "iya/pep.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <string>

struct iya_pep {
  iya::pep::Pep pep;
  explicit iya_pep(iya::pep::Pep value) : pep(std::move(value)) {}
};

namespace {

using iya::pep::J;
using iya::pep::JType;

void CopyError(char *error, size_t error_len, const std::string &text) {
  if (!error || error_len == 0) return;
  std::snprintf(error, error_len, "%s", text.c_str());
}

// A string handed to C, freed with iya_pep_string_free (free). NULL when the
// allocation fails.
char *Dup(const std::string &text) {
  char *out = static_cast<char *>(std::malloc(text.size() + 1));
  if (!out) return nullptr;
  std::memcpy(out, text.data(), text.size());
  out[text.size()] = '\0';
  return out;
}

struct BadRequest : std::runtime_error {
  using std::runtime_error::runtime_error;
};

J Object(const J *value, const std::string &what) {
  if (!value || value->type == JType::Null) return J::obj();
  if (value->type != JType::Object) throw BadRequest(what + " must be an object");
  return *value;
}

std::string Text(const J *value, const std::string &what) {
  if (!value || value->type == JType::Null) return "";
  if (value->type != JType::String) throw BadRequest(what + " must be a string");
  return value->s;
}

J ParseObject(const char *text, const std::string &what) {
  if (!text) throw BadRequest(what + " is NULL");
  J value;
  try {
    value = iya::pep::Parse(text);
  } catch (const std::exception &error) {
    throw BadRequest(what + " is not JSON: " + error.what());
  }
  if (value.type != JType::Object) throw BadRequest(what + " must be a JSON object");
  return value;
}

iya::pep::Subject ReadSubject(const char *text) {
  J value = ParseObject(text, "subject_json");
  iya::pep::Subject subject;
  std::string kind = Text(value.find("type"), "subject.type");
  subject.kind = kind.empty() ? "user" : kind;
  subject.id = Text(value.find("id"), "subject.id");
  subject.properties = Object(value.find("properties"), "subject.properties");
  return subject;
}

iya::pep::Access ReadAccess(const char *text) {
  J value = ParseObject(text, "access_json");
  iya::pep::Access access;
  const J *action = value.find("action");
  if (action && action->type == JType::String) {
    access.action = action->s;
  } else {
    J object = Object(action, "action");
    access.action = Text(object.find("name"), "action.name");
    access.action_properties = Object(object.find("properties"), "action.properties");
  }
  J resource = Object(value.find("resource"), "resource");
  access.resource_type = Text(resource.find("type"), "resource.type");
  access.resource_id = Text(resource.find("id"), "resource.id");
  access.resource_properties = Object(resource.find("properties"), "resource.properties");
  access.context = Object(value.find("context"), "context");
  return access;
}

const char *KindName(iya::pep::DecisionKind kind) {
  switch (kind) {
    case iya::pep::DecisionKind::Permit:
      return "permit";
    case iya::pep::DecisionKind::Deny:
      return "deny";
    case iya::pep::DecisionKind::Unavailable:
      return "unavailable";
  }
  return "unavailable";
}

J Obligations(const std::vector<iya::pep::Obligation> &list) {
  J out = J::arr();
  for (const iya::pep::Obligation &item : list) {
    J one = J::obj();
    one.set("id", J::str(item.id));
    one.set("type", J::str(item.kind));
    one.set("properties", item.properties.type == JType::Object ? item.properties : J::obj());
    out.a.push_back(std::move(one));
  }
  return out;
}

std::string DecisionJson(const iya::pep::Decision &decision) {
  J out = J::obj();
  out.set("kind", J::str(KindName(decision.kind)));
  out.set("why", J::str(decision.why));
  out.set("httpStatus", J::integer(decision.HttpStatus()));
  out.set("obligations", Obligations(decision.obligations));
  out.set("advice", Obligations(decision.advice));
  return iya::pep::Stringify(out);
}

J Count(uint64_t value) { return J::integer(static_cast<int64_t>(value)); }

void Ms(J &out, const char *key, const std::optional<std::chrono::milliseconds> &value) {
  if (!value) return;
  out.set(key, J::integer(value->count() < 0 ? 0 : static_cast<int64_t>(value->count())));
}

std::string StatusJson(const iya::pep::Status &status) {
  J out = J::obj();
  out.set("name", J::str(status.name));
  out.set("mode", J::str(iya::pep::ModeName(status.mode)));
  out.set("application", J::str(status.application));
  out.set("registered", J::boolean(status.registered));
  out.set("running", J::boolean(status.running));
  out.set("holdsPolicy", J::boolean(status.holds_policy));
  out.set("policyCount", Count(status.policy_count));
  out.set("syncToken", J::str(status.sync_token));
  if (status.policy_revision) out.set("policyRevision", Count(*status.policy_revision));
  out.set("decisions", Count(status.decisions));
  out.set("allowed", Count(status.allowed));
  out.set("refused", Count(status.refused));
  out.set("unavailable", Count(status.unavailable));
  out.set("undischargeable", Count(status.undischargeable));
  out.set("recordsQueued", Count(status.records_queued));
  out.set("keyThumbprint", J::str(status.key_thumbprint));
  out.set("lastError", J::str(status.last_error));
  out.set("pdpUrl", J::str(status.pdp_url));
  out.set("protocolVersion", Count(status.protocol_version));
  out.set("eventStream", J::str(iya::pep::EventStreamName(status.event_stream)));
  Ms(out, "uptime", status.uptime);
  Ms(out, "sincePolicyUpdate", status.since_policy_update);
  Ms(out, "sinceLastPull", status.since_last_pull);
  Ms(out, "untilNextPull", status.until_next_pull);
  Ms(out, "sinceLastHeartbeat", status.since_last_heartbeat);
  Ms(out, "untilNextHeartbeat", status.until_next_heartbeat);
  Ms(out, "sinceLastEvent", status.since_last_event);
  out.set("catalogueToken", J::str(status.catalogue_token));
  out.set("catalogueSubjectProperties", Count(status.catalogue_subject_properties));
  out.set("pulls", Count(status.pulls));
  out.set("pullsChanged", Count(status.pulls_changed));
  out.set("pullFailures", Count(status.pull_failures));
  out.set("pullsStale", Count(status.pulls_stale));
  out.set("pullsDeferred", Count(status.pulls_deferred));
  out.set("heartbeats", Count(status.heartbeats));
  out.set("heartbeatFailures", Count(status.heartbeat_failures));
  out.set("registrations", Count(status.registrations));
  out.set("eventsReceived", Count(status.events_received));
  out.set("eventsIgnored", Count(status.events_ignored));
  out.set("recordsShipped", Count(status.records_shipped));
  out.set("recordsDropped", Count(status.records_dropped));
  out.set("permitCacheEntries", Count(status.permit_cache_entries));
  out.set("permitCacheHits", Count(status.permit_cache_hits));
  out.set("meanDecisionMicros", Count(status.mean_decision_micros));
  out.set("maxDecisionMicros", Count(status.max_decision_micros));
  return iya::pep::Stringify(out);
}

char *Thumbprint(const std::optional<std::string> &value) { return value ? Dup(*value) : nullptr; }

}  // namespace

extern "C" {

int iya_pep_http_status(int permit) { return permit ? IYA_PEP_HTTP_PERMIT : IYA_PEP_HTTP_DENY; }

int iya_pep_create(const char *config_json, const char *default_pdp_url, const char *default_application, iya_pep **out,
                   char *error, size_t error_len) {
  if (error && error_len) error[0] = '\0';
  if (!out) {
    CopyError(error, error_len, "config: no PEP");
    return -1;
  }
  *out = nullptr;
  try {
    iya::pep::J section = iya::pep::Parse(config_json ? config_json : "");
    iya::pep::PepConfig config = iya::pep::PepConfig::FromJson(section, default_pdp_url ? default_pdp_url : "",
                                                              default_application ? default_application : "");
    *out = new iya_pep(iya::pep::Pep::Create(std::move(config)));
    return 0;
  } catch (const std::exception &thrown) {
    CopyError(error, error_len, thrown.what());
    return -1;
  } catch (...) {
    CopyError(error, error_len, "config: an unexpected failure");
    return -1;
  }
}

int iya_pep_start(iya_pep *pep, char *error, size_t error_len) {
  if (error && error_len) error[0] = '\0';
  if (!pep) {
    CopyError(error, error_len, "config: no PEP");
    return -1;
  }
  try {
    pep->pep.Start();
    return 0;
  } catch (const std::exception &thrown) {
    CopyError(error, error_len, thrown.what());
    return -1;
  } catch (...) {
    CopyError(error, error_len, "start: an unexpected failure");
    return -1;
  }
}

int iya_pep_stop(iya_pep *pep) {
  if (!pep) return -1;
  try {
    pep->pep.Stop();
  } catch (...) {
    return -1;
  }
  return 0;
}

int iya_pep_decide(iya_pep *pep, const char *subject_id, const char *action, const char *resource_type,
                   const char *resource_id) {
  // Every failure is a 403, a missing PEP and anything thrown included: no
  // exception crosses into C.
  if (!pep) return IYA_PEP_HTTP_DENY;
  try {
    iya::pep::Subject subject = iya::pep::Subject::User(subject_id ? subject_id : "");
    iya::pep::Access access =
        iya::pep::Access::Of(action ? action : "", resource_type ? resource_type : "", resource_id ? resource_id : "");
    return pep->pep.Decide(subject, access).HttpStatus();
  } catch (...) {
    return IYA_PEP_HTTP_DENY;
  }
}

int iya_pep_decide_json(iya_pep *pep, const char *subject_json, const char *access_json, int *out_status,
                        char **out_decision_json) {
  // Fail closed whatever happens: the status is 403 until a decision says
  // otherwise, and nothing thrown crosses into C.
  if (out_status) *out_status = IYA_PEP_HTTP_DENY;
  if (out_decision_json) *out_decision_json = nullptr;
  iya::pep::Decision decision = iya::pep::Decision::Unavailable("no PEP");
  int result = -1;
  try {
    if (pep) {
      iya::pep::Subject subject = ReadSubject(subject_json);
      iya::pep::Access access = ReadAccess(access_json);
      decision = pep->pep.Decide(subject, access);
      result = 0;
    }
  } catch (const BadRequest &bad) {
    decision = iya::pep::Decision::Unavailable(std::string("the request: ") + bad.what());
  } catch (const std::exception &thrown) {
    decision = iya::pep::Decision::Unavailable(thrown.what());
  } catch (...) {
    decision = iya::pep::Decision::Unavailable("an unexpected failure");
  }
  if (out_status) *out_status = decision.HttpStatus();
  if (out_decision_json) {
    try {
      *out_decision_json = Dup(DecisionJson(decision));
    } catch (...) {
      *out_decision_json = nullptr;
    }
  }
  return result;
}

char *iya_pep_key_thumbprint(const iya_pep *pep) {
  if (!pep) return nullptr;
  try {
    return Dup(pep->pep.KeyThumbprint());
  } catch (...) {
    return nullptr;
  }
}

char *iya_pep_pem_thumbprint(const char *pem) {
  if (!pem) return nullptr;
  try {
    return Thumbprint(iya::pep::PemThumbprint(pem));
  } catch (...) {
    return nullptr;
  }
}

char *iya_pep_jwk_thumbprint(const char *jwk_json) {
  if (!jwk_json) return nullptr;
  try {
    return Thumbprint(iya::pep::JwkThumbprint(iya::pep::Parse(jwk_json)));
  } catch (...) {
    return nullptr;
  }
}

int iya_pep_reload_key(iya_pep *pep, int *changed, char *error, size_t error_len) {
  if (error && error_len) error[0] = '\0';
  if (changed) *changed = 0;
  if (!pep) {
    CopyError(error, error_len, "config: no PEP");
    return -1;
  }
  try {
    bool different = pep->pep.ReloadKey();
    if (changed) *changed = different ? 1 : 0;
    return 0;
  } catch (const std::exception &thrown) {
    CopyError(error, error_len, thrown.what());
    return -1;
  } catch (...) {
    CopyError(error, error_len, "key: an unexpected failure");
    return -1;
  }
}

int iya_pep_on_policy_event(iya_pep *pep, const char *event_json) {
  if (!pep || !event_json) return -1;
  try {
    return pep->pep.OnPolicyEvent(iya::pep::Parse(event_json)) ? 1 : 0;
  } catch (...) {
    return -1;
  }
}

int iya_pep_set_event_stream(iya_pep *pep, iya_pep_event_stream state) {
  if (!pep) return -1;
  iya::pep::EventStream value;
  switch (state) {
    case IYA_PEP_EVENT_STREAM_NONE:
      value = iya::pep::EventStream::None;
      break;
    case IYA_PEP_EVENT_STREAM_REQUESTED:
      value = iya::pep::EventStream::Requested;
      break;
    case IYA_PEP_EVENT_STREAM_EXCLUDED:
      value = iya::pep::EventStream::Excluded;
      break;
    case IYA_PEP_EVENT_STREAM_DOWN:
      value = iya::pep::EventStream::Down;
      break;
    default:
      return -1;
  }
  try {
    pep->pep.SetEventStream(value);
    return 0;
  } catch (...) {
    return -1;
  }
}

int iya_pep_pull_now(iya_pep *pep, char *error, size_t error_len) {
  if (error && error_len) error[0] = '\0';
  if (!pep) {
    CopyError(error, error_len, "config: no PEP");
    return -1;
  }
  try {
    pep->pep.PullNow();
    return 0;
  } catch (const std::exception &thrown) {
    CopyError(error, error_len, thrown.what());
    return -1;
  } catch (...) {
    CopyError(error, error_len, "pull: an unexpected failure");
    return -1;
  }
}

char *iya_pep_status_json(const iya_pep *pep) {
  if (!pep) return nullptr;
  try {
    return Dup(StatusJson(pep->pep.GetStatus()));
  } catch (...) {
    return nullptr;
  }
}

void iya_pep_string_free(char *value) { std::free(value); }

void iya_pep_destroy(iya_pep *pep) {
  try {
    delete pep;
  } catch (...) {
  }
}

}  // extern "C"
