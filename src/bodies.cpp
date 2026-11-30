// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "bodies.hpp"

namespace iya::pep {
namespace {

J ParseBody(const std::string &body) {
  if (body.empty()) return J::nul();
  try {
    return Parse(body);
  } catch (const std::exception &) {
    return J::nul();
  }
}

}  // namespace

std::string RootOf(const std::string &property) {
  auto dot = property.find('.');
  if (dot == std::string::npos) return property;
  return property.substr(0, dot);
}

J EvaluationBody(const Subject &subject, const Access &access, const std::string &application,
                 const std::vector<std::string> *supported) {
  J subject_json = J::obj();
  subject_json.set("type", J::str(subject.kind));
  subject_json.set("id", J::str(subject.id));
  if (subject.properties.type == JType::Object && !subject.properties.o.empty()) {
    subject_json.set("properties", subject.properties);
  }
  J action = J::obj();
  action.set("name", J::str(access.action));
  if (access.action_properties.type == JType::Object && !access.action_properties.o.empty()) {
    action.set("properties", access.action_properties);
  }
  J resource = J::obj();
  resource.set("type", J::str(access.resource_type));
  resource.set("id", J::str(access.resource_id));
  if (access.resource_properties.type == JType::Object && !access.resource_properties.o.empty()) {
    resource.set("properties", access.resource_properties);
  }
  J context = J::obj();
  if (access.context.type == JType::Object) {
    for (const auto &kv : access.context.o) context.set(kv.first, kv.second);
  }
  context.set("application", J::str(application));
  context.erase("supported_obligations");
  if (supported && !supported->empty()) {
    J list = J::arr();
    for (const std::string &one : *supported) list.a.push_back(J::str(one));
    context.set("supported_obligations", std::move(list));
  }
  J body = J::obj();
  body.set("subject", std::move(subject_json));
  body.set("action", std::move(action));
  body.set("resource", std::move(resource));
  body.set("context", std::move(context));
  return body;
}

std::optional<Obligation> ObligationFrom(const J &value) {
  if (value.type != JType::Object) return std::nullopt;
  const J *id = value.find("id");
  if (!id || id->type != JType::String) return std::nullopt;
  Obligation obligation;
  obligation.id = id->s;
  const J *kind = value.find("type");
  obligation.kind = kind && kind->type == JType::String ? kind->s : "custom";
  const J *properties = value.find("properties");
  obligation.properties = properties && properties->type == JType::Object ? *properties : J::obj();
  return obligation;
}

std::optional<Obligation> AdviceFrom(const J &value) {
  if (value.type != JType::Object) return std::nullopt;
  const J *id = value.find("id");
  if (!id || id->type != JType::String) return std::nullopt;
  J properties = J::obj();
  const J *attributes = value.find("attributes");
  if (attributes && attributes->type == JType::Array) {
    for (const J &attribute : attributes->a) {
      if (attribute.type != JType::Object) continue;
      const J *name = attribute.find("id");
      if (!name || name->type != JType::String) continue;
      const J *raw = attribute.find("value");
      if (!raw || raw->type == JType::Null) continue;
      std::string text = raw->type == JType::String ? raw->s : Stringify(*raw);
      J *existing = properties.find(name->s);
      if (!existing) {
        properties.set(name->s, J::str(text));
      } else if (existing->type == JType::Array) {
        existing->a.push_back(J::str(text));
      } else {
        J list = J::arr();
        list.a.push_back(*existing);
        list.a.push_back(J::str(text));
        properties.set(name->s, std::move(list));
      }
    }
  }
  Obligation obligation;
  obligation.id = id->s;
  obligation.kind = id->s;
  obligation.properties = std::move(properties);
  return obligation;
}

std::optional<FreshRoots> PullSubjectRoots(Credential &credential, const std::string &base, const std::string &token) {
  std::string url = base + "/xacml/pep/authzen-catalogue";
  std::vector<std::pair<std::string, std::string>> extra;
  if (!token.empty()) extra.emplace_back("If-None-Match", "\"" + token + "\"");
  HttpResult answer = credential.Call(Audience::Pep, "GET", url, "application/json", extra, nullptr, "");
  if (answer.status == 304 && !token.empty()) return std::nullopt;
  if (answer.status != 200) throw PepError("refused", "the catalogue pull answered " + std::to_string(answer.status));
  J json = ParseBody(answer.body);
  if (json.type != JType::Object) throw PepError("policy", "the catalogue pull is not JSON");
  const J *rows = json.find("rows");
  if (!rows || rows->type != JType::Array) throw PepError("policy", "the catalogue pull has no rows array");
  FreshRoots fresh;
  for (const J &row : rows->a) {
    if (row.type == JType::Object) {
      const J *object = row.find("object");
      const J *property = row.find("property");
      if (object && object->type == JType::String && object->s == "subject" && property && property->type == JType::String) {
        fresh.roots.insert(RootOf(property->s));
      }
    }
  }
  const J *sync = json.find("syncToken");
  fresh.token = sync && sync->type == JType::String ? sync->s : "";
  return fresh;
}

}  // namespace iya::pep
