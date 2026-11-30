// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "local.hpp"

#include "bodies.hpp"
#include "xml.hpp"

#include <cctype>

namespace iya::pep {
namespace {

constexpr const char *kPipNs = "urn:sts:xacml:pip:1.0";
constexpr const char *kXacmlNs = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17";
constexpr const char *kSubjectId = "urn:oasis:names:tc:xacml:1.0:subject:subject-id";
constexpr const char *kSubjectKind = "urn:sts:xacml:subject-kind";
constexpr int kMaxDesignators = 50;

std::string Escape(const std::string &text) {
  std::string out;
  for (char c : text) {
    if (c == '&') out += "&amp;";
    else if (c == '<') out += "&lt;";
    else if (c == '>') out += "&gt;";
    else if (c == '"') out += "&quot;";
    else out.push_back(c);
  }
  return out;
}

std::string Form(const std::string &name) {
  std::string out;
  static const char *hex = "0123456789ABCDEF";
  for (unsigned char c : name) {
    if (std::isalnum(c) || c == '-' || c == '.' || c == '_' || c == '*') out.push_back(static_cast<char>(c));
    else {
      out.push_back('%');
      out.push_back(hex[c >> 4]);
      out.push_back(hex[c & 15]);
    }
  }
  return out;
}

std::string KeyOf(const std::string &category, const std::string &attribute, const std::string &data_type) {
  return category + "\n" + attribute + "\n" + data_type;
}

J ParseBody(const std::string &body) {
  try {
    return Parse(body);
  } catch (const std::exception &) {
    return J::nul();
  }
}

std::string TextOf(const J &node, const char *field) {
  if (node.type != JType::Object) return {};
  const J *v = node.find(field);
  if (!v || v->type != JType::String) return {};
  return v->s;
}

std::string Unquote(const std::string &etag) {
  std::string text = etag;
  size_t a = 0;
  while (a < text.size() && std::isspace(static_cast<unsigned char>(text[a]))) a++;
  size_t b = text.size();
  while (b > a && std::isspace(static_cast<unsigned char>(text[b - 1]))) b--;
  text = text.substr(a, b - a);
  if (text.size() >= 2 && text[0] == 'W' && text[1] == '/') {
    text = text.substr(2);
    a = 0;
    while (a < text.size() && std::isspace(static_cast<unsigned char>(text[a]))) a++;
    text = text.substr(a);
  }
  while (!text.empty() && text.front() == '"') text.erase(text.begin());
  while (!text.empty() && text.back() == '"') text.pop_back();
  return text;
}

std::string RStrip(std::string text) {
  while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back()))) text.pop_back();
  return text;
}

PepError RefusalOf(const std::string &what, const HttpResult &answer) {
  J json = ParseBody(answer.body);
  std::string error = TextOf(json, "error");
  std::string description = TextOf(json, "error_description");
  return PepError("refused", RStrip(what + " answered " + std::to_string(answer.status) + " " + error + " " + description));
}

std::vector<std::pair<std::string, std::string>> Etag(const std::string &token) {
  if (token.empty()) return {};
  return {{"If-None-Match", "\"" + token + "\""}};
}

std::vector<engine::PolicyDocument> RowsOf(const J &json) {
  const J *listed = json.type == JType::Object ? json.find("policies") : nullptr;
  if (!listed || listed->type != JType::Array) throw PepError("policy", "the policy pull has no policies array");
  std::vector<engine::PolicyDocument> rows;
  for (const J &row : listed->a) {
    engine::PolicyDocument document;
    document.policy_id = TextOf(row, "policyId");
    document.kind = TextOf(row, "kind");
    document.version = TextOf(row, "version");
    if (row.type == JType::Object) {
      const J *root = row.find("isRoot");
      document.is_root = root && root->type == JType::Bool && root->b;
    }
    document.document = TextOf(row, "document");
    rows.push_back(std::move(document));
  }
  int roots = 0;
  for (const auto &row : rows)
    if (row.is_root) roots++;
  if (roots != 1) throw PepError("policy", RStrip("the pulled set has no single root policy " + TextOf(json, "rootNote")));
  return rows;
}

void Walk(const engine::XmlNode &node, const std::string &name, std::vector<const engine::XmlNode *> &out) {
  for (const engine::XmlNode *child : engine::XmlElements(node)) {
    if (child->name == name) out.push_back(child);
    Walk(*child, name, out);
  }
}

std::string Trim(const std::string &text) {
  size_t a = 0;
  while (a < text.size() && std::isspace(static_cast<unsigned char>(text[a]))) a++;
  size_t b = text.size();
  while (b > a && std::isspace(static_cast<unsigned char>(text[b - 1]))) b--;
  return text.substr(a, b - a);
}

bool HasDoctype(const std::string &text) {
  std::string upper = text;
  for (char &c : upper) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  return upper.find("<!DOCTYPE") != std::string::npos;
}

Obligation AdviceOf(const engine::Obligation &advice) {
  J properties = J::obj();
  for (const engine::Assignment &assignment : advice.assignments) {
    J *existing = properties.find(assignment.attribute_id);
    if (!existing) {
      properties.set(assignment.attribute_id, J::str(assignment.value));
    } else if (existing->type == JType::Array) {
      existing->a.push_back(J::str(assignment.value));
    } else {
      J list = J::arr();
      list.a.push_back(*existing);
      list.a.push_back(J::str(assignment.value));
      properties.set(assignment.attribute_id, std::move(list));
    }
  }
  Obligation obligation;
  obligation.id = advice.id;
  obligation.kind = advice.id;
  obligation.properties = std::move(properties);
  return obligation;
}

PipAnswers ResolveSubject(Credential &credential, const std::string &base, const Held &held, const engine::Request &request,
                          const std::string &subject_id, bool application_subject) {
  std::vector<std::string> carried;
  for (const engine::Category &category : request.categories) {
    if (category.category != engine::ACCESS_SUBJECT) continue;
    for (const engine::Attribute &attribute : category.attributes) {
      carried.push_back(category.category + "\n" + attribute.attribute_id);
    }
  }
  std::vector<engine::Designator> wanted;
  for (const engine::Designator &designator : held.subject_designators) {
    if (static_cast<int>(wanted.size()) >= kMaxDesignators) break;
    std::string key = designator.category + "\n" + designator.attribute_id;
    bool have = false;
    for (const std::string &one : carried)
      if (one == key) have = true;
    if (!have) wanted.push_back(designator);
  }
  if (wanted.empty() || subject_id.empty()) return PipAnswers();
  std::string query = PipQuery(subject_id, application_subject, wanted);
  try {
    HttpResult answer = credential.Call(Audience::Pep, "POST", base + "/xacml/pip", "application/xml", {}, &query, "application/xml");
    if (answer.status == 200) return ReadPipAnswer(answer.body);
  } catch (const PepError &) {
    return PipAnswers();
  }
  return PipAnswers();
}

}  // namespace

std::optional<std::vector<engine::AttributeValue>> PipAnswers::Resolve(const engine::Designator &designator) const {
  std::string key = KeyOf(designator.category, designator.attribute_id, designator.data_type);
  for (const auto &one : answers)
    if (one.first == key) return one.second;
  return std::nullopt;
}

std::string PipQuery(const std::string &subject_id, bool application_subject, const std::vector<engine::Designator> &designators) {
  std::string out;
  out += "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
  out += std::string("<PIPRequest xmlns=\"") + kPipNs + "\">\n";
  out += std::string("  <Request xmlns=\"") + kXacmlNs + "\" CombinedDecision=\"false\" ReturnPolicyIdList=\"false\">\n";
  out += std::string("    <Attributes Category=\"") + engine::ACCESS_SUBJECT + "\">\n";
  out += std::string("      <Attribute AttributeId=\"") + kSubjectId + "\" IncludeInResult=\"true\">\n";
  out += std::string("        <AttributeValue DataType=\"") + engine::STRING + "\">" + Escape(subject_id) + "</AttributeValue>\n";
  out += "      </Attribute>\n";
  if (application_subject) {
    out += std::string("      <Attribute AttributeId=\"") + kSubjectKind + "\" IncludeInResult=\"false\">\n";
    out += std::string("        <AttributeValue DataType=\"") + engine::STRING + "\">application</AttributeValue>\n";
    out += "      </Attribute>\n";
  }
  out += "    </Attributes>\n  </Request>\n";
  for (const engine::Designator &designator : designators) {
    out += std::string("  <AttributeDesignator xmlns=\"") + kXacmlNs + "\" Category=\"" + Escape(designator.category) +
           "\" AttributeId=\"" + Escape(designator.attribute_id) + "\" DataType=\"" + Escape(designator.data_type) +
           "\" MustBePresent=\"false\"/>\n";
  }
  out += "</PIPRequest>\n";
  return out;
}

PipAnswers ReadPipAnswer(const std::string &text) {
  PipAnswers out;
  if (HasDoctype(text)) return out;
  engine::XmlDocument document;
  std::string error;
  if (!engine::ParseXml(text, document, error)) return out;
  if (document.root.name != "PIPResponse") return out;
  std::vector<const engine::XmlNode *> attributes;
  Walk(document.root, "Attributes", attributes);
  for (const engine::XmlNode *node : attributes) {
    std::string category = engine::XmlAttr(*node, "Category").value_or("");
    for (const engine::XmlNode *attribute : engine::XmlElements(*node)) {
      if (attribute->name != "Attribute") continue;
      std::string attribute_id = engine::XmlAttr(*attribute, "AttributeId").value_or("");
      for (const engine::XmlNode *value : engine::XmlElements(*attribute)) {
        if (value->name != "AttributeValue") continue;
        std::string data_type = engine::XmlAttr(*value, "DataType").value_or(engine::STRING);
        std::string lexical = Trim(engine::XmlText(*value));
        std::string key = KeyOf(category, attribute_id, data_type);
        engine::AttributeValue item;
        item.data_type = data_type;
        item.value = lexical;
        bool found = false;
        for (auto &one : out.answers) {
          if (one.first == key) {
            one.second.push_back(std::move(item));
            found = true;
            break;
          }
        }
        if (!found) out.answers.push_back({key, {item}});
      }
    }
  }
  return out;
}

Pull PullPolicies(Credential &credential, const std::string &base, const std::string &name, const Held *held) {
  std::string policies_url = base + "/xacml/pep/policies?scope=bound-application&pep=" + Form(name);
  std::string catalogue_url = base + "/xacml/pep/authzen-catalogue";
  HttpResult policies_answer =
      credential.Call(Audience::Pep, "GET", policies_url, "application/json", Etag(held ? held->policy_token : ""), nullptr, "");
  bool keep_policies = false;
  std::vector<engine::PolicyDocument> policy_rows;
  std::string policy_token;
  if (policies_answer.status == 304 && held) {
    keep_policies = true;
  } else if (policies_answer.status == 200) {
    J json = ParseBody(policies_answer.body);
    if (json.type != JType::Object) throw PepError("policy", "the policy pull is not JSON");
    std::string sync = TextOf(json, "syncToken");
    policy_token = !sync.empty() ? sync : Unquote(policies_answer.header("ETag"));
    policy_rows = RowsOf(json);
  } else {
    throw RefusalOf("the policy pull", policies_answer);
  }

  HttpResult catalogue_answer = credential.Call(Audience::Pep, "GET", catalogue_url, "application/json",
                                               Etag(held ? held->catalogue_token : ""), nullptr, "");
  bool keep_catalogue = false;
  Catalogue catalogue;
  std::string catalogue_token;
  if (catalogue_answer.status == 304 && held) {
    keep_catalogue = true;
  } else if (catalogue_answer.status == 200) {
    J json = ParseBody(catalogue_answer.body);
    if (json.type != JType::Object) throw PepError("policy", "the catalogue pull is not JSON");
    std::string sync = TextOf(json, "syncToken");
    catalogue_token = !sync.empty() ? sync : Unquote(catalogue_answer.header("ETag"));
    Refusal refusal;
    if (!Catalogue::FromPull(json, catalogue, &refusal)) {
      throw PepError("policy", std::string("the catalogue was refused: ") + refusal.code + " " + refusal.message);
    }
  } else {
    throw RefusalOf("the catalogue pull", catalogue_answer);
  }

  Pull pull;
  if (keep_policies && keep_catalogue) return pull;
  Held next;
  if (!keep_policies) {
    engine::CompileError error;
    engine::Policies compiled = engine::Policies::Compile(policy_rows, &error);
    if (!compiled.compiled()) throw PepError("policy", "the pulled set does not compile: " + error.Display());
    next.policies = std::move(compiled);
    next.policy_token = policy_token;
  } else {
    next.policies = held->policies;
    next.policy_token = held->policy_token;
  }
  if (!keep_catalogue) {
    next.catalogue = std::move(catalogue);
    next.catalogue_token = catalogue_token;
  } else {
    next.catalogue = held->catalogue;
    next.catalogue_token = held->catalogue_token;
  }
  next.subject_designators = next.policies.Designators(engine::ACCESS_SUBJECT);
  pull.changed = true;
  pull.held = std::move(next);
  return pull;
}

Made DecideLocal(Credential &credential, const std::string &base, const Held &held, const J &body, const Trusted &trusted,
                 const std::string &subject_id, bool application_subject, int64_t now_seconds) {
  MapResult mapped = MapEvaluation(body, held.catalogue, trusted);
  if (!mapped.ok) {
    Made made;
    made.decision = Decision::Deny("the evaluation was refused (" + std::string(mapped.refusal.code) + "): " + mapped.refusal.message);
    return made;
  }
  PipAnswers pip = ResolveSubject(credential, base, held, mapped.mapped.request, subject_id, application_subject);
  engine::Response response = held.policies.Evaluate(mapped.mapped.request, now_seconds, pip);
  const std::vector<std::string> *supported =
      mapped.mapped.supported_obligations ? &*mapped.mapped.supported_obligations : nullptr;
  Outcome result = MakeOutcome(response, supported, held.catalogue.obligations_profile);
  Made made;
  made.outcome = result;
  if (result.fault) {
    made.decision = Decision::Unavailable(result.why);
  } else if (result.decision) {
    std::vector<Obligation> obligations;
    for (const Handed &handed : result.handed) {
      if (auto obligation = ObligationFrom(handed.obligation)) obligations.push_back(*obligation);
    }
    std::vector<Obligation> advice;
    for (const engine::Obligation &item : response.advice) advice.push_back(AdviceOf(item));
    made.decision = Decision::Permit(std::move(obligations), std::move(advice));
  } else {
    made.decision = Decision::Deny(result.why);
  }
  return made;
}

}  // namespace iya::pep
