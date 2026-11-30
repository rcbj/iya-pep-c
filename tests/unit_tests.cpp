// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "harness.hpp"
#include "stub.hpp"

#include "authzen.hpp"
#include "b64.hpp"
#include "bodies.hpp"
#include "iya/pep.hpp"
#include "key.hpp"
#include "local.hpp"
#include "records.hpp"
#include "xacml.hpp"
#include "xml.hpp"

#include <cstring>
#include <stdexcept>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <fstream>
#include <iostream>
#include <sstream>

using namespace iya::pep;
using namespace iya::pep::testing;

namespace {

std::string Source(const std::string &rel) { return std::string(IYA_PEP_SOURCE_DIR) + "/" + rel; }

std::string ReadAll(const std::string &path) {
  std::ifstream in(path);
  std::ostringstream out;
  out << in.rdbuf();
  if (!in) Fail("could not read " + path);
  return out.str();
}

const char *kInteger = "http://www.w3.org/2001/XMLSchema#integer";
const char *kBoolean = "http://www.w3.org/2001/XMLSchema#boolean";
const char *kDateTime = "http://www.w3.org/2001/XMLSchema#dateTime";
const char *kDayTime = "http://www.w3.org/2001/XMLSchema#dayTimeDuration";
const char *kYearMonth = "http://www.w3.org/2001/XMLSchema#yearMonthDuration";
const char *kBase64 = "http://www.w3.org/2001/XMLSchema#base64Binary";
const char *kIp = "urn:oasis:names:tc:xacml:2.0:data-type:ipAddress";
const char *kX500 = "urn:oasis:names:tc:xacml:1.0:data-type:x500Name";
const char *kRfc822 = "urn:oasis:names:tc:xacml:1.0:data-type:rfc822Name";
const char *kSupplied = "urn:sts:xacml:authzen:supplied";

const char *kFixed[] = {
    "urn:oasis:names:tc:xacml:1.0:subject:subject-id",
    "urn:sts:xacml:authzen:subject-type",
    "urn:oasis:names:tc:xacml:1.0:action:action-id",
    "urn:oasis:names:tc:xacml:1.0:resource:resource-id",
    "urn:sts:xacml:authzen:resource-type",
    "urn:sts:xacml:protocol",
    "urn:sts:xacml:realm",
    "urn:sts:xacml:authzen:caller",
    "urn:sts:xacml:authzen:application",
    kSupplied,
};

bool FixedId(const std::string &id) {
  for (const char *one : kFixed)
    if (id == one) return true;
  return false;
}

std::string What(const J &cs) {
  std::string text = Str(cs, "what");
  return text.empty() ? "?" : text;
}

std::string CodeOf(const J &cs) { return Str(cs, "code"); }

engine::Decision DecisionOf(const std::string &name) {
  if (name == "Permit") return engine::Decision::Permit;
  if (name == "Deny") return engine::Decision::Deny;
  if (name == "NotApplicable") return engine::Decision::NotApplicable;
  return engine::Decision::Indeterminate;
}

Trusted TrustedFacts() {
  Trusted trusted;
  trusted.realm = "acme";
  trusted.caller = "cn=pep-1,ou=users,dc=acme";
  trusted.application = "portal";
  return trusted;
}

J Table() { return Parse(ReadAll(Source("src/test/resources/authzen/authzen_cases.json"))); }

std::vector<std::string> SuppliedOf(const engine::Request &request) {
  std::vector<std::string> out;
  for (const auto &category : request.categories)
    for (const auto &attribute : category.attributes)
      if (attribute.attribute_id == kSupplied)
        for (const auto &value : attribute.values) out.push_back(value.value);
  return out;
}

J MappedOf(const engine::Request &request) {
  J out = J::arr();
  for (const auto &category : request.categories) {
    for (const auto &attribute : category.attributes) {
      if (FixedId(attribute.attribute_id)) continue;
      J one = J::obj();
      one.set("attributeId", J::str(attribute.attribute_id));
      J values = J::arr();
      for (const auto &value : attribute.values) values.a.push_back(J::str(value.value));
      one.set("values", std::move(values));
      out.a.push_back(std::move(one));
    }
  }
  return out;
}

Catalogue RowsOf(const J &table) {
  Catalogue catalogue;
  const J *rows = table.find("rows");
  CHECK(rows && rows->type == JType::Array);
  for (const J &value : rows->a) {
    Row row;
    Refusal err;
    CHECK_MSG(Row::Read(value, row, &err), err.message);
    catalogue.rows.push_back(std::move(row));
  }
  return catalogue;
}

TEST(an_ec_key_signs_es256_with_a_64_byte_signature) {
  uint8_t secret[32];
  std::memset(secret, 7, sizeof secret);
  SigningKey key = SigningKey::FromPem(EcPemFromSecret(secret, sizeof secret));
  CHECK(std::string(key.Alg()) == "ES256");
  J header = J::obj();
  header.set("typ", J::str("JWT"));
  J claims = J::obj();
  claims.set("a", J::integer(1));
  std::string jws = key.Jws(header, claims);
  size_t first = jws.find('.');
  size_t second = jws.find('.', first + 1);
  CHECK(first != std::string::npos && second != std::string::npos && jws.find('.', second + 1) == std::string::npos);
  std::vector<uint8_t> sig = B64URLDecode(jws.substr(second + 1), "sig");
  CHECK(sig.size() == 64);
  std::vector<uint8_t> header_raw = B64URLDecode(jws.substr(0, first), "hdr");
  J got = Parse(std::string(header_raw.begin(), header_raw.end()));
  CHECK(Str(got, "alg") == "ES256");
  auto thumb = JwkThumbprint(key.Jwk());
  CHECK(thumb && *thumb == key.Thumbprint());
}

TEST(a_pem_thumbprint_is_the_keys) {
  uint8_t secret[32];
  std::memset(secret, 7, sizeof secret);
  std::string pem = EcPemFromSecret(secret, sizeof secret);
  SigningKey key = SigningKey::FromPem(pem);
  auto thumb = PemThumbprint(pem);
  CHECK(thumb && *thumb == key.Thumbprint());
  CHECK(!PemThumbprint("garbage"));
}

TEST(a_small_rsa_key_and_garbage_are_refused) {
  std::string pem = RsaPem(1024);
  bool threw = false;
  try {
    SigningKey::FromPem(pem);
  } catch (const PepError &error) {
    threw = true;
    CHECK_MSG(error.message.find("1024") != std::string::npos, error.message);
  }
  CHECK(threw);
  try {
    SigningKey::FromPem("not a key");
    Fail("garbage was accepted");
  } catch (const PepError &error) {
    CHECK(std::string(error.code) == "config");
  }
}

TEST(an_rsa_key_signs_rs256_and_has_a_stable_thumbprint) {
  SigningKey key = SigningKey::FromPem(RsaPem(2048));
  CHECK(std::string(key.Alg()) == "RS256");
  auto thumb = JwkThumbprint(key.Jwk());
  CHECK(thumb && *thumb == key.Thumbprint());
}

TEST(numbers_read_as_javascript_writes_them) {
  CHECK(NumberText(1.0) == "1");
  CHECK(NumberText(1.5) == "1.5");
  CHECK(NumberText(-0.25) == "-0.25");
  CHECK(NumberText(1e21) == "1e+21");
  CHECK(NumberText(1e20) == "100000000000000000000");
  CHECK(NumberText(1.5e-7) == "1.5e-7");
  CHECK(NumberText(0.000001) == "0.000001");
  CHECK(NumberText(123.456) == "123.456");
  auto three = Lexical(kInteger, J::floating(3.0));
  CHECK(three && *three == "3");
  CHECK(!Lexical(kInteger, J::floating(1.5)));
  CHECK(!Lexical(kInteger, J::integer(9007199254740993LL)));
  CHECK(!Lexical(engine::STRING, J::integer(3)));
  auto yes = Lexical(kBoolean, J::boolean(true));
  CHECK(yes && *yes == "true");
}

TEST(keys_follow_object_keys_order) {
  J value = J::obj();
  value.set("b", J::integer(1));
  value.set("10", J::integer(1));
  value.set("a", J::integer(1));
  value.set("2", J::integer(1));
  value.set("01", J::integer(1));
  std::vector<std::string> keys = KeysInJsOrder(value);
  CHECK(keys.size() == 5);
  CHECK(keys[0] == "2" && keys[1] == "10" && keys[2] == "b" && keys[3] == "a" && keys[4] == "01");
}

TEST(lexical_forms_parse_by_the_engines_rules) {
  CHECK(LexicallyValid(kDateTime, "2026-01-02T03:04:05Z"));
  CHECK(!LexicallyValid(kDateTime, "2026-13-02T03:04:05Z"));
  CHECK(LexicallyValid(kDayTime, "P1DT2H"));
  CHECK(!LexicallyValid(kDayTime, "P1DT"));
  CHECK(LexicallyValid(kYearMonth, "-P1Y2M"));
  CHECK(!LexicallyValid(kYearMonth, "P"));
  CHECK(LexicallyValid(kBase64, "AAA="));
  CHECK(!LexicallyValid(kBase64, "A==="));
  CHECK(LexicallyValid(kIp, "[::1]:443"));
  CHECK(!LexicallyValid(kIp, "[::1"));
  CHECK(LexicallyValid(kX500, "cn=a\\,b,o=x"));
  CHECK(!LexicallyValid(kX500, "=a"));
  CHECK(LexicallyValid(kRfc822, "a@example.com"));
  CHECK(!LexicallyValid(kRfc822, "a@"));
}

TEST(agrees_with_the_shared_authzen_table) {
  J table = Table();
  std::vector<std::string> failures;
  size_t catalogue_passed = 0;
  const J *catalogue = table.find("catalogue");
  CHECK(catalogue && catalogue->type == JType::Array);
  for (const J &cs : catalogue->a) {
    Row row;
    Refusal err;
    std::string got;
    if (!Row::Read(cs.find("value") ? *cs.find("value") : J::nul(), row, &err)) got = err.code ? err.code : "";
    std::string want = CodeOf(cs);
    if (got == want) catalogue_passed++;
    else failures.push_back("catalogue " + What(cs) + ": code " + got + ", want " + want);
  }
  size_t requests_passed = 0;
  Catalogue rows = RowsOf(table);
  const J *requests = table.find("requests");
  CHECK(requests && requests->type == JType::Array);
  for (const J &cs : requests->a) {
    size_t before = failures.size();
    const J *body = cs.find("body");
    MapResult mapped = MapEvaluation(body ? *body : J::nul(), rows, TrustedFacts());
    std::string want = CodeOf(cs);
    if (mapped.ok && !want.empty()) failures.push_back("request " + What(cs) + ": accepted, want " + want);
    else if (!mapped.ok && std::string(mapped.refusal.code) != want)
      failures.push_back("request " + What(cs) + ": code " + mapped.refusal.code + ", want " + want + " (" +
                         mapped.refusal.message + ")");
    else if (!mapped.ok && mapped.refusal.status != 400)
      failures.push_back("request " + What(cs) + ": status " + std::to_string(mapped.refusal.status) + ", want 400");
    if (mapped.ok) {
      const J *expected_supplied = cs.find("supplied");
      if (expected_supplied) {
        J got = J::arr();
        for (const std::string &one : SuppliedOf(mapped.mapped.request)) got.a.push_back(J::str(one));
        if (!JEq(got, *expected_supplied))
          failures.push_back("request " + What(cs) + ": supplied " + Stringify(got) + ", want " +
                             Stringify(*expected_supplied));
      }
      const J *expected_attributes = cs.find("attributes");
      if (expected_attributes) {
        J got = MappedOf(mapped.mapped.request);
        if (!JEq(got, *expected_attributes))
          failures.push_back("request " + What(cs) + ": attributes " + Stringify(got) + ", want " +
                             Stringify(*expected_attributes));
      }
    }
    if (failures.size() == before) requests_passed++;
  }
  size_t obligations_passed = 0;
  const J *obligations = table.find("obligations");
  CHECK(obligations && obligations->type == JType::Array);
  for (const J &cs : obligations->a) {
    const J *said = cs.find("answer");
    CHECK(said);
    engine::Response response;
    response.decision = DecisionOf(Str(*said, "decision"));
    response.status_code = engine::STATUS_OK;
    const J *listed = said->find("obligations");
    if (listed && listed->type == JType::Array) {
      for (const J &one : listed->a) {
        engine::Obligation obligation;
        obligation.id = Str(one, "id");
        const J *assignments = one.find("assignments");
        if (assignments && assignments->type == JType::Array) {
          for (const J &assignment : assignments->a) {
            engine::Assignment item;
            item.attribute_id = Str(assignment, "attributeId");
            item.data_type = engine::STRING;
            item.value = Str(assignment, "value");
            obligation.assignments.push_back(std::move(item));
          }
        }
        response.obligations.push_back(std::move(obligation));
      }
    }
    std::vector<std::string> supported;
    const J *supported_json = cs.find("supported");
    const std::vector<std::string> *supported_ptr = nullptr;
    if (supported_json && supported_json->type == JType::Array) {
      for (const J &item : supported_json->a)
        if (item.type == JType::String) supported.push_back(item.s);
      supported_ptr = &supported;
    }
    const J *profile = cs.find("profile");
    Outcome got = MakeOutcome(response, supported_ptr, profile && profile->type == JType::Bool && profile->b);
    const J *expect = cs.find("expect");
    CHECK(expect);
    std::vector<std::string> wrong;
    const J *want_decision = expect->find("decision");
    if (!want_decision || want_decision->type != JType::Bool || got.decision != want_decision->b)
      wrong.push_back("decision");
    const J *want_handed = expect->find("handed");
    bool handed_ok = want_handed && want_handed->type == JType::Array && want_handed->a.size() == got.handed.size();
    if (handed_ok) {
      for (size_t i = 0; i < got.handed.size(); i++)
        if (want_handed->a[i].type != JType::String || want_handed->a[i].s != got.handed[i].kind) handed_ok = false;
    }
    if (!handed_ok) wrong.push_back("handed");
    const J *want_problems = expect->find("problems");
    if (!want_problems || want_problems->type != JType::Int ||
        static_cast<uint64_t>(want_problems->i) != got.obligation_problems.size())
      wrong.push_back("problems");
    for (size_t i = 0; i < got.handed.size(); i++) {
      const J &object = got.handed[i].obligation;
      bool shaped = Str(object, "id") == "obligation-" + std::to_string(i + 1) && Str(object, "type") == got.handed[i].kind &&
                    object.find("properties") && object.find("properties")->type == JType::Object;
      if (!shaped) wrong.push_back("shape");
    }
    if (wrong.empty()) obligations_passed++;
    else {
      std::string joined;
      for (const std::string &one : wrong) {
        if (!joined.empty()) joined += "; ";
        joined += one;
      }
      failures.push_back("obligations " + What(cs) + ": " + joined);
    }
  }
  std::cerr << "authzen_cases: catalogue " << catalogue_passed << "/" << catalogue->a.size() << ", requests "
            << requests_passed << "/" << requests->a.size() << ", obligations " << obligations_passed << "/"
            << obligations->a.size() << "; binding skipped (token exchange)\n";
  if (!failures.empty()) {
    std::ostringstream os;
    os << failures.size() << " mismatch(es)\n";
    for (const std::string &one : failures) os << one << "\n";
    Fail(os.str());
  }
}

TEST(hands_a_step_up_in_the_services_shape) {
  engine::Response response;
  response.decision = engine::Decision::Permit;
  response.status_code = engine::STATUS_OK;
  engine::Obligation obligation;
  obligation.id = "urn:sts:xacml:authzen:obligation:step-up";
  for (auto item : {std::pair<const char *, const char *>{"urn:sts:xacml:authzen:acr_value", "urn:acr:loa2"},
                    {"amr_values", "pwd"},
                    {"amr_values", "otp"}}) {
    engine::Assignment assignment;
    assignment.attribute_id = item.first;
    assignment.data_type = engine::STRING;
    assignment.value = item.second;
    obligation.assignments.push_back(std::move(assignment));
  }
  response.obligations.push_back(std::move(obligation));
  std::vector<std::string> supported = {"step-up"};
  Outcome got = MakeOutcome(response, &supported, true);
  CHECK(got.decision && !got.fault);
  CHECK(got.handed.size() == 1);
  J want = Parse("{\"id\":\"obligation-1\",\"type\":\"step-up\",\"properties\":{\"acr_value\":\"urn:acr:loa2\",\"amr_values\":[\"pwd\",\"otp\"]}}");
  CHECK_MSG(JEq(got.handed[0].obligation, want), Stringify(got.handed[0].obligation));
  Outcome refused = MakeOutcome(response, &supported, false);
  CHECK(!refused.decision && refused.handed.empty());
  CHECK(refused.undischargeable.size() == 1);
  CHECK(refused.undischargeable[0] == "urn:sts:xacml:authzen:obligation:step-up");
}

TEST(builds_the_request_the_container_builds) {
  Catalogue catalogue = RowsOf(Table());
  J body = Parse(
      "{\"subject\":{\"type\":\"user\",\"id\":\"alice\",\"properties\":{\"clearance\":4}},\"action\":{\"name\":\"read\"},"
      "\"resource\":{\"type\":\"document\",\"id\":\"doc-1\"},\"context\":{\"application\":\"portal\",\"source_ip\":\"192.0.2.25\"}}");
  MapResult mapped = MapEvaluation(body, catalogue, TrustedFacts());
  CHECK_MSG(mapped.ok, mapped.refusal.message);
  const engine::Request &request = mapped.mapped.request;
  CHECK(request.return_policy_id_list && !request.combined_decision);
  CHECK(request.categories.size() == 4);
  auto ids = [](const engine::Category &category) {
    std::vector<std::string> out;
    for (const auto &attribute : category.attributes) out.push_back(attribute.attribute_id);
    return out;
  };
  CHECK(request.categories[0].category == engine::ACCESS_SUBJECT);
  auto subject = ids(request.categories[0]);
  CHECK(subject.size() == 3 && subject[0] == "urn:oasis:names:tc:xacml:1.0:subject:subject-id" &&
        subject[1] == "urn:sts:xacml:authzen:subject-type" && subject[2] == "urn:example:clearance");
  CHECK(request.categories[1].category == engine::ACTION);
  auto action = ids(request.categories[1]);
  CHECK(action.size() == 1 && action[0] == "urn:oasis:names:tc:xacml:1.0:action:action-id");
  CHECK(request.categories[2].category == engine::RESOURCE);
  auto resource = ids(request.categories[2]);
  CHECK(resource.size() == 2 && resource[0] == "urn:oasis:names:tc:xacml:1.0:resource:resource-id" &&
        resource[1] == "urn:sts:xacml:authzen:resource-type");
  CHECK(request.categories[3].category == engine::ENVIRONMENT);
  auto environment = ids(request.categories[3]);
  CHECK(environment.size() == 6);
  CHECK(environment[0] == "urn:sts:xacml:protocol" && environment[1] == "urn:sts:xacml:realm" &&
        environment[2] == "urn:sts:xacml:authzen:caller" && environment[3] == "urn:sts:xacml:authzen:application" &&
        environment[4] == kSupplied && environment[5] == "urn:example:source-ip");
  for (const auto &category : request.categories)
    for (const auto &attribute : category.attributes) CHECK(attribute.include_in_result && !attribute.issuer);
  const engine::Attribute *clearance = nullptr;
  for (const auto &attribute : request.categories[0].attributes)
    if (attribute.attribute_id == "urn:example:clearance") clearance = &attribute;
  CHECK(clearance && clearance->values.size() == 1);
  CHECK(clearance->values[0].data_type == kInteger && clearance->values[0].value == "4");
  Trusted bare;
  bare.caller = "c";
  J small = Parse("{\"subject\":{\"type\":\"user\",\"id\":\"a\"},\"action\":{\"name\":\"r\"},\"resource\":{\"type\":\"d\",\"id\":\"1\"}}");
  MapResult bare_mapped = MapEvaluation(small, catalogue, bare);
  CHECK(bare_mapped.ok);
  const engine::Attribute *realm = nullptr;
  for (const auto &category : bare_mapped.mapped.request.categories) {
    if (category.category.size() < 12 || category.category.compare(category.category.size() - 12, 12, ":environment") != 0)
      continue;
    for (const auto &attribute : category.attributes)
      if (attribute.attribute_id == "urn:sts:xacml:realm") realm = &attribute;
  }
  CHECK(realm && realm->values.empty());
  J other = Parse(
      "{\"subject\":{\"type\":\"user\",\"id\":\"a\"},\"action\":{\"name\":\"r\"},\"resource\":{\"type\":\"d\",\"id\":\"1\"},"
      "\"context\":{\"application\":\"other\"}}");
  MapResult refusal = MapEvaluation(other, catalogue, TrustedFacts());
  CHECK(!refusal.ok);
  CHECK(refusal.refusal.status == 403 && std::string(refusal.refusal.code) == "STS-AUTHZEN-0025");
}

TEST(reads_a_pulled_catalogue) {
  J body = Parse(
      "{\"rows\":[{\"object\":\"resource\",\"property\":\"x\",\"attributeId\":\"u:1\"},{\"object\":\"resource\","
      "\"property\":\"x\",\"attributeId\":\"u:2\"},{\"object\":\"subject\",\"property\":\"r\",\"attributeId\":"
      "\"urn:sts:xacml:role\"}],\"settings\":{\"obligationsProfile\":true}}");
  Catalogue catalogue;
  Refusal err;
  CHECK(Catalogue::FromPull(body, catalogue, &err));
  CHECK(catalogue.rows.size() == 1);
  CHECK(catalogue.rows[0].attribute_id == "u:1");
  CHECK(catalogue.obligations_profile);
  Catalogue empty;
  CHECK(Catalogue::FromPull(Parse("{\"rows\":[]}"), empty, &err));
  CHECK(!empty.obligations_profile);
  Catalogue none;
  CHECK(!Catalogue::FromPull(Parse("{}"), none, &err));
}

TEST(an_fga_application_gets_the_services_two_facts) {
  Catalogue catalogue;
  Refusal err;
  CHECK(Catalogue::FromPull(Parse("{\"rows\":[],\"settings\":{},\"fgaApplications\":[\"portal\"]}"), catalogue, &err));
  CHECK(catalogue.fga_applications.size() == 1 && catalogue.fga_applications[0] == "portal");
  J body = Parse(
      "{\"subject\":{\"type\":\"user\",\"id\":\"alice\"},\"action\":{\"name\":\"read\"},\"resource\":{\"type\":\"doc\",\"id\":\"1\"}}");
  MapResult plain = MapEvaluation(body, catalogue, TrustedFacts());
  Trusted fga_trusted = TrustedFacts();
  fga_trusted.fga = true;
  MapResult fga = MapEvaluation(body, catalogue, fga_trusted);
  CHECK(plain.ok && fga.ok);
  auto find = [](const engine::Request &request, const char *category, const char *id) -> const engine::Attribute * {
    for (const auto &one : request.categories)
      if (one.category == category)
        for (const auto &attribute : one.attributes)
          if (attribute.attribute_id == id) return &attribute;
    return nullptr;
  };
  CHECK(find(plain.mapped.request, engine::RESOURCE, "urn:sts:xacml:fga:application") == nullptr);
  const engine::Attribute *application = find(fga.mapped.request, engine::RESOURCE, "urn:sts:xacml:fga:application");
  CHECK(application && application->values.size() == 1 && application->values[0].value == "portal");
  const engine::Attribute *stage = find(fga.mapped.request, engine::ENVIRONMENT, "urn:sts:xacml:fga:stage");
  CHECK(stage && stage->values.size() == 1 && stage->values[0].value == "access");
  const engine::Category *resource = nullptr;
  for (const auto &category : fga.mapped.request.categories)
    if (category.category == engine::RESOURCE) resource = &category;
  CHECK(resource && !resource->attributes.empty());
  CHECK(resource->attributes.back().attribute_id == "urn:sts:xacml:fga:application");
}

TEST(every_row_of_the_table_is_enforced_deny_biased) {
  J table = Parse(ReadAll(Source("src/test/resources/corpus/enforcement.json")));
  const J *cases = table.find("cases");
  CHECK(cases && cases->type == JType::Array && cases->a.size() == 7);
  std::vector<std::string> wrong;
  for (size_t i = 0; i < cases->a.size(); i++) {
    const J &cs = cases->a[i];
    engine::Response response;
    response.decision = DecisionOf(Str(cs, "decision"));
    const J *obligations = cs.find("obligations");
    if (obligations && obligations->type == JType::Array) {
      for (const J &one : obligations->a) {
        engine::Obligation obligation;
        if (one.type == JType::String) obligation.id = one.s;
        response.obligations.push_back(std::move(obligation));
      }
    }
    response.status_code = Str(cs, "decision") == "Indeterminate"
                               ? "urn:oasis:names:tc:xacml:1.0:status:missing-attribute"
                               : engine::STATUS_OK;
    Outcome got = MakeOutcome(response, nullptr, false);
    const J *want = cs.find("deny-biased");
    if (!want || want->type != JType::Bool || got.decision != want->b)
      wrong.push_back("case " + std::to_string(i) + " allowed " + (got.decision ? "true" : "false"));
  }
  if (!wrong.empty()) {
    std::ostringstream os;
    for (const std::string &one : wrong) os << one << "\n";
    Fail(os.str());
  }
}

TEST(only_a_processing_or_syntax_error_is_a_fault) {
  auto indeterminate = [](const char *status) {
    engine::Response response;
    response.decision = engine::Decision::Indeterminate;
    response.status_code = status;
    return response;
  };
  Outcome missing = MakeOutcome(indeterminate("urn:oasis:names:tc:xacml:1.0:status:missing-attribute"), nullptr, false);
  CHECK(!missing.decision && !missing.fault);
  for (const char *status : {"urn:oasis:names:tc:xacml:1.0:status:processing-error",
                             "urn:oasis:names:tc:xacml:1.0:status:syntax-error"}) {
    Outcome got = MakeOutcome(indeterminate(status), nullptr, false);
    CHECK_MSG(!got.decision && got.fault, status);
  }
}

TEST(a_section_reads_with_defaults_and_refuses_unknown_members) {
  PepConfig config = PepConfig::FromJson(Parse("{\"name\":\"pep-1\",\"assertionKey\":\"/k.pem\"}"),
                                         "https://sts.example/realm/r1/", "app");
  CHECK(config.mode == Mode::Local);
  PepConfig central = PepConfig::FromJson(
      Parse("{\"name\":\"pep-1\",\"assertionKey\":\"/k.pem\",\"mode\":\"central\"}"), "https://sts.example/realm/r1/", "app");
  CHECK(central.client_id == kDefaultClientId);
  CHECK(central.Base() == "https://sts.example/realm/r1");
  CHECK(central.Realm() == "r1");
  CHECK(central.fallback_poll_ms == 300000);
  try {
    PepConfig::FromJson(Parse("{\"name\":\"p\",\"assertionKey\":\"k\",\"polIntervalMs\":5}"), "https://s", "a");
    Fail("unknown member was accepted");
  } catch (const PepError &error) {
    CHECK_MSG(error.message.find("polIntervalMs") != std::string::npos, error.message);
  }
}

TEST(bad_values_are_refused) {
  auto base = [](const char *extra) {
    J value = Parse("{\"name\":\"pep-1\",\"assertionKey\":\"/k.pem\",\"mode\":\"central\"}");
    J more = Parse(extra);
    for (const auto &kv : more.o) value.set(kv.first, kv.second);
    return PepConfig::FromJson(value, "https://sts.example", "app");
  };
  auto refused = [&](const char *extra) {
    try {
      base(extra);
      return false;
    } catch (const PepError &) {
      return true;
    }
  };
  CHECK(refused("{\"mode\":\"remote\"}"));
  CHECK(refused("{\"name\":\"a b\"}"));
  CHECK(refused("{\"pdpUrl\":\"ftp://x\"}"));
  CHECK(refused("{\"pollIntervalMs\":10}"));
  CHECK(refused("{\"permitCacheMs\":120000}"));
  CHECK(refused("{\"application\":\"\"}"));
  CHECK(PepConfig::FromJson(Parse("{\"name\":\"p\",\"assertionKey\":\"k\",\"mode\":\"central\"}"), "https://sts.example", "a")
            .Realm()
            .empty());
}

TEST(a_permit_is_200_and_everything_else_403) {
  CHECK(Decision::Permit().HttpStatus() == 200);
  CHECK(Decision::Deny("no").HttpStatus() == 403);
  CHECK(Decision::Unavailable("down").HttpStatus() == 403);
}

TEST(the_body_carries_the_bound_application_and_no_empty_properties) {
  Access access = Access::Of("read", "document", "42");
  access.context.set("application", J::str("someone-else"));
  access.context.set("ip", J::str("10.0.0.1"));
  std::vector<std::string> supported = {"step-up"};
  J body = EvaluationBody(Subject::User("alice"), access, "app-a", &supported);
  CHECK(Str(*body.find("context"), "application") == "app-a");
  CHECK(Str(*body.find("context"), "ip") == "10.0.0.1");
  const J *listed = body.find("context")->find("supported_obligations");
  CHECK(listed && listed->type == JType::Array && listed->a.size() == 1 && listed->a[0].s == "step-up");
  CHECK(!body.find("subject")->find("properties"));
  CHECK(Str(*body.find("action"), "name") == "read");
  CHECK(!body.find("action")->find("properties"));
}

TEST(the_pip_query_escapes_and_names_each_designator) {
  engine::Designator designator;
  designator.category = engine::ACCESS_SUBJECT;
  designator.attribute_id = "dept";
  designator.data_type = engine::STRING;
  std::string query = PipQuery("a<b", true, {designator});
  CHECK(query.find("a&lt;b") != std::string::npos);
  CHECK(query.find("subject-kind") != std::string::npos);
  CHECK(query.find("AttributeId=\"dept\"") != std::string::npos);
  engine::XmlDocument document;
  std::string error;
  CHECK_MSG(engine::ParseXml(query, document, error), error);
}

TEST(a_pip_answer_is_read_by_designator_and_garbage_is_nothing) {
  std::string text = std::string("<PIPResponse xmlns=\"urn:sts:xacml:pip:1.0\"><Attributes xmlns=\"") +
                     "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" Category=\"" + engine::ACCESS_SUBJECT +
                     "\"><Attribute AttributeId=\"dept\" IncludeInResult=\"false\"><AttributeValue DataType=\"" +
                     engine::STRING + "\">eng</AttributeValue><AttributeValue DataType=\"" + engine::STRING +
                     "\">ops</AttributeValue></Attribute></Attributes></PIPResponse>";
  PipAnswers answers = ReadPipAnswer(text);
  engine::Designator designator;
  designator.category = engine::ACCESS_SUBJECT;
  designator.attribute_id = "dept";
  designator.data_type = engine::STRING;
  auto resolved = answers.Resolve(designator);
  CHECK(resolved && resolved->size() == 2);
  CHECK(!ReadPipAnswer("<nope").Resolve(designator));
}

TEST(days_become_dates) {
  int year = 0, month = 0, day = 0;
  DaysToDate(0, year, month, day);
  CHECK(year == 1970 && month == 1 && day == 1);
  DaysToDate(20454, year, month, day);
  CHECK(year == 2026 && month == 1 && day == 1);
  DaysToDate(11016, year, month, day);
  CHECK(year == 2000 && month == 2 && day == 29);
  std::string now = NowRfc3339();
  CHECK(!now.empty() && now.back() == 'Z');
}

TEST(a_full_queue_drops_the_oldest) {
  Records records("i");
  J row = J::obj();
  row.set("kind", J::str("authzen"));
  for (size_t i = 0; i < kRecordBuffer + 3; i++) records.Push(row);
  CHECK(records.Queued() == kRecordBuffer);
  CHECK(records.Counts().second == 3);
}

TEST(a_panic_while_deciding_is_unavailable_and_noted) {
  std::string noted;
  Decision decision = Guarded([]() -> Decision { throw std::runtime_error("engine bug"); },
                              [&](const std::string &why) { noted = why; });
  CHECK(decision.kind == DecisionKind::Unavailable);
  CHECK(decision.why.find("engine bug") != std::string::npos);
  CHECK(noted.find("engine bug") != std::string::npos);
  CHECK(decision.HttpStatus() == 403);
  bool called = false;
  Decision ok = Guarded([] { return Decision::Deny("policy"); }, [&](const std::string &) { called = true; });
  CHECK(!called);
  CHECK(ok == Decision::Deny("policy"));
}

// Anything thrown, a std::exception or not, is an Unavailable and a 403: never
// std::terminate.
TEST(a_throw_that_is_not_an_exception_is_unavailable) {
  std::string noted;
  Decision decision = Guarded([]() -> Decision { throw 42; }, [&](const std::string &why) { noted = why; });
  CHECK(decision.kind == DecisionKind::Unavailable);
  CHECK(decision.HttpStatus() == 403);
  CHECK(!noted.empty());
  Decision quiet = Guarded([]() -> Decision { throw 42; }, [](const std::string &) { throw 7; });
  CHECK(quiet.kind == DecisionKind::Unavailable);
}

// The PEP's own thread runs each pass through Contained: what it throws is
// noted, never std::terminate.
TEST(the_worker_contains_whatever_a_step_throws) {
  std::string noted;
  CHECK(!Contained([] { throw 42; }, [&](const std::string &why) { noted = why; }));
  CHECK(!noted.empty());
  CHECK(!Contained([] { throw std::runtime_error("write failed within 15"); },
                   [&](const std::string &why) { noted = why; }));
  CHECK(noted.find("write failed") != std::string::npos);
  CHECK(!Contained([] { throw 1; }, [](const std::string &) { throw 2; }));
  bool ran = false;
  CHECK(Contained([&] { ran = true; }, [](const std::string &) { Fail("noted a success"); }));
  CHECK(ran);
}

int FailingRandom(unsigned char *, int) { return 0; }

// A jti that is not random is replayable: with no randomness there is no id.
TEST(no_randomness_is_no_identifier) {
  bool threw = false;
  try {
    RandomIdFrom(FailingRandom);
  } catch (const PepError &) {
    threw = true;
  }
  CHECK(threw);
  std::string a = RandomId();
  std::string b = RandomId();
  CHECK(a.size() == 32 && b.size() == 32 && a != b);
}

// An encrypted key file is refused at once: OpenSSL is given a passphrase
// callback that fails, so it never asks on a terminal.
TEST(an_encrypted_key_is_refused_without_a_prompt) {
  uint8_t secret[32];
  std::memset(secret, 9, sizeof secret);
  SigningKey plain = SigningKey::FromPem(EcPemFromSecret(secret, sizeof secret));
  BIO *bio = BIO_new(BIO_s_mem());
  CHECK(bio != nullptr);
  static unsigned char pass[] = "secret";
  CHECK(PEM_write_bio_PrivateKey(bio, plain.Raw(), EVP_aes_256_cbc(), pass, 6, nullptr, nullptr) == 1);
  char *data = nullptr;
  long len = BIO_get_mem_data(bio, &data);
  std::string encrypted(data, static_cast<size_t>(len));
  BIO_free(bio);
  CHECK(encrypted.find("ENCRYPTED") != std::string::npos);
  bool threw = false;
  try {
    SigningKey::FromPem(encrypted);
  } catch (const PepError &error) {
    threw = std::string(error.code) == "config";
  }
  CHECK(threw);
  CHECK(!PemThumbprint(encrypted));
}

TEST(a_real_trust_anchor_is_taken_and_two_are_too) {
  std::string root = ReadAll(Source("tests/data/isrg-root-x1.pem"));
  std::string other = ReadAll(Source("tests/data/isrg-root-x2.pem"));
  auto config = [](const std::string &ca, const std::string &tag) {
    PepConfig built = PepConfig::New("pep-tls", Mode::Central, KeyFile(tag), "https://pdp.invalid", "app");
    built.tls_ca = ca;
    return built;
  };
  Pep::Create(config(root, "tls-1"));
  Pep::Create(config(root + "\n" + other, "tls-2"));
  Pep::Create(config(root + "\n" + root, "tls-3"));
  Pep::Create(config("", "tls-4"));
}

TEST(what_is_not_a_certificate_is_refused_before_anything_is_dialled) {
  auto config = [](const std::string &ca, const std::string &tag) {
    PepConfig built = PepConfig::New("pep-tls", Mode::Central, KeyFile(tag), "https://pdp.invalid", "app");
    built.tls_ca = ca;
    return built;
  };
  try {
    Pep::Create(config("not a certificate", "tls-bad"));
    Fail("text was accepted");
  } catch (const PepError &error) {
    CHECK_MSG(error.message.find("tlsCa") != std::string::npos, error.message);
  }
  try {
    Pep::Create(config("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", "tls-broken"));
    Fail("a broken certificate was accepted");
  } catch (const PepError &error) {
    CHECK_MSG(error.message.find("tlsCa") != std::string::npos, error.message);
  }
}

}  // namespace
