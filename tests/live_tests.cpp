// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "harness.hpp"
#include "stub.hpp"

#include "b64.hpp"
#include "iya/pep.hpp"
#include "key.hpp"
#include "local.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <cstring>
#include <fstream>
#include <thread>

using namespace iya::pep;
using namespace iya::pep::testing;

namespace {

const char *kString = "http://www.w3.org/2001/XMLSchema#string";
const char *kAction = "urn:oasis:names:tc:xacml:3.0:attribute-category:action";
const char *kSubject = "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject";

PepConfig CentralConfig(Stub &stub, const std::string &tag) {
  PepConfig config = PepConfig::New(kName, Mode::Central, KeyFile(tag), stub.base, kApp);
  config.heartbeat_interval_ms = 1000;
  return config;
}

PepConfig LocalConfig(Stub &stub, const std::string &tag) {
  PepConfig config = PepConfig::New(kName, Mode::Local, KeyFile(tag), stub.base, kApp);
  config.heartbeat_interval_ms = 1000;
  return config;
}

Subject Alice(const char *acr) {
  J properties = J::obj();
  if (acr) properties.set("acr", J::str(acr));
  return Subject::User("alice", std::move(properties));
}

Access Read42() { return Access::Of("read", "order", "42"); }
Access On(const char *action) { return Access::Of(action, "order", "42"); }

size_t Grants(Stub &stub, const char *scope) {
  size_t count = 0;
  for (const Seen &seen : stub.SeenEnding("/oauth2/token"))
    if (seen.Form("scope") == scope) count++;
  return count;
}

std::string ActionIs(const std::string &name) {
  return std::string("<Target><AnyOf><AllOf><Match MatchId=\"urn:oasis:names:tc:xacml:1.0:function:string-equal\">") +
         "<AttributeValue DataType=\"" + kString + "\">" + name + "</AttributeValue><AttributeDesignator Category=\"" +
         kAction + "\" AttributeId=\"urn:oasis:names:tc:xacml:1.0:action:action-id\" DataType=\"" + kString +
         "\" MustBePresent=\"false\"/></Match></AllOf></AnyOf></Target>";
}

std::string SubjectHas(const std::string &attribute, const std::string &value) {
  return std::string("<Condition><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:string-is-in\">") +
         "<AttributeValue DataType=\"" + kString + "\">" + value + "</AttributeValue><AttributeDesignator Category=\"" +
         kSubject + "\" AttributeId=\"" + attribute + "\" DataType=\"" + kString +
         "\" MustBePresent=\"false\"/></Apply></Condition>";
}

J OrdersPolicy(bool read_allowed) {
  std::string read = read_allowed ? "<Rule RuleId=\"read\" Effect=\"Permit\">" + ActionIs("read") + "</Rule>" : "";
  std::string document =
      std::string("<Policy xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" PolicyId=\"orders\" Version=\"1.0\" "
                  "RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit\"><Target/>") +
      read + "<Rule RuleId=\"delete\" Effect=\"Permit\">" + ActionIs("delete") + SubjectHas("urn:example:dept", "eng") +
      "</Rule><Rule RuleId=\"update\" Effect=\"Permit\">" + ActionIs("update") +
      SubjectHas("urn:example:acr", "urn:example:mfa") + "</Rule></Policy>";
  J row = J::obj();
  row.set("name", J::str("orders"));
  row.set("policyId", J::str("orders"));
  row.set("kind", J::str("Policy"));
  row.set("version", J::str("1.0"));
  row.set("combiningAlgId", J::str("urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit"));
  row.set("isRoot", J::boolean(true));
  row.set("description", J::str(""));
  row.set("document", J::str(document));
  return row;
}

J CallerPolicy(const std::string &caller) {
  std::string environment = "urn:oasis:names:tc:xacml:3.0:attribute-category:environment";
  std::string document =
      std::string("<Policy xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" PolicyId=\"caller\" Version=\"1.0\" "
                  "RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit\"><Target/>"
                  "<Rule RuleId=\"who\" Effect=\"Permit\">") +
      ActionIs("who") + "<Condition><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:string-is-in\"><AttributeValue DataType=\"" +
      kString + "\">" + caller + "</AttributeValue><AttributeDesignator Category=\"" + environment +
      "\" AttributeId=\"urn:sts:xacml:authzen:caller\" DataType=\"" + kString +
      "\" MustBePresent=\"false\"/></Apply></Condition></Rule></Policy>";
  J row = J::obj();
  row.set("name", J::str("caller"));
  row.set("policyId", J::str("caller"));
  row.set("kind", J::str("Policy"));
  row.set("version", J::str("1.0"));
  row.set("combiningAlgId", J::str("urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit"));
  row.set("isRoot", J::boolean(true));
  row.set("description", J::str(""));
  row.set("document", J::str(document));
  return row;
}

void ArmLocal(Stub &stub) {
  std::lock_guard<std::mutex> lock(stub.script_mu);
  stub.script.policies = {OrdersPolicy(true)};
  stub.script.catalogue_rows = {Parse("{\"object\":\"subject\",\"property\":\"acr\",\"attributeId\":\"urn:example:acr\"}")};
}

TEST(the_grant_is_a_dpop_bound_self_assertion_per_audience_with_one_nonce_retry) {
  Stub stub;
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.token_nonce_first = true;
  }
  Pep pep = Pep::Create(CentralConfig(stub, "grant"));
  CHECK(pep.Decide(Alice("urn:example:mfa"), Read42()).IsPermit());
  std::vector<Seen> grants = stub.SeenEnding("/oauth2/token");
  CHECK_MSG(grants.size() == 2, std::to_string(grants.size()));
  CHECK(!grants[0].Proof().has("nonce") && grants[0].Proof().type == JType::Object);
  CHECK(Str(grants[1].Proof(), "nonce") == "n-token");
  CHECK(grants[1].Form("grant_type") == "urn:ietf:params:oauth:grant-type:jwt-bearer");
  CHECK(grants[1].Form("client_id") == "sts-remote-pep");
  CHECK(grants[1].Form("scope") == "authzen:evaluate");
  CHECK(grants[1].Form("resource") == stub.base + "/access/v1");
  std::string compact = grants[1].Form("assertion");
  size_t dot = compact.find('.');
  size_t dot2 = compact.find('.', dot + 1);
  CHECK(dot != std::string::npos && dot2 != std::string::npos);
  std::vector<uint8_t> raw = B64URLDecode(compact.substr(dot + 1, dot2 - dot - 1), "assertion");
  J claims = Parse(std::string(raw.begin(), raw.end()));
  CHECK(Str(claims, "iss") == kName);
  CHECK(Str(claims, "sub") == kName);
  CHECK(Str(claims, "aud") == stub.base + "/oauth2/token");
  const J *exp = claims.find("exp");
  const J *iat = claims.find("iat");
  CHECK(exp && iat && exp->type == JType::Int && iat->type == JType::Int && exp->i > iat->i);
  J header = grants[1].ProofHeader();
  const J *jwk = header.find("jwk");
  CHECK(jwk);
  auto thumb = JwkThumbprint(*jwk);
  CHECK(thumb && *thumb == pep.KeyThumbprint());
  std::vector<Seen> evaluation = stub.SeenEnding("/access/v1/evaluation");
  CHECK(!evaluation.empty());
  CHECK(evaluation[0].Header("Authorization") == "DPoP tok-authzen:evaluate-1");
  J proof = evaluation[0].Proof();
  CHECK(Str(proof, "htm") == "POST");
  CHECK(Str(proof, "htu") == stub.base + "/access/v1/evaluation");
  CHECK(proof.find("ath") && proof.find("ath")->type == JType::String);
}

TEST(the_evaluation_carries_the_bound_application_and_the_subjects_claims) {
  Stub stub;
  PepConfig config = CentralConfig(stub, "body");
  config.supported_obligations = {"step-up"};
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.catalogue_rows = {Parse("{\"object\":\"subject\",\"property\":\"acr\",\"attributeId\":\"urn:example:acr\"}")};
  }
  Pep pep = Pep::Create(std::move(config));
  pep.PullNow();
  Access access = Read42();
  access.context.set("application", J::str("another-app"));
  Subject subject = Alice("urn:example:mfa");
  subject.properties.set("email", J::str("alice@example.com"));
  pep.Decide(subject, access);
  J body = stub.SeenEnding("/access/v1/evaluation")[0].Json();
  const J *who = body.find("subject");
  CHECK(who && Str(*who, "type") == "user" && Str(*who, "id") == "alice");
  const J *properties = who->find("properties");
  CHECK(properties && properties->o.size() == 1 && Str(*properties, "acr") == "urn:example:mfa");
  CHECK(!properties->find("email"));
  CHECK(stub.SeenEnding("/xacml/pep/authzen-catalogue")[0].Header("Authorization").compare(0, 5, "DPoP ") == 0);
  pep.PullNow();
  CHECK(stub.SeenEnding("/xacml/pep/authzen-catalogue")[1].Header("If-None-Match") == "\"c1\"");
  CHECK(Str(*body.find("action"), "name") == "read" && !body.find("action")->find("properties"));
  CHECK(Str(*body.find("resource"), "type") == "order" && Str(*body.find("resource"), "id") == "42");
  CHECK(Str(*body.find("context"), "application") == kApp);
  const J *supported = body.find("context")->find("supported_obligations");
  CHECK(supported && supported->a.size() == 1 && supported->a[0].s == "step-up");
}

TEST(permit_deny_obligations_and_failing_closed) {
  Stub stub;
  Pep pep = Pep::Create(CentralConfig(stub, "answers"));
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    Scripted permit;
    permit.status = 200;
    permit.body = Parse(
        "{\"decision\":true,\"context\":{\"obligations\":[{\"id\":\"o1\",\"type\":\"step-up\",\"properties\":{\"acr_value\":\"phr\"}}]}}");
    Scripted deny;
    deny.status = 200;
    deny.body = Parse("{\"decision\":false,\"context\":{\"reason_admin\":{\"en\":\"not the owner\"}}}");
    Scripted failure;
    failure.status = 500;
    failure.body = Parse("{\"error\":\"server_error\"}");
    Scripted bad;
    bad.status = 400;
    bad.body = Parse("{\"error\":\"invalid_request\",\"error_description\":\"no resource.type\"}");
    stub.script.evaluations.push_back(std::move(permit));
    stub.script.evaluations.push_back(std::move(deny));
    stub.script.evaluations.push_back(std::move(failure));
    stub.script.evaluations.push_back(std::move(bad));
  }
  Decision allowed = pep.Decide(Alice("urn:example:mfa"), Read42());
  CHECK(allowed.IsPermit());
  CHECK(allowed.obligations.size() == 1 && allowed.obligations[0].kind == "step-up");
  CHECK(Str(allowed.obligations[0].properties, "acr_value") == "phr");
  CHECK(allowed.advice.empty());
  CHECK(pep.Decide(Alice("urn:example:mfa"), Read42()) == Decision::Deny("not the owner"));
  Decision down = pep.Decide(Alice("urn:example:mfa"), Read42());
  CHECK(down.kind == DecisionKind::Unavailable);
  Decision refused = pep.Decide(Alice("urn:example:mfa"), Read42());
  CHECK(refused.kind == DecisionKind::Deny && refused.why.find("no resource.type") != std::string::npos);
  PepConfig gone = CentralConfig(stub, "gone");
  gone.pdp_url = "http://127.0.0.1:9/realm/r1";
  gone.timeout_ms = 500;
  Pep missing = Pep::Create(std::move(gone));
  CHECK(missing.Decide(Alice("urn:example:mfa"), Read42()).kind == DecisionKind::Unavailable);
  Status status = missing.GetStatus();
  CHECK(status.decisions == 1 && status.unavailable == 1);
}

TEST(a_refused_token_is_replaced_once_and_only_once) {
  Stub stub;
  Pep pep = Pep::Create(CentralConfig(stub, "replace"));
  Scripted invalid;
  invalid.status = 401;
  invalid.body = Parse("{\"error\":\"invalid_token\"}");
  invalid.headers.emplace_back("WWW-Authenticate", "DPoP error=\"invalid_token\"");
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.evaluations.push_back(invalid);
  }
  CHECK(pep.Decide(Alice("urn:example:mfa"), Read42()).IsPermit());
  std::vector<Seen> calls = stub.SeenEnding("/access/v1/evaluation");
  CHECK(calls.size() == 2);
  CHECK(calls[0].Header("Authorization") != calls[1].Header("Authorization"));
  CHECK(stub.Count("/oauth2/token") == 2);
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.evaluations.push_back(invalid);
    stub.script.evaluations.push_back(invalid);
  }
  CHECK(pep.Decide(Alice("urn:example:mfa"), Read42()).kind == DecisionKind::Unavailable);
  CHECK(stub.Count("/access/v1/evaluation") == 4);
}

TEST(a_resource_nonce_demand_is_answered_once) {
  Stub stub;
  Pep pep = Pep::Create(CentralConfig(stub, "rnonce"));
  Scripted demand;
  demand.status = 401;
  demand.body = Parse("{\"error\":\"use_dpop_nonce\"}");
  demand.headers.emplace_back("WWW-Authenticate", "DPoP error=\"use_dpop_nonce\"");
  demand.headers.emplace_back("DPoP-Nonce", "n-res");
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.evaluations.push_back(std::move(demand));
  }
  CHECK(pep.Decide(Alice("urn:example:mfa"), Read42()).IsPermit());
  std::vector<Seen> calls = stub.SeenEnding("/access/v1/evaluation");
  CHECK(calls.size() == 2);
  CHECK(Str(calls[1].Proof(), "nonce") == "n-res");
  CHECK(calls[0].Header("Authorization") == calls[1].Header("Authorization"));
}

TEST(a_refused_grant_is_unavailable_and_not_asked_again_at_once) {
  Stub stub;
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.token_refused = true;
  }
  Pep pep = Pep::Create(CentralConfig(stub, "refused"));
  Decision first = pep.Decide(Alice("urn:example:mfa"), Read42());
  CHECK(first.kind == DecisionKind::Unavailable && first.why.find("invalid_grant") != std::string::npos);
  CHECK(pep.Decide(Alice("urn:example:mfa"), Read42()).kind == DecisionKind::Unavailable);
  CHECK(stub.Count("/oauth2/token") == 1);
  CHECK(stub.Count("/access/v1/evaluation") == 0);
}

TEST(the_permit_cache_is_short_and_cleared_by_the_event) {
  Stub stub;
  PepConfig config = CentralConfig(stub, "cache");
  config.permit_cache_ms = 30000;
  Pep pep = Pep::Create(std::move(config));
  CHECK(pep.Decide(Alice("urn:example:mfa"), Read42()).IsPermit());
  CHECK(pep.Decide(Alice("urn:example:mfa"), Read42()).IsPermit());
  CHECK(stub.Count("/access/v1/evaluation") == 1);
  CHECK(pep.GetStatus().permit_cache_hits == 1);
  CHECK(pep.GetStatus().permit_cache_entries == 1);
  CHECK(pep.Decide(Alice("urn:example:mfa"), Access::Of("write", "order", "42")).IsPermit());
  CHECK(stub.Count("/access/v1/evaluation") == 2);
  CHECK(!pep.OnPolicyEvent(Parse("{\"pep\":\"someone-else\",\"changed\":[\"policies\"]}")));
  pep.Decide(Alice("urn:example:mfa"), Read42());
  CHECK(stub.Count("/access/v1/evaluation") == 2);
  CHECK(pep.OnPolicyEvent(Parse(std::string("{\"pep\":\"") + kName + "\",\"changed\":[\"policies\"],\"sync_token\":\"t2\"}")));
  pep.Decide(Alice("urn:example:mfa"), Read42());
  CHECK(stub.Count("/access/v1/evaluation") == 3);
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.evaluation_status = 200;
    stub.script.evaluation_body = Parse("{\"decision\":false}");
  }
  CHECK(pep.OnPolicyEvent(Parse(std::string("{\"pep\":\"") + kName + "\"}")));
  CHECK(!pep.Decide(Alice("urn:example:mfa"), Read42()).IsPermit());
  CHECK(!pep.Decide(Alice("urn:example:mfa"), Read42()).IsPermit());
  CHECK(stub.Count("/access/v1/evaluation") == 5);
}

TEST(start_registers_as_embedded_and_the_heartbeat_reports) {
  Stub stub;
  Pep pep = Pep::Create(CentralConfig(stub, "register"));
  pep.Start();
  std::vector<Seen> registered = stub.SeenEnding("/xacml/pep/register");
  CHECK(registered.size() == 1);
  J body = registered[0].Json();
  CHECK(Str(body, "kind") == "embedded");
  CHECK(Str(body, "application") == kApp);
  CHECK(Str(body, "mode") == "central");
  const J *version = body.find("protocolVersion");
  CHECK(version && version->type == JType::Int && version->i == kProtocolVersion);
  CHECK(Str(body, "name") == kName);
  CHECK(stub.SeenEnding("/oauth2/token")[0].Form("scope") == "xacml:pep");
  CHECK(pep.GetStatus().registered);
  CHECK(stub.Wait(std::chrono::seconds(5), [&] { return stub.Count("/xacml/pep/heartbeat") >= 1; }));
  J beat = stub.SeenEnding("/xacml/pep/heartbeat")[0].Json();
  CHECK(Str(beat, "kind") == "embedded");
  CHECK(Str(beat, "policyEvents") == "none");
  CHECK(beat.find("decisions") && beat.find("decisions")->type == JType::Int);
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.heartbeat_status = 404;
  }
  CHECK(stub.Wait(std::chrono::seconds(6), [&] { return stub.Count("/xacml/pep/register") >= 2; }));
  pep.Stop();
  CHECK(!pep.GetStatus().running);
}

TEST(a_registration_the_service_refuses_is_retried_and_on_the_status) {
  Stub stub;
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.register_status = 403;
  }
  Pep pep = Pep::Create(CentralConfig(stub, "regfail"));
  pep.Start();
  CHECK(!pep.GetStatus().registered);
  CHECK_MSG(pep.GetStatus().last_error.find("403") != std::string::npos, pep.GetStatus().last_error);
  std::this_thread::sleep_for(std::chrono::milliseconds(3500));
  size_t tries = stub.Count("/xacml/pep/register");
  CHECK_MSG(tries >= 2 && tries <= 3, std::to_string(tries));
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.register_status = 201;
  }
  CHECK(stub.Wait(std::chrono::seconds(6), [&] { return pep.GetStatus().registered; }));
  pep.Stop();
}

TEST(a_changed_key_file_drops_the_tokens_and_a_bad_one_is_refused_at_start) {
  Stub stub;
  PepConfig config = CentralConfig(stub, "rekey");
  std::string path = config.assertion_key;
  Pep pep = Pep::Create(std::move(config));
  std::string before = pep.KeyThumbprint();
  pep.Decide(Alice("urn:example:mfa"), Read42());
  uint8_t secret[32];
  std::memset(secret, 3, sizeof secret);
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  {
    std::ofstream out(path, std::ios::binary);
    out << EcPemFromSecret(secret, sizeof secret);
  }
  struct timespec times[2];
  clock_gettime(CLOCK_REALTIME, &times[0]);
  times[1] = times[0];
  times[1].tv_sec += 2;
  utimensat(AT_FDCWD, path.c_str(), times, 0);
  CHECK(pep.ReloadKey());
  CHECK(pep.KeyThumbprint() != before);
  pep.Decide(Alice("urn:example:mfa"), Read42());
  std::vector<Seen> grants = stub.SeenEnding("/oauth2/token");
  CHECK_MSG(grants.size() == 2, std::to_string(grants.size()));
  J header = grants[1].ProofHeader();
  const J *jwk = header.find("jwk");
  CHECK(jwk);
  auto thumb = JwkThumbprint(*jwk);
  CHECK(thumb && *thumb == pep.KeyThumbprint());
  CHECK(!pep.ReloadKey());
  std::string bad = "/tmp/iya-pep-bad-" + std::to_string(::getpid()) + ".pem";
  {
    std::ofstream out(bad);
    out << "not a key";
  }
  try {
    PepConfig broken = PepConfig::New(kName, Mode::Central, bad, stub.base, kApp);
    broken.heartbeat_interval_ms = 1000;
    Pep::Create(std::move(broken));
    Fail("a bad key was accepted");
  } catch (const PepError &error) {
    CHECK(std::string(error.code) == "config");
  }
}

TEST(a_configuration_from_json_runs) {
  Stub stub;
  std::string section = std::string("{\"name\":\"") + kName + "\",\"assertionKey\":\"" + KeyFile("json") +
                        "\",\"mode\":\"central\",\"permitCacheMs\":1000}";
  PepConfig config = PepConfig::FromJson(Parse(section), stub.base, kApp);
  CHECK(Pep::Create(std::move(config)).Decide(Alice("urn:example:mfa"), Read42()).IsPermit());
}

TEST(advice_in_the_answers_context_is_handed_as_local_hands_it) {
  Stub stub;
  Pep pep = Pep::Create(CentralConfig(stub, "advice"));
  Scripted answer;
  answer.status = 200;
  answer.body = Parse(
      "{\"decision\":true,\"context\":{\"xacml_decision\":\"Permit\",\"advice\":[{\"id\":\"urn:example:advice:banner\","
      "\"attributes\":[{\"id\":\"urn:example:text\",\"value\":\"be careful\"},{\"id\":\"urn:example:tag\",\"value\":\"a\"},"
      "{\"id\":\"urn:example:tag\",\"value\":\"b\"},{\"id\":\"urn:example:count\",\"value\":3}]}]}}");
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.evaluations.push_back(std::move(answer));
  }
  Decision decision = pep.Decide(Alice("urn:example:mfa"), Read42());
  CHECK(decision.IsPermit() && decision.obligations.empty() && decision.advice.size() == 1);
  CHECK(decision.advice[0].id == "urn:example:advice:banner");
  CHECK(decision.advice[0].kind == "urn:example:advice:banner");
  CHECK(Str(decision.advice[0].properties, "urn:example:text") == "be careful");
  const J *tag = decision.advice[0].properties.find("urn:example:tag");
  CHECK(tag && tag->type == JType::Array && tag->a.size() == 2 && tag->a[0].s == "a" && tag->a[1].s == "b");
  CHECK(Str(decision.advice[0].properties, "urn:example:count") == "3");
}

TEST(local_is_the_default_mode) {
  Stub stub;
  std::string section = std::string("{\"name\":\"") + kName + "\",\"assertionKey\":\"" + KeyFile("json-default") + "\"}";
  PepConfig config = PepConfig::FromJson(Parse(section), stub.base, kApp);
  CHECK(config.mode == Mode::Local);
  Pep::Create(std::move(config));
}

TEST(a_failing_service_drops_the_cached_permits) {
  Stub stub;
  PepConfig config = CentralConfig(stub, "cache-outage");
  config.permit_cache_ms = 30000;
  Pep pep = Pep::Create(std::move(config));
  CHECK(pep.Decide(Alice("urn:example:mfa"), Read42()).IsPermit());
  CHECK(pep.Decide(Alice("urn:example:mfa"), Read42()).IsPermit());
  CHECK(stub.Count("/access/v1/evaluation") == 1);
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.evaluation_status = 503;
    stub.script.evaluation_body = J::obj();
  }
  Decision down = pep.Decide(Alice("urn:example:mfa"), Access::Of("write", "order", "42"));
  CHECK(down.kind == DecisionKind::Unavailable);
  CHECK(down.HttpStatus() == 403);
  CHECK(pep.GetStatus().permit_cache_entries == 0);
  Decision again = pep.Decide(Alice("urn:example:mfa"), Read42());
  CHECK(again.kind == DecisionKind::Unavailable);
  CHECK(stub.Count("/access/v1/evaluation") == 3);
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.evaluation_status = 200;
    stub.script.evaluation_body = Parse("{\"decision\":true}");
  }
  CHECK(pep.Decide(Alice("urn:example:mfa"), Read42()).IsPermit());
  CHECK(pep.Decide(Alice("urn:example:mfa"), Read42()).IsPermit());
  CHECK(stub.Count("/access/v1/evaluation") == 4);
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.heartbeat_status = 503;
  }
  pep.Start();
  uint64_t before = pep.GetStatus().heartbeat_failures;
  CHECK(stub.Wait(std::chrono::seconds(10), [&] { return pep.GetStatus().heartbeat_failures > before; }));
  CHECK(pep.GetStatus().permit_cache_entries == 0);
  CHECK(pep.Decide(Alice("urn:example:mfa"), Read42()).IsPermit());
  CHECK(stub.Count("/access/v1/evaluation") == 5);
  pep.Stop();
}

TEST(nothing_is_permitted_before_the_first_pull) {
  Stub stub;
  ArmLocal(stub);
  Pep pep = Pep::Create(LocalConfig(stub, "l-before"));
  Decision decision = pep.Decide(Alice(nullptr), On("read"));
  CHECK(decision.kind == DecisionKind::Unavailable && decision.why.find("no policy") != std::string::npos);
  CHECK(stub.Count("/access/v1/evaluation") == 0);
}

TEST(a_permit_and_a_deny_are_decided_in_process_and_recorded) {
  Stub stub;
  ArmLocal(stub);
  Pep pep = Pep::Create(LocalConfig(stub, "l-decide"));
  pep.Start();
  Seen pull = stub.SeenEnding("/xacml/pep/policies")[0];
  CHECK(pull.query.find("scope=bound-application") != std::string::npos);
  CHECK(pull.query.find(std::string("pep=") + kName) != std::string::npos);
  CHECK(Grants(stub, "xacml:pep") == 1);
  CHECK(pep.Decide(Alice(nullptr), On("read")).IsPermit());
  CHECK(pep.Decide(Alice(nullptr), On("write")).kind == DecisionKind::Deny);
  CHECK(stub.Count("/access/v1/evaluation") == 0);
  Status status = pep.GetStatus();
  CHECK(status.holds_policy);
  CHECK(status.policy_count == 1 && status.sync_token == "p1");
  pep.Stop();
  std::vector<Seen> pushes = stub.SeenEnding("/admin-api/pep-audit");
  CHECK_MSG(pushes.size() == 1, std::to_string(pushes.size()));
  J body = pushes[0].Json();
  const J *events = body.find("events");
  CHECK(events && events->type == JType::Array && events->a.size() == 2);
  CHECK(events->a[0].find("seq") && events->a[0].find("seq")->i == 1);
  CHECK(Str(events->a[0], "kind") == "authzen");
  CHECK(events->a[0].find("allowed") && events->a[0].find("allowed")->b);
  CHECK(events->a[1].find("allowed") && !events->a[1].find("allowed")->b);
  CHECK(Str(events->a[0], "application") == kApp);
  CHECK(!pushes[0].HasForm("scope"));
  CHECK(Grants(stub, "xacml:pep-audit") >= 1);
  CHECK(pep.GetStatus().records_queued == 0);
}

TEST(a_claim_reaches_the_policy_through_the_catalogue) {
  Stub stub;
  ArmLocal(stub);
  Pep pep = Pep::Create(LocalConfig(stub, "l-claim"));
  pep.PullNow();
  CHECK(pep.Decide(Alice("urn:example:mfa"), On("update")).IsPermit());
  CHECK(!pep.Decide(Alice("urn:example:pwd"), On("update")).IsPermit());
  CHECK(!pep.Decide(Alice(nullptr), On("update")).IsPermit());
}

TEST(the_pip_is_asked_once_for_what_the_request_does_not_carry) {
  Stub stub;
  ArmLocal(stub);
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.pip_answer = std::string("<PIPResponse xmlns=\"urn:sts:xacml:pip:1.0\"><Attributes xmlns=\"") +
                             "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" Category=\"" + kSubject +
                             "\"><Attribute AttributeId=\"urn:example:dept\" IncludeInResult=\"false\"><AttributeValue DataType=\"" +
                             kString + "\">eng</AttributeValue></Attribute></Attributes></PIPResponse>";
  }
  Pep pep = Pep::Create(LocalConfig(stub, "l-pip"));
  pep.PullNow();
  CHECK(pep.Decide(Alice("urn:example:mfa"), On("delete")).IsPermit());
  std::vector<Seen> queries = stub.SeenEnding("/xacml/pip");
  CHECK(queries.size() == 1);
  CHECK(queries[0].body.find(">alice<") != std::string::npos);
  CHECK(queries[0].body.find("urn:example:dept") != std::string::npos);
  CHECK(queries[0].body.find("AttributeId=\"urn:example:acr\" DataType") == std::string::npos);
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.pip_answer.clear();
  }
  CHECK(!pep.Decide(Alice(nullptr), On("delete")).IsPermit());
}

TEST(a_second_pull_sends_the_tokens_and_keeps_the_set_on_304) {
  Stub stub;
  ArmLocal(stub);
  Pep pep = Pep::Create(LocalConfig(stub, "l-304"));
  pep.PullNow();
  pep.PullNow();
  std::vector<Seen> pulls = stub.SeenEnding("/xacml/pep/policies");
  CHECK(pulls.size() == 2);
  CHECK(pulls[0].Header("If-None-Match").empty());
  CHECK(pulls[1].Header("If-None-Match") == "\"p1\"");
  CHECK(stub.SeenEnding("/xacml/pep/authzen-catalogue")[1].Header("If-None-Match") == "\"c1\"");
  CHECK(pep.Decide(Alice(nullptr), On("read")).IsPermit());
}

TEST(the_event_makes_the_pep_pull_with_its_own_token) {
  Stub stub;
  ArmLocal(stub);
  PepConfig config = LocalConfig(stub, "l-event");
  config.signals = true;
  Pep pep = Pep::Create(std::move(config));
  pep.SetEventStream(EventStream::Requested);
  pep.Start();
  CHECK(pep.Decide(Alice(nullptr), On("read")).IsPermit());
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.policies = {OrdersPolicy(false)};
    stub.script.policy_token = "p2";
  }
  size_t before = stub.Count("/xacml/pep/policies");
  CHECK(!pep.OnPolicyEvent(Parse("{\"pep\":\"another-pep\",\"changed\":[\"policies\"],\"sync_token\":\"p2\"}")));
  std::this_thread::sleep_for(std::chrono::milliseconds(1500));
  CHECK(stub.Count("/xacml/pep/policies") == before);
  CHECK(pep.OnPolicyEvent(Parse(std::string("{\"pep\":\"") + kName + "\",\"changed\":[\"policies\"],\"sync_token\":\"forged-token\"}")));
  CHECK(stub.Wait(std::chrono::seconds(5), [&] { return !pep.Decide(Alice(nullptr), On("read")).IsPermit(); }));
  CHECK(pep.GetStatus().sync_token == "p2");
  std::vector<Seen> pulls = stub.SeenEnding("/xacml/pep/policies");
  CHECK(!pulls.empty());
  CHECK(pulls.back().Header("Authorization").compare(0, std::string("DPoP tok-xacml:pep-").size(), "DPoP tok-xacml:pep-") == 0);
  pep.Stop();
}

TEST(without_a_signal_stream_the_pep_polls) {
  Stub stub;
  ArmLocal(stub);
  PepConfig config = LocalConfig(stub, "l-poll");
  config.poll_interval_ms = 1000;
  Pep pep = Pep::Create(std::move(config));
  pep.Start();
  CHECK(pep.Decide(Alice(nullptr), On("read")).IsPermit());
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.policies = {OrdersPolicy(false)};
    stub.script.policy_token = "p2";
  }
  CHECK(stub.Wait(std::chrono::seconds(5), [&] { return !pep.Decide(Alice(nullptr), On("read")).IsPermit(); }));
  pep.Stop();
}

TEST(with_a_stream_it_waits_for_the_event_or_a_heartbeat_saying_it_is_stale) {
  Stub stub;
  ArmLocal(stub);
  PepConfig config = LocalConfig(stub, "l-stale");
  config.signals = true;
  config.poll_interval_ms = 1000;
  Pep pep = Pep::Create(std::move(config));
  pep.SetEventStream(EventStream::Requested);
  pep.Start();
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.policies = {OrdersPolicy(false)};
    stub.script.policy_token = "p2";
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(2500));
  CHECK(pep.Decide(Alice(nullptr), On("read")).IsPermit());
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.heartbeat_current = false;
  }
  CHECK(stub.Wait(std::chrono::seconds(5), [&] { return !pep.Decide(Alice(nullptr), On("read")).IsPermit(); }));
  pep.Stop();
}

TEST(a_set_that_does_not_compile_keeps_the_one_held) {
  Stub stub;
  ArmLocal(stub);
  Pep pep = Pep::Create(LocalConfig(stub, "l-broken"));
  pep.PullNow();
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    J broken = OrdersPolicy(false);
    broken.set("document", J::str("<Policy this is not xml"));
    stub.script.policies = {std::move(broken)};
    stub.script.policy_token = "p3";
  }
  try {
    pep.PullNow();
    Fail("a broken set was accepted");
  } catch (const PepError &error) {
    CHECK(std::string(error.code) == "policy");
  }
  CHECK(pep.Decide(Alice(nullptr), On("read")).IsPermit());
  CHECK(pep.GetStatus().sync_token == "p1");
}

TEST(the_heartbeat_reports_what_is_held_and_the_stream) {
  Stub stub;
  ArmLocal(stub);
  PepConfig config = LocalConfig(stub, "l-beat");
  config.signals = true;
  Pep pep = Pep::Create(std::move(config));
  pep.SetEventStream(EventStream::Requested);
  pep.Start();
  CHECK(stub.Wait(std::chrono::seconds(5), [&] { return stub.Count("/xacml/pep/heartbeat") >= 1; }));
  J beat = stub.SeenEnding("/xacml/pep/heartbeat")[0].Json();
  CHECK(Str(beat, "mode") == "local");
  CHECK(Str(beat, "syncToken") == "p1");
  const J *count = beat.find("policyCount");
  CHECK(count && count->type == JType::Int && count->i == 1);
  CHECK(Str(beat, "policyEvents") == "requested");
  pep.SetEventStream(EventStream::Excluded);
  CHECK(stub.Wait(std::chrono::seconds(5), [&] {
    std::vector<Seen> beats = stub.SeenEnding("/xacml/pep/heartbeat");
    return !beats.empty() && Str(beats.back().Json(), "policyEvents") == "excluded";
  }));
  pep.Stop();
}

TEST(the_status_reports_times_counters_and_what_is_held) {
  Stub stub;
  ArmLocal(stub);
  PepConfig config = LocalConfig(stub, "l-status");
  config.signals = true;
  config.fallback_poll_ms = 60000;
  Pep pep = Pep::Create(std::move(config));
  pep.SetEventStream(EventStream::Requested);
  Status before = pep.GetStatus();
  CHECK(!before.uptime && !before.since_last_pull && !before.until_next_pull);
  pep.Start();
  CHECK(stub.Wait(std::chrono::seconds(5), [&] {
    Status status = pep.GetStatus();
    return status.until_next_pull && status.since_last_heartbeat;
  }));
  pep.Decide(Alice(nullptr), On("read"));
  pep.Decide(Alice(nullptr), On("write"));
  pep.OnPolicyEvent(Parse("{\"pep\":\"another-pep\"}"));
  pep.OnPolicyEvent(Parse(std::string("{\"pep\":\"") + kName + "\"}"));
  CHECK(stub.Wait(std::chrono::seconds(5), [&] { return pep.GetStatus().pulls >= 2; }));
  Status status = pep.GetStatus();
  CHECK(status.uptime);
  CHECK(status.policy_count == 1);
  CHECK(status.decisions == 2 && status.allowed == 1 && status.refused == 1);
  CHECK(status.pulls_changed == 1);
  CHECK(status.pull_failures == 0);
  CHECK(status.since_policy_update && status.since_last_pull && *status.since_last_pull <= *status.since_policy_update);
  CHECK(status.until_next_pull && status.until_next_pull->count() <= 60000 && status.until_next_pull->count() > 50000);
  CHECK(status.until_next_heartbeat && status.until_next_heartbeat->count() <= 1000);
  CHECK(status.heartbeats >= 1 && status.registrations == 1);
  CHECK(status.events_received == 1 && status.events_ignored == 1);
  CHECK(status.since_last_event);
  CHECK(status.catalogue_token == "c1");
  CHECK(status.catalogue_subject_properties == 1);
  CHECK(status.event_stream == EventStream::Requested);
  CHECK(status.max_decision_micros >= status.mean_decision_micros && status.mean_decision_micros > 0);
  CHECK(status.pdp_url == stub.base);
  pep.Stop();
  CHECK(!pep.GetStatus().until_next_pull);
}

TEST(the_caller_fact_is_the_dn_the_registration_named) {
  Stub stub;
  ArmLocal(stub);
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.policies = {CallerPolicy(kIdentity)};
  }
  Pep unregistered = Pep::Create(LocalConfig(stub, "l-caller-name"));
  unregistered.PullNow();
  CHECK(!unregistered.Decide(Alice(nullptr), On("who")).IsPermit());
  Pep pep = Pep::Create(LocalConfig(stub, "l-caller-dn"));
  pep.Start();
  CHECK(pep.GetStatus().registered);
  CHECK(pep.Decide(Alice(nullptr), On("who")).IsPermit());
  pep.Stop();
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.policies = {CallerPolicy(kName)};
    stub.script.policy_token = "p-name";
  }
  unregistered.PullNow();
  CHECK(unregistered.Decide(Alice(nullptr), On("who")).IsPermit());
}

TEST(a_stream_that_is_down_or_not_yet_reported_means_polling) {
  Stub stub;
  ArmLocal(stub);
  PepConfig config = LocalConfig(stub, "l-down");
  config.signals = true;
  config.poll_interval_ms = 1000;
  Pep pep = Pep::Create(std::move(config));
  CHECK(pep.GetStatus().event_stream == EventStream::Down);
  pep.Start();
  CHECK(pep.Decide(Alice(nullptr), On("read")).IsPermit());
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.policies = {OrdersPolicy(false)};
    stub.script.policy_token = "p2";
  }
  CHECK(stub.Wait(std::chrono::seconds(5), [&] { return !pep.Decide(Alice(nullptr), On("read")).IsPermit(); }));
  pep.SetEventStream(EventStream::Requested);
  std::this_thread::sleep_for(std::chrono::milliseconds(1500));
  auto next = pep.GetStatus().until_next_pull;
  CHECK_MSG(next && next->count() > 10000, next ? std::to_string(next->count()) : "none");
  pep.SetEventStream(EventStream::Down);
  std::this_thread::sleep_for(std::chrono::milliseconds(1500));
  auto again = pep.GetStatus().until_next_pull;
  CHECK(again && again->count() <= 1000);
  bool down = false;
  for (const Seen &seen : stub.SeenEnding("/xacml/pep/heartbeat"))
    if (Str(seen.Json(), "policyEvents") == "down") down = true;
  CHECK(down);
  pep.Stop();
}

// Policy revisions (iya-sts #2352): a set the service answered from a node a
// moment behind is older than the one held, and is discarded.

Scripted PolicyAnswer(const std::string &token, J revision, std::vector<J> rows) {
  Scripted one;
  one.status = 200;
  one.body = J::obj();
  one.body.set("syncToken", J::str(token));
  if (revision.type != JType::Null) one.body.set("revision", revision);
  one.body.set("root", J::str("orders"));
  J policies = J::arr();
  for (J &row : rows) policies.a.push_back(std::move(row));
  one.body.set("policies", std::move(policies));
  one.body.set("withheld", J::arr());
  one.body.set("note", J::str(""));
  one.headers.emplace_back("ETag", "\"" + token + "\"");
  return one;
}

J Revised(J row, int64_t revision) {
  row.set("revision", J::integer(revision));
  return row;
}

void ArmRevision(Stub &stub, const std::string &token, int64_t revision, bool read_allowed) {
  std::lock_guard<std::mutex> lock(stub.script_mu);
  stub.script.policies = {Revised(OrdersPolicy(read_allowed), revision)};
  stub.script.policy_token = token;
  stub.script.policy_revision = revision;
}

TEST(an_older_revision_after_a_newer_one_is_refused_and_an_equal_one_installed) {
  Stub stub;
  ArmLocal(stub);
  ArmRevision(stub, "p7", 7, true);
  Pep pep = Pep::Create(LocalConfig(stub, "l-rev-older"));
  pep.PullNow();
  CHECK(pep.GetStatus().policy_revision == std::optional<uint64_t>(7));
  CHECK(pep.Decide(Alice(nullptr), On("read")).IsPermit());
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.policy_answers.push_back(PolicyAnswer("p6", J::integer(6), {Revised(OrdersPolicy(false), 6)}));
  }
  pep.PullNow();  // not an error
  Status status = pep.GetStatus();
  CHECK(status.sync_token == "p7");
  CHECK(status.policy_revision == std::optional<uint64_t>(7));
  CHECK(status.pulls_stale == 1);
  CHECK(status.pull_failures == 0);
  CHECK(pep.Decide(Alice(nullptr), On("read")).IsPermit());
  // The held revision under a new token (a description change or an orphan
  // mark, which is no new revision) is installed and its token adopted.
  uint64_t changed = status.pulls_changed;
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.policy_answers.push_back(PolicyAnswer("p7b", J::integer(7), {Revised(OrdersPolicy(true), 7)}));
  }
  pep.PullNow();
  status = pep.GetStatus();
  CHECK(status.sync_token == "p7b");
  CHECK(status.policy_revision == std::optional<uint64_t>(7));
  CHECK(status.pulls_changed == changed + 1);
  CHECK(status.pulls_stale == 1);
  CHECK(status.last_error.empty());
  CHECK(stub.SeenEnding("/xacml/pep/policies").back().Header("If-None-Match") == "\"p7\"");
  CHECK(pep.Decide(Alice(nullptr), On("read")).IsPermit());
  // The next pull asks with the adopted token.
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.policy_token = "p7b";
  }
  pep.PullNow();
  CHECK(stub.SeenEnding("/xacml/pep/policies").back().Header("If-None-Match") == "\"p7b\"");
  CHECK(pep.GetStatus().sync_token == "p7b");
  // A newer one is installed; an older one after it is the only kind counted.
  ArmRevision(stub, "p8", 8, false);
  pep.PullNow();
  status = pep.GetStatus();
  CHECK(status.sync_token == "p8");
  CHECK(status.policy_revision == std::optional<uint64_t>(8));
  CHECK(status.pulls_stale == 1);
  CHECK(!pep.Decide(Alice(nullptr), On("read")).IsPermit());
}

TEST(a_304_raises_the_held_revision_and_a_lower_one_does_not_lower_it) {
  Stub stub;
  ArmLocal(stub);
  ArmRevision(stub, "p1", 5, true);
  Pep pep = Pep::Create(LocalConfig(stub, "l-rev-304"));
  pep.PullNow();
  CHECK(pep.GetStatus().policy_revision == std::optional<uint64_t>(5));
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.policy_revision = 9;  // a change outside this PEP's scope
  }
  pep.PullNow();
  CHECK(stub.Count("/xacml/pep/policies") == 2);
  CHECK(pep.GetStatus().policy_revision == std::optional<uint64_t>(9));
  CHECK(pep.GetStatus().pulls_changed == 1);
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.policy_revision = 3;
  }
  pep.PullNow();
  CHECK(pep.GetStatus().policy_revision == std::optional<uint64_t>(9));
  CHECK(pep.GetStatus().sync_token == "p1");
  CHECK(pep.Decide(Alice(nullptr), On("read")).IsPermit());
}

TEST(each_document_keeps_its_highest_revision) {
  Stub stub;
  ArmLocal(stub);
  ArmRevision(stub, "p10", 10, true);
  Pep pep = Pep::Create(LocalConfig(stub, "l-rev-doc"));
  pep.PullNow();
  // A newer set whose copy of the document is older than the one held.
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.policy_answers.push_back(PolicyAnswer("p11", J::integer(11), {Revised(OrdersPolicy(false), 9)}));
  }
  pep.PullNow();
  Status status = pep.GetStatus();
  CHECK(status.sync_token == "p11");
  CHECK(status.policy_revision == std::optional<uint64_t>(11));
  CHECK(pep.Decide(Alice(nullptr), On("read")).IsPermit());
  // A newer copy of it replaces it.
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.policy_answers.push_back(PolicyAnswer("p12", J::integer(12), {Revised(OrdersPolicy(false), 12)}));
  }
  pep.PullNow();
  CHECK(!pep.Decide(Alice(nullptr), On("read")).IsPermit());
}

TEST(a_revision_that_is_not_a_non_negative_integer_is_refused) {
  Stub stub;
  ArmLocal(stub);
  ArmRevision(stub, "p1", 4, true);
  Pep pep = Pep::Create(LocalConfig(stub, "l-rev-bad"));
  pep.PullNow();
  std::vector<Scripted> bad;
  bad.push_back(PolicyAnswer("p2", J::integer(-1), {Revised(OrdersPolicy(false), 5)}));
  bad.push_back(PolicyAnswer("p2", J::floating(5.5), {Revised(OrdersPolicy(false), 5)}));
  bad.push_back(PolicyAnswer("p2", Parse("18446744073709551616"), {Revised(OrdersPolicy(false), 5)}));
  bad.push_back(PolicyAnswer("p2", J::integer(9007199254740992LL), {Revised(OrdersPolicy(false), 5)}));
  bad.push_back(PolicyAnswer("p2", J::str("5"), {Revised(OrdersPolicy(false), 5)}));
  bad.push_back(PolicyAnswer("p2", J::integer(5), {Revised(OrdersPolicy(false), -5)}));
  Scripted header = PolicyAnswer("p2", J::nul(), {Revised(OrdersPolicy(false), 5)});
  header.headers.emplace_back("Policy-Revision", "-5");
  bad.push_back(header);
  Scripted unchanged;
  unchanged.status = 304;
  unchanged.headers.emplace_back("Policy-Revision", "99999999999999999999");
  bad.push_back(unchanged);
  uint64_t failures = 0;
  for (Scripted &one : bad) {
    {
      std::lock_guard<std::mutex> lock(stub.script_mu);
      stub.script.policy_answers.push_back(std::move(one));
    }
    bool threw = false;
    try {
      pep.PullNow();
    } catch (const PepError &) {
      threw = true;
    }
    CHECK(threw);
    failures++;
    Status status = pep.GetStatus();
    CHECK(status.pull_failures == failures);
    CHECK(status.sync_token == "p1");
    CHECK(status.policy_revision == std::optional<uint64_t>(4));
    CHECK(pep.Decide(Alice(nullptr), On("read")).IsPermit());
  }
  // The largest revision the service sends is taken.
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.policy_answers.push_back(
        PolicyAnswer("p3", J::integer(9007199254740991LL), {Revised(OrdersPolicy(false), 9007199254740991LL)}));
  }
  pep.PullNow();
  CHECK(pep.GetStatus().policy_revision == std::optional<uint64_t>(9007199254740991ULL));
}

TEST(the_heartbeat_reports_the_policy_revision_held) {
  Stub stub;
  ArmLocal(stub);
  ArmRevision(stub, "p1", 4, true);
  Pep pep = Pep::Create(LocalConfig(stub, "l-rev-beat"));
  pep.Start();
  CHECK(stub.Wait(std::chrono::seconds(5), [&] { return stub.Count("/xacml/pep/heartbeat") >= 1; }));
  J beat = stub.SeenEnding("/xacml/pep/heartbeat")[0].Json();
  const J *revision = beat.find("policyRevision");
  CHECK(revision && revision->type == JType::Int && revision->i == 4);
  CHECK(Str(beat, "syncToken") == "p1");
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.policy_revision = 6;
  }
  pep.PullNow();
  CHECK(stub.Wait(std::chrono::seconds(5), [&] {
    std::vector<Seen> beats = stub.SeenEnding("/xacml/pep/heartbeat");
    const J body = beats.back().Json();
    const J *now = body.find("policyRevision");
    return now && now->type == JType::Int && now->i == 6;
  }));
  pep.Stop();
}

TEST(a_service_without_revisions_works_by_its_sync_token_alone) {
  Stub stub;
  ArmLocal(stub);
  Pep pep = Pep::Create(LocalConfig(stub, "l-rev-none"));
  pep.Start();
  CHECK(pep.Decide(Alice(nullptr), On("read")).IsPermit());
  CHECK(!pep.GetStatus().policy_revision);
  CHECK(stub.Wait(std::chrono::seconds(5), [&] { return stub.Count("/xacml/pep/heartbeat") >= 1; }));
  CHECK(!stub.SeenEnding("/xacml/pep/heartbeat")[0].Json().has("policyRevision"));
  pep.PullNow();
  CHECK(stub.SeenEnding("/xacml/pep/policies").back().Header("If-None-Match") == "\"p1\"");
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.policies = {OrdersPolicy(false)};
    stub.script.policy_token = "p0";  // a token that does not sort after p1
  }
  pep.PullNow();
  Status status = pep.GetStatus();
  CHECK(status.sync_token == "p0");
  CHECK(!status.policy_revision);
  CHECK(status.pulls_stale == 0);
  CHECK(!pep.Decide(Alice(nullptr), On("read")).IsPermit());
  pep.Stop();
  for (const Seen &seen : stub.SeenEnding("/xacml/pep/heartbeat")) CHECK(!seen.Json().has("policyRevision"));
}

TEST(a_503_with_retry_after_keeps_the_held_set_and_pulls_again_soon) {
  Stub stub;
  ArmLocal(stub);
  ArmRevision(stub, "p1", 3, true);
  PepConfig config = LocalConfig(stub, "l-rev-503");
  config.poll_interval_ms = 60000;
  config.heartbeat_interval_ms = 60000;
  Pep pep = Pep::Create(std::move(config));
  pep.PullNow();
  Scripted busy;
  busy.status = 503;
  busy.body = Parse("{\"error\":\"temporarily_unavailable\",\"error_description\":\"the revision is being assigned\"}");
  busy.headers.emplace_back("Retry-After", "1");
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.policy_answers.push_back(busy);
  }
  pep.PullNow();  // not an error
  Status status = pep.GetStatus();
  CHECK(status.pull_failures == 0);
  CHECK(status.pulls_deferred == 1);
  CHECK(status.sync_token == "p1");
  CHECK(status.policy_revision == std::optional<uint64_t>(3));
  CHECK(pep.Decide(Alice(nullptr), On("read")).IsPermit());
  // Start's pull is answered 503 too; the PEP's thread asks again after
  // about a second, though its poll is a minute away.
  ArmRevision(stub, "p2", 4, false);
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.policy_answers.push_back(busy);
  }
  auto began = std::chrono::steady_clock::now();
  pep.Start();
  CHECK(pep.GetStatus().pulls_deferred == 2);
  CHECK(pep.GetStatus().sync_token == "p1");
  CHECK(stub.Wait(std::chrono::seconds(5), [&] { return pep.GetStatus().policy_revision == std::optional<uint64_t>(4); }));
  CHECK(std::chrono::steady_clock::now() - began >= std::chrono::milliseconds(900));
  CHECK(!pep.Decide(Alice(nullptr), On("read")).IsPermit());
  CHECK(pep.GetStatus().pull_failures == 0);
  pep.Stop();
}

// The service's revision goes down legitimately when its database is
// restored from a backup or a memory store restarts. Before the fix the PEP
// refused the restored set for ever; now kRegressionAgreements answers in a
// row that agree on the lower revision and token are believed, and the
// service's set is pulled whole (with no token) and installed.

TEST(a_restored_lower_revision_is_adopted_after_three_agreeing_answers) {
  Stub stub;
  ArmLocal(stub);
  ArmRevision(stub, "p7", 7, true);
  Pep pep = Pep::Create(LocalConfig(stub, "l-rev-restore"));
  pep.PullNow();
  ArmRevision(stub, "q2", 2, false);  // restored: read denied, at 2
  for (int i = 1; i < kRegressionAgreements; i++) {
    pep.PullNow();
    Status status = pep.GetStatus();
    CHECK(status.sync_token == "p7");
    CHECK(status.policy_revision == std::optional<uint64_t>(7));
    CHECK(pep.Decide(Alice(nullptr), On("read")).IsPermit());
  }
  pep.PullNow();
  Status status = pep.GetStatus();
  CHECK(status.sync_token == "q2");
  CHECK(status.policy_revision == std::optional<uint64_t>(2));
  CHECK(status.last_error.empty());
  CHECK(status.pull_failures == 0);
  CHECK(!pep.Decide(Alice(nullptr), On("read")).IsPermit());
  // The set was taken by a full pull: asked with no token.
  CHECK(stub.SeenEnding("/xacml/pep/policies").back().Header("If-None-Match").empty());
  // The document revisions were replaced, not kept as a floor: the next
  // change sends the policy at 3, below the 7 held before the restore.
  ArmRevision(stub, "q3", 3, true);
  pep.PullNow();
  status = pep.GetStatus();
  CHECK(status.sync_token == "q3");
  CHECK(status.policy_revision == std::optional<uint64_t>(3));
  CHECK(pep.Decide(Alice(nullptr), On("read")).IsPermit());
}

TEST(a_single_stale_answer_between_newer_ones_is_still_refused) {
  Stub stub;
  ArmLocal(stub);
  ArmRevision(stub, "p5", 5, true);
  Pep pep = Pep::Create(LocalConfig(stub, "l-rev-stale"));
  pep.PullNow();
  for (int64_t n = 6; n < 6 + 3 * kRegressionAgreements; n++) {
    {
      std::lock_guard<std::mutex> lock(stub.script_mu);
      stub.script.policy_answers.push_back(PolicyAnswer("p4", J::integer(4), {Revised(OrdersPolicy(false), 4)}));
      stub.script.policy_answers.push_back(
          PolicyAnswer("p" + std::to_string(n), J::integer(n), {Revised(OrdersPolicy(true), n)}));
    }
    pep.PullNow();
    CHECK(pep.GetStatus().sync_token == "p" + std::to_string(n - 1));
    pep.PullNow();
    Status status = pep.GetStatus();
    CHECK(status.sync_token == "p" + std::to_string(n));
    CHECK(status.policy_revision == std::optional<uint64_t>(static_cast<uint64_t>(n)));
  }
  CHECK(pep.Decide(Alice(nullptr), On("read")).IsPermit());
  // Lower answers that do not agree (another revision or another token)
  // restart the count, and are never adopted.
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    for (int i = 0; i < 3 * kRegressionAgreements; i++) {
      int64_t revision = 3 + i % 2;
      stub.script.policy_answers.push_back(PolicyAnswer("x" + std::to_string(i), J::integer(revision),
                                                        {Revised(OrdersPolicy(false), revision)}));
    }
  }
  for (int i = 0; i < 3 * kRegressionAgreements; i++) pep.PullNow();
  CHECK(pep.GetStatus().sync_token == "p" + std::to_string(5 + 3 * kRegressionAgreements));
  CHECK(pep.Decide(Alice(nullptr), On("read")).IsPermit());
}

TEST(a_304_with_a_lower_revision_lowers_it_only_after_three_agreeing_answers) {
  Stub stub;
  ArmLocal(stub);
  ArmRevision(stub, "p1", 5, true);
  Pep pep = Pep::Create(LocalConfig(stub, "l-rev-304-lower"));
  pep.PullNow();
  // The same content, numbered from 2 after a memory store restarted: the
  // token is unchanged, so the service answers 304.
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.policy_revision = 2;
  }
  for (int i = 1; i < kRegressionAgreements; i++) {
    pep.PullNow();
    CHECK(pep.GetStatus().policy_revision == std::optional<uint64_t>(5));
  }
  pep.PullNow();
  Status status = pep.GetStatus();
  CHECK(status.policy_revision == std::optional<uint64_t>(2));
  CHECK(status.sync_token == "p1");
  CHECK(pep.Decide(Alice(nullptr), On("read")).IsPermit());
}

// The C PEP keeps the held copy of a document the service sends at an older
// revision. Once kRegressionAgreements answers say the service has that
// older copy (the 200 that brought it, then 304s for its token), the
// service's set wins whole.
TEST(a_document_kept_from_before_gives_way_after_three_agreeing_answers) {
  Stub stub;
  ArmLocal(stub);
  ArmRevision(stub, "p10", 10, true);
  Pep pep = Pep::Create(LocalConfig(stub, "l-rev-doc-restore"));
  pep.PullNow();
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.policies = {Revised(OrdersPolicy(false), 3)};
    stub.script.policy_token = "p11";
    stub.script.policy_revision = 11;
  }
  for (int i = 1; i < kRegressionAgreements; i++) {
    pep.PullNow();
    CHECK(pep.GetStatus().sync_token == "p11");
    CHECK(pep.Decide(Alice(nullptr), On("read")).IsPermit());
  }
  pep.PullNow();
  Status status = pep.GetStatus();
  CHECK(status.sync_token == "p11");
  CHECK(status.policy_revision == std::optional<uint64_t>(11));
  CHECK(!pep.Decide(Alice(nullptr), On("read")).IsPermit());
}

}  // namespace
