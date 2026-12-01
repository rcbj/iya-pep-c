// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "iya_pep.h"

#include "c_stub.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *current = "";

static int fail(int line, const char *msg) {
  fprintf(stderr, "%s: line %d: %s\n", current, line, msg);
  return 1;
}

#define CHECK(cond)                       \
  do {                                    \
    if (!(cond)) return fail(__LINE__, #cond); \
  } while (0)

#define S "http://www.w3.org/2001/XMLSchema#string"
#define ACTION_IS(name)                                                                                 \
  "<Target><AnyOf><AllOf><Match MatchId=\"urn:oasis:names:tc:xacml:1.0:function:string-equal\">"       \
  "<AttributeValue DataType=\"" S "\">" name "</AttributeValue><AttributeDesignator Category=\""         \
  "urn:oasis:names:tc:xacml:3.0:attribute-category:action\" AttributeId=\""                             \
  "urn:oasis:names:tc:xacml:1.0:action:action-id\" DataType=\"" S "\" MustBePresent=\"false\"/>"         \
  "</Match></AllOf></AnyOf></Target>"

/* read is allowed; update only with the acr claim urn:example:mfa, which the
   catalogue maps to urn:example:acr. */
static const char *kPolicy =
    "<Policy xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" PolicyId=\"orders\" Version=\"1.0\" "
    "RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit\"><Target/>"
    "<Rule RuleId=\"read\" Effect=\"Permit\">" ACTION_IS("read") "</Rule>"
    "<Rule RuleId=\"update\" Effect=\"Permit\">" ACTION_IS("update")
    "<Condition><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:string-is-in\">"
    "<AttributeValue DataType=\"" S "\">urn:example:mfa</AttributeValue><AttributeDesignator Category=\""
    "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject\" AttributeId=\"urn:example:acr\" "
    "DataType=\"" S "\" MustBePresent=\"false\"/></Apply></Condition></Rule></Policy>";

static iya_pep *make(iya_pep_test_stub *stub, const char *mode, const char *tag, char **key_out) {
  char section[1024];
  char error[512];
  iya_pep *pep = NULL;
  char *key = iya_pep_test_key_file(tag);
  if (!key) return NULL;
  snprintf(section, sizeof section, "{\"name\":\"%s\",\"assertionKey\":\"%s\",\"mode\":\"%s\"}", iya_pep_test_name(),
           key, mode);
  if (iya_pep_create(section, iya_pep_test_stub_base(stub), iya_pep_test_application(), &pep, error, sizeof error) !=
      0) {
    fprintf(stderr, "%s: create: %s\n", current, error);
    pep = NULL;
  }
  if (key_out) {
    *key_out = key;
  } else {
    free(key);
  }
  return pep;
}

static int has(const char *text, const char *part) { return text && strstr(text, part) != NULL; }

static const char *kAlice = "{\"type\":\"user\",\"id\":\"alice\",\"properties\":{\"acr\":\"urn:example:mfa\"}}";
static const char *kRead = "{\"action\":{\"name\":\"read\"},\"resource\":{\"type\":\"order\",\"id\":\"42\"}}";

/* A Permit is 200 and a Deny 403, from a stub iya-sts, through both decide
   calls; a NULL PEP and a PEP with nothing to decide on are 403. */
static int c_api_a_permit_is_200(void) {
  iya_pep_test_stub *stub = iya_pep_test_stub_new();
  iya_pep *pep;
  iya_pep *idle;
  char error[512];
  int status = 0;
  char *decision = NULL;
  CHECK(stub);
  CHECK(iya_pep_http_status(1) == IYA_PEP_HTTP_PERMIT);
  CHECK(iya_pep_http_status(0) == IYA_PEP_HTTP_DENY);
  CHECK(iya_pep_decide(NULL, "alice", "read", "order", "42") == IYA_PEP_HTTP_DENY);
  pep = make(stub, "central", "c-permit", NULL);
  CHECK(pep);
  CHECK(iya_pep_test_stub_evaluation(stub, 200, "{\"decision\":true}") == 0);
  CHECK(iya_pep_test_stub_evaluation(stub, 200, "{\"decision\":false,\"context\":{\"reason_admin\":{\"en\":\"no\"}}}") ==
        0);
  CHECK(iya_pep_decide(pep, "alice", "read", "order", "42") == IYA_PEP_HTTP_PERMIT);
  CHECK(iya_pep_decide(pep, "alice", "read", "order", "42") == IYA_PEP_HTTP_DENY);
  CHECK(iya_pep_test_stub_evaluation(stub, 200, "{\"decision\":true}") == 0);
  CHECK(iya_pep_test_stub_evaluation(stub, 200, "{\"decision\":false,\"context\":{\"reason_admin\":{\"en\":\"no\"}}}") ==
        0);
  CHECK(iya_pep_decide_json(pep, kAlice, kRead, &status, &decision) == 0);
  CHECK(status == 200);
  CHECK(has(decision, "\"kind\":\"permit\"") && has(decision, "\"httpStatus\":200"));
  iya_pep_string_free(decision);
  decision = NULL;
  CHECK(iya_pep_decide_json(pep, kAlice, kRead, &status, &decision) == 0);
  CHECK(status == 403);
  CHECK(has(decision, "\"kind\":\"deny\"") && has(decision, "\"why\":\"no\"") && has(decision, "\"httpStatus\":403"));
  iya_pep_string_free(decision);
  CHECK(iya_pep_test_stub_count(stub, "/access/v1/evaluation") == 4);
  /* A local PEP that has pulled nothing is 403. */
  idle = make(stub, "local", "c-idle", NULL);
  CHECK(idle);
  CHECK(iya_pep_decide(idle, "alice", "read", "order", "42") == IYA_PEP_HTTP_DENY);
  error[0] = '\0';
  CHECK(iya_pep_start(idle, error, sizeof error) == 0);
  CHECK(iya_pep_stop(idle) == 0);
  iya_pep_destroy(idle);
  iya_pep_destroy(pep);
  iya_pep_test_stub_free(stub);
  return 0;
}

/* The claims, the action and resource properties and the context reach the
   service; the answer's obligations and advice come back; a request that
   cannot be read is -1 and 403; local mode decides on the claims too. */
static int c_api_decide_json_carries_the_request_and_the_answer(void) {
  iya_pep_test_stub *stub = iya_pep_test_stub_new();
  iya_pep *pep;
  iya_pep *local;
  int status = 0;
  char *decision = NULL;
  char *body;
  char error[512];
  const char *access =
      "{\"action\":{\"name\":\"read\",\"properties\":{\"method\":\"GET\"}},"
      "\"resource\":{\"type\":\"order\",\"id\":\"42\",\"properties\":{\"owner\":\"bob\"}},"
      "\"context\":{\"ip\":\"10.0.0.1\",\"application\":\"forged\"}}";
  CHECK(stub);
  /* A claim is sent only when the catalogue declares it; email is not. */
  CHECK(iya_pep_test_stub_catalogue_row(
            stub, "{\"object\":\"subject\",\"property\":\"acr\",\"attributeId\":\"urn:example:acr\"}") == 0);
  pep = make(stub, "central", "c-json", NULL);
  CHECK(pep);
  if (iya_pep_pull_now(pep, error, sizeof error) != 0) return fail(__LINE__, error);
  CHECK(iya_pep_decide_json(pep,
                            "{\"id\":\"alice\",\"properties\":{\"acr\":\"urn:example:mfa\","
                            "\"email\":\"alice@example.com\"}}",
                            access, &status, &decision) == 0);
  CHECK(status == 200 && has(decision, "\"kind\":\"permit\""));
  iya_pep_string_free(decision);
  decision = NULL;
  body = iya_pep_test_stub_last_body(stub, "/access/v1/evaluation");
  CHECK(has(body, "\"acr\":\"urn:example:mfa\"") && !has(body, "alice@example.com"));
  CHECK(has(body, "\"method\":\"GET\""));
  CHECK(has(body, "\"owner\":\"bob\""));
  CHECK(has(body, "\"ip\":\"10.0.0.1\""));
  CHECK(has(body, "\"application\":\"orders\"") && !has(body, "forged"));
  free(body);
  iya_pep_destroy(pep);

  {
    char section[1024];
    char *key = iya_pep_test_key_file("c-obligations");
    CHECK(key);
    snprintf(section, sizeof section,
             "{\"name\":\"%s\",\"assertionKey\":\"%s\",\"mode\":\"central\",\"supportedObligations\":[\"step-up\"]}",
             iya_pep_test_name(), key);
    free(key);
    pep = NULL;
    CHECK(iya_pep_create(section, iya_pep_test_stub_base(stub), iya_pep_test_application(), &pep, error,
                         sizeof error) == 0);
  }
  CHECK(iya_pep_test_stub_evaluation(
            stub, 200,
            "{\"decision\":true,\"context\":{\"obligations\":[{\"id\":\"o1\",\"type\":\"step-up\","
            "\"properties\":{\"acr_value\":\"phr\"}}],\"advice\":[{\"id\":\"urn:example:advice:banner\","
            "\"attributes\":[{\"id\":\"urn:example:text\",\"value\":\"be careful\"}]}]}}") == 0);
  CHECK(iya_pep_decide_json(pep, kAlice, access, &status, &decision) == 0);
  CHECK(status == 200);
  CHECK(has(decision, "\"kind\":\"permit\""));
  CHECK(has(decision, "\"obligations\":[{\"id\":\"o1\",\"type\":\"step-up\",\"properties\":{\"acr_value\":\"phr\"}}]"));
  CHECK(has(decision, "\"advice\":[{\"id\":\"urn:example:advice:banner\",\"type\":\"urn:example:advice:banner\""));
  CHECK(has(decision, "\"urn:example:text\":\"be careful\""));
  iya_pep_string_free(decision);
  decision = NULL;

  /* What cannot be read is -1, 403 and unavailable, and nothing is asked. */
  CHECK(iya_pep_decide_json(pep, "not json", kRead, &status, &decision) == -1);
  CHECK(status == 403 && has(decision, "\"kind\":\"unavailable\"") && has(decision, "subject_json"));
  iya_pep_string_free(decision);
  decision = NULL;
  CHECK(iya_pep_decide_json(pep, kAlice, "{\"action\":{\"name\":7}}", &status, &decision) == -1);
  CHECK(status == 403 && has(decision, "action.name"));
  iya_pep_string_free(decision);
  decision = NULL;
  CHECK(iya_pep_decide_json(NULL, kAlice, kRead, &status, &decision) == -1);
  CHECK(status == 403 && has(decision, "\"kind\":\"unavailable\""));
  iya_pep_string_free(decision);
  CHECK(iya_pep_decide_json(pep, kAlice, kRead, NULL, NULL) == 0);  /* the stub's default answer */
  CHECK(iya_pep_test_stub_count(stub, "/access/v1/evaluation") == 3);
  iya_pep_destroy(pep);

  /* Local mode: the claim reaches the policy through the catalogue. */
  CHECK(iya_pep_test_stub_policy(stub, "orders", kPolicy) == 0);
  local = make(stub, "local", "c-local", NULL);
  CHECK(local);
  if (iya_pep_pull_now(local, error, sizeof error) != 0) return fail(__LINE__, error);
  CHECK(iya_pep_decide_json(local, kAlice, "{\"action\":\"update\",\"resource\":{\"type\":\"order\",\"id\":\"42\"}}",
                            &status, NULL) == 0);
  CHECK(status == 200);
  CHECK(iya_pep_decide_json(local, "{\"id\":\"alice\"}",
                            "{\"action\":\"update\",\"resource\":{\"type\":\"order\",\"id\":\"42\"}}", &status,
                            &decision) == 0);
  CHECK(status == 403 && has(decision, "\"kind\":\"deny\""));
  iya_pep_string_free(decision);
  CHECK(iya_pep_test_stub_count(stub, "/access/v1/evaluation") == 3);
  iya_pep_destroy(local);
  iya_pep_test_stub_free(stub);
  return 0;
}

/* The thumbprints, a key reload, the policy event, the stream state, a pull
   and the status. */
static int c_api_keys_events_pull_and_status(void) {
  /* RFC 7638 section 3.1. */
  static const char *kJwk =
      "{\"kty\":\"RSA\",\"n\":\"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6"
      "tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQ"
      "MicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHa"
      "Q-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw\",\"e\":\"AQAB\",\"alg\":\"RS256\",\"kid\":\"2011-04-29\"}";
  iya_pep_test_stub *stub = iya_pep_test_stub_new();
  iya_pep *pep;
  char *key = NULL;
  char *thumb;
  char *again;
  char *status;
  char error[512];
  int changed = -1;
  FILE *file;
  char pem[4096];
  size_t n;
  CHECK(stub);
  thumb = iya_pep_jwk_thumbprint(kJwk);
  CHECK(thumb && strcmp(thumb, "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs") == 0);
  iya_pep_string_free(thumb);
  CHECK(iya_pep_jwk_thumbprint("{\"kty\":\"none\"}") == NULL);
  CHECK(iya_pep_jwk_thumbprint("garbage") == NULL);
  CHECK(iya_pep_pem_thumbprint("not a key") == NULL);
  CHECK(iya_pep_pem_thumbprint(NULL) == NULL);
  CHECK(iya_pep_key_thumbprint(NULL) == NULL);
  CHECK(iya_pep_status_json(NULL) == NULL);
  CHECK(iya_pep_on_policy_event(NULL, "{}") == -1);
  CHECK(iya_pep_set_event_stream(NULL, IYA_PEP_EVENT_STREAM_NONE) == -1);
  CHECK(iya_pep_pull_now(NULL, error, sizeof error) == -1);
  CHECK(iya_pep_reload_key(NULL, &changed, error, sizeof error) == -1);
  iya_pep_string_free(NULL);

  pep = make(stub, "local", "c-status", &key);
  CHECK(pep && key);
  file = fopen(key, "rb");
  CHECK(file);
  n = fread(pem, 1, sizeof pem - 1, file);
  fclose(file);
  pem[n] = '\0';
  thumb = iya_pep_key_thumbprint(pep);
  again = iya_pep_pem_thumbprint(pem);
  CHECK(thumb && again && strcmp(thumb, again) == 0 && strlen(thumb) == 43);
  iya_pep_string_free(again);

  CHECK(iya_pep_reload_key(pep, &changed, error, sizeof error) == 0 && changed == 0);
  CHECK(iya_pep_test_write_key(key, 5) == 0);
  CHECK(iya_pep_reload_key(pep, &changed, error, sizeof error) == 0 && changed == 1);
  again = iya_pep_key_thumbprint(pep);
  CHECK(again && strcmp(again, thumb) != 0);
  iya_pep_string_free(thumb);
  thumb = again;
  CHECK(iya_pep_test_write_key(key, 0) == 0);
  error[0] = '\0';
  CHECK(iya_pep_reload_key(pep, &changed, error, sizeof error) == -1 && changed == 0 && error[0] != '\0');
  again = iya_pep_key_thumbprint(pep);
  CHECK(again && strcmp(again, thumb) == 0);
  iya_pep_string_free(again);
  CHECK(iya_pep_test_write_key(key, 5) == 0);

  CHECK(iya_pep_test_stub_policy(stub, "orders", kPolicy) == 0);
  if (iya_pep_pull_now(pep, error, sizeof error) != 0) return fail(__LINE__, error);
  CHECK(iya_pep_test_stub_count(stub, "/xacml/pep/policies") == 1);
  CHECK(iya_pep_on_policy_event(pep, "{\"pep\":\"someone-else\"}") == 0);
  CHECK(iya_pep_on_policy_event(pep, "{\"pep\":\"pep-orders\"}") == 1);
  CHECK(iya_pep_on_policy_event(pep, "not json") == -1);
  CHECK(iya_pep_set_event_stream(pep, IYA_PEP_EVENT_STREAM_REQUESTED) == 0);
  CHECK(iya_pep_set_event_stream(pep, (iya_pep_event_stream)9) == -1);
  CHECK(iya_pep_decide(pep, "alice", "read", "order", "42") == IYA_PEP_HTTP_PERMIT);

  status = iya_pep_status_json(pep);
  CHECK(status);
  CHECK(has(status, "\"name\":\"pep-orders\"") && has(status, "\"mode\":\"local\""));
  CHECK(has(status, "\"application\":\"orders\"") && has(status, "\"holdsPolicy\":true"));
  CHECK(has(status, "\"eventStream\":\"requested\"") && has(status, "\"eventsReceived\":1"));
  CHECK(has(status, "\"eventsIgnored\":1") && has(status, "\"pulls\":1") && has(status, "\"decisions\":1"));
  CHECK(has(status, "\"allowed\":1") && has(status, "\"policyCount\":1"));
  CHECK(has(status, "\"sinceLastPull\":") && has(status, "\"running\":false"));
  CHECK(has(status, "\"keyThumbprint\":\"") && has(status, thumb));
  CHECK(!has(status, "untilNextPull"));
  CHECK(!has(status, "policyRevision") && has(status, "\"pullsStale\":0"));
  iya_pep_string_free(status);
  iya_pep_string_free(thumb);

  /* The revision a 304 reports is the one held. */
  CHECK(iya_pep_test_stub_revision(stub, 7) == 0);
  if (iya_pep_pull_now(pep, error, sizeof error) != 0) return fail(__LINE__, error);
  status = iya_pep_status_json(pep);
  CHECK(has(status, "\"policyRevision\":7") && has(status, "\"pullsDeferred\":0"));
  iya_pep_string_free(status);

  /* A pull the service refuses is -1 with the reason, and what is held stays. */
  iya_pep_test_stub_free(stub);
  error[0] = '\0';
  CHECK(iya_pep_pull_now(pep, error, sizeof error) == -1 && error[0] != '\0');
  status = iya_pep_status_json(pep);
  CHECK(has(status, "\"holdsPolicy\":true") && has(status, "\"pullFailures\":1"));
  iya_pep_string_free(status);
  iya_pep_destroy(pep);
  remove(key);
  free(key);
  return 0;
}

int main(int argc, char **argv) {
  const char *only = argc > 1 ? argv[1] : "";
  struct {
    const char *name;
    int (*run)(void);
  } tests[] = {{"c_api_a_permit_is_200", c_api_a_permit_is_200},
               {"c_api_decide_json_carries_the_request_and_the_answer",
                c_api_decide_json_carries_the_request_and_the_answer},
               {"c_api_keys_events_pull_and_status", c_api_keys_events_pull_and_status}};
  size_t i;
  int ran = 0;
  for (i = 0; i < sizeof tests / sizeof tests[0]; i++) {
    if (only[0] != '\0' && strcmp(only, tests[i].name) != 0) continue;
    current = tests[i].name;
    if (tests[i].run() != 0) return 1;
    printf("%s ok\n", tests[i].name);
    ran++;
  }
  return ran ? 0 : 2;
}
