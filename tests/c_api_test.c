// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "iya_pep.h"

#include <stdio.h>
#include <string.h>

static int fail(const char *msg) {
  fprintf(stderr, "c_api_a_permit_is_200: %s\n", msg);
  return 1;
}

int main(int argc, char **argv) {
  const char *only = argc > 1 ? argv[1] : "";
  iya_pep *pep = NULL;
  char error[512];
  int status;
  const char *json =
      "{\"name\":\"pep-c\",\"assertionKey\":\"tests/data/ec-test.pem\","
      "\"mode\":\"local\",\"application\":\"app\"}";
  if (only[0] != '\0' && strcmp(only, "c_api_a_permit_is_200") != 0) return 2;
  if (iya_pep_http_status(1) != IYA_PEP_HTTP_PERMIT) return fail("a Permit is 200");
  if (iya_pep_http_status(0) != IYA_PEP_HTTP_DENY) return fail("anything else is 403");
  if (iya_pep_decide(NULL, "alice", "read", "document", "1") != IYA_PEP_HTTP_DENY) return fail("a null PEP is 403");
  error[0] = '\0';
  if (iya_pep_create(json, "http://127.0.0.1:9/realm/r1", "app", &pep, error, sizeof error) != 0)
    return fail(error[0] ? error : "create");
  status = iya_pep_decide(pep, "alice", "read", "document", "1");
  if (status != IYA_PEP_HTTP_DENY) return fail("no policy is 403");
  if (iya_pep_start(pep, error, sizeof error) != 0) return fail(error[0] ? error : "start");
  if (iya_pep_stop(pep) != 0) return fail("stop");
  iya_pep_destroy(pep);
  printf("c_api_a_permit_is_200 ok\n");
  return 0;
}
