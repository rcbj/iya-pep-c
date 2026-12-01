// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

/* The stub iya-sts of tests/stub.hpp, reachable from the C test. */

#ifndef IYA_PEP_TEST_C_STUB_H
#define IYA_PEP_TEST_C_STUB_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct iya_pep_test_stub iya_pep_test_stub;

iya_pep_test_stub *iya_pep_test_stub_new(void);
void iya_pep_test_stub_free(iya_pep_test_stub *stub);
/* The stub's base URL, the realm included; valid until the stub is freed. */
const char *iya_pep_test_stub_base(const iya_pep_test_stub *stub);
/* The next answer of POST /access/v1/evaluation. */
int iya_pep_test_stub_evaluation(iya_pep_test_stub *stub, int status, const char *body_json);
/* A root policy the pull serves (local mode), and a catalogue row. */
int iya_pep_test_stub_policy(iya_pep_test_stub *stub, const char *policy_id, const char *document);
int iya_pep_test_stub_catalogue_row(iya_pep_test_stub *stub, const char *row_json);
/* The repository revision the pull reports (body and Policy-Revision). */
int iya_pep_test_stub_revision(iya_pep_test_stub *stub, long long revision);
/* How many requests ended with suffix, and the body of the last one ("" when
   none; a new string the caller frees with free). */
size_t iya_pep_test_stub_count(const iya_pep_test_stub *stub, const char *suffix);
char *iya_pep_test_stub_last_body(const iya_pep_test_stub *stub, const char *suffix);
/* A new EC P-256 key file for tag; a new string (free). */
char *iya_pep_test_key_file(const char *tag);
/* Overwrites path with another EC P-256 key (seed differs from the one
   iya_pep_test_key_file writes), or with text that is not a key when seed is
   0. Returns 0 or -1. */
int iya_pep_test_write_key(const char *path, int seed);
/* The stub's PEP name and application. */
const char *iya_pep_test_name(void);
const char *iya_pep_test_application(void);

#ifdef __cplusplus
}
#endif

#endif
