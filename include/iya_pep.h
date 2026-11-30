// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#ifndef IYA_PEP_H
#define IYA_PEP_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* A Permit is HTTP 200. A Deny, an Unavailable, and any fault are HTTP 403. */
#define IYA_PEP_HTTP_PERMIT 200
#define IYA_PEP_HTTP_DENY 403

typedef struct iya_pep iya_pep;

/* config_json is the pep section (camelCase). default_pdp_url and
   default_application fill pdpUrl and application when the section omits them.
   Returns 0 and a PEP, or -1 and a message in error (which may be NULL). */
int iya_pep_create(const char *config_json, const char *default_pdp_url, const char *default_application,
                   iya_pep **out, char *error, size_t error_len);

int iya_pep_start(iya_pep *pep, char *error, size_t error_len);
int iya_pep_stop(iya_pep *pep);

/* The HTTP status of the decision: 200 for a Permit, 403 for everything else,
   a NULL pep and any failure included. */
int iya_pep_decide(iya_pep *pep, const char *subject_id, const char *action, const char *resource_type,
                   const char *resource_id);

void iya_pep_destroy(iya_pep *pep);

/* 200 when permit is non-zero, 403 otherwise. */
int iya_pep_http_status(int permit);

#ifdef __cplusplus
}
#endif

#endif
