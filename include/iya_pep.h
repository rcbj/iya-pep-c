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

/* The full decision, as the C++ Pep::Decide makes it.

   subject_json is the AuthZEN subject: {"type":"user","id":"alice",
   "properties":{"acr":"...","amr":["pwd"]}}. type defaults to "user" and
   properties to {}. The claims reach the policy only through the realm's
   attribute catalogue.

   access_json is the rest of the AuthZEN evaluation:
     {"action":{"name":"read","properties":{...}},
      "resource":{"type":"document","id":"1","properties":{...}},
      "context":{...}}
   action may also be just its name as a string. context's application and
   supported_obligations are the PEP's and are overwritten.

   *out_status (when out_status is not NULL) is 200 for a Permit and 403 for
   everything else. *out_decision_json (when not NULL) is a new string,
   freed with iya_pep_string_free:
     {"kind":"permit"|"deny"|"unavailable","why":"...","httpStatus":200,
      "obligations":[{"id":"...","type":"step-up","properties":{...}}],
      "advice":[...]}
   A Permit's obligations must be discharged before access is given; advice
   may be ignored.

   Returns 0 when a decision was made, whatever it is. Returns -1 when the
   arguments could not be read (a NULL pep, JSON that is not an object of the
   shape above); the status is then 403 and the decision is "unavailable"
   with the reason in why. It never answers 200 on a failure. */
int iya_pep_decide_json(iya_pep *pep, const char *subject_json, const char *access_json, int *out_status,
                        char **out_decision_json);

/* The RFC 7638 JWK thumbprint (base64url SHA-256) of the PEP's own key, as
   a new string (iya_pep_string_free), or NULL for a NULL pep. A host refuses
   a PEP key whose thumbprint is one of its own keys'. */
char *iya_pep_key_thumbprint(const iya_pep *pep);

/* The thumbprint of the private or public key in pem, or NULL when pem is not
   a key this library reads. A new string (iya_pep_string_free). */
char *iya_pep_pem_thumbprint(const char *pem);

/* The thumbprint of a public JWK given as JSON, or NULL when it is not one.
   A new string (iya_pep_string_free). */
char *iya_pep_jwk_thumbprint(const char *jwk_json);

/* Reads assertionKey again. *changed (may be NULL) is 1 when the key is a
   different key, and then the PEP's tokens are dropped. Returns 0, or -1 and
   a message in error when the file is not a key the PEP can use; the key
   held is kept. */
int iya_pep_reload_key(iya_pep *pep, int *changed, char *error, size_t error_len);

/* A Shared Signals pep-policies-changed event's payload (the event object,
   as JSON). Returns 1 when acted on (cached permits dropped, a pull asked
   for), 0 when it names another PEP, and -1 for a NULL pep or bad JSON. */
int iya_pep_on_policy_event(iya_pep *pep, const char *event_json);

/* What the host's signal stream carries for this PEP, as the heartbeat
   reports it: with a stream that is requested the PEP waits for the event
   (or a stale heartbeat) instead of polling. */
typedef enum iya_pep_event_stream {
  IYA_PEP_EVENT_STREAM_NONE = 0,
  IYA_PEP_EVENT_STREAM_REQUESTED = 1,
  IYA_PEP_EVENT_STREAM_EXCLUDED = 2,
  IYA_PEP_EVENT_STREAM_DOWN = 3
} iya_pep_event_stream;

/* Returns 0, or -1 for a NULL pep or a state that is not one of the four. */
int iya_pep_set_event_stream(iya_pep *pep, iya_pep_event_stream state);

/* Pulls the policy set and the catalogue now. Returns 0, or -1 and a message
   in error; what was held is kept. */
int iya_pep_pull_now(iya_pep *pep, char *error, size_t error_len);

/* The PEP's status as a JSON object with camelCase members (name, mode,
   application, registered, running, holdsPolicy, policyCount, syncToken,
   policyRevision (local mode; left out until a revision is held), decisions,
   allowed, refused, unavailable, undischargeable, keyThumbprint, lastError,
   pdpUrl, protocolVersion, eventStream, the counters, and the times in
   milliseconds: uptime, sincePolicyUpdate, sinceLastPull, untilNextPull,
   sinceLastHeartbeat, untilNextHeartbeat, sinceLastEvent, each left out
   until it has happened). Holds no secret. A new string
   (iya_pep_string_free), or NULL for a NULL pep. */
char *iya_pep_status_json(const iya_pep *pep);

/* Frees a string this library returned. NULL is ignored. */
void iya_pep_string_free(char *value);

#ifdef __cplusplus
}
#endif

#endif
