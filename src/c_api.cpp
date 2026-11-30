// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "iya_pep.h"

#include "iya/pep.hpp"

#include <cstdio>
#include <cstring>
#include <string>

struct iya_pep {
  iya::pep::Pep pep;
  explicit iya_pep(iya::pep::Pep value) : pep(std::move(value)) {}
};

namespace {

void CopyError(char *error, size_t error_len, const std::string &text) {
  if (!error || error_len == 0) return;
  std::snprintf(error, error_len, "%s", text.c_str());
}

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

void iya_pep_destroy(iya_pep *pep) {
  try {
    delete pep;
  } catch (...) {
  }
}

}  // extern "C"
