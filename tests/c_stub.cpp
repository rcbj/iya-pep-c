// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "c_stub.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>

#include "key.hpp"
#include "stub.hpp"

#include <cstdlib>
#include <cstring>
#include <fstream>
#include <memory>

using iya::pep::J;
using namespace iya::pep::testing;

struct iya_pep_test_stub {
  Stub stub;
};

namespace {

char *Dup(const std::string &text) {
  char *out = static_cast<char *>(std::malloc(text.size() + 1));
  if (!out) return nullptr;
  std::memcpy(out, text.data(), text.size() + 1);
  return out;
}

}  // namespace

extern "C" {

iya_pep_test_stub *iya_pep_test_stub_new(void) {
  try {
    return new iya_pep_test_stub();
  } catch (...) {
    return nullptr;
  }
}

void iya_pep_test_stub_free(iya_pep_test_stub *stub) { delete stub; }

const char *iya_pep_test_stub_base(const iya_pep_test_stub *stub) { return stub->stub.base.c_str(); }

int iya_pep_test_stub_evaluation(iya_pep_test_stub *stub, int status, const char *body_json) {
  try {
    Scripted one;
    one.status = status;
    one.body = iya::pep::Parse(body_json);
    std::lock_guard<std::mutex> lock(stub->stub.script_mu);
    stub->stub.script.evaluations.push_back(std::move(one));
    return 0;
  } catch (...) {
    return -1;
  }
}

int iya_pep_test_stub_policy(iya_pep_test_stub *stub, const char *policy_id, const char *document) {
  try {
    J row = J::obj();
    row.set("name", J::str(policy_id));
    row.set("policyId", J::str(policy_id));
    row.set("kind", J::str("Policy"));
    row.set("version", J::str("1.0"));
    row.set("combiningAlgId", J::str("urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit"));
    row.set("isRoot", J::boolean(true));
    row.set("description", J::str(""));
    row.set("document", J::str(document));
    std::lock_guard<std::mutex> lock(stub->stub.script_mu);
    stub->stub.script.policies.push_back(std::move(row));
    return 0;
  } catch (...) {
    return -1;
  }
}

int iya_pep_test_stub_revision(iya_pep_test_stub *stub, long long revision) {
  std::lock_guard<std::mutex> lock(stub->stub.script_mu);
  stub->stub.script.policy_revision = static_cast<int64_t>(revision);
  return 0;
}

int iya_pep_test_stub_catalogue_row(iya_pep_test_stub *stub, const char *row_json) {
  try {
    J row = iya::pep::Parse(row_json);
    std::lock_guard<std::mutex> lock(stub->stub.script_mu);
    stub->stub.script.catalogue_rows.push_back(std::move(row));
    return 0;
  } catch (...) {
    return -1;
  }
}

size_t iya_pep_test_stub_count(const iya_pep_test_stub *stub, const char *suffix) { return stub->stub.Count(suffix); }

char *iya_pep_test_stub_last_body(const iya_pep_test_stub *stub, const char *suffix) {
  std::vector<Seen> seen = stub->stub.SeenEnding(suffix);
  return Dup(seen.empty() ? std::string() : seen.back().body);
}

char *iya_pep_test_key_file(const char *tag) {
  try {
    return Dup(KeyFile(tag));
  } catch (...) {
    return nullptr;
  }
}

int iya_pep_test_write_key(const char *path, int seed) {
  try {
    std::string text = "not a key\n";
    if (seed != 0) {
      uint8_t secret[32];
      std::memset(secret, seed, sizeof secret);
      text = iya::pep::EcPemFromSecret(secret, sizeof secret);
    }
    {
      std::ofstream out(path, std::ios::binary | std::ios::trunc);
      out << text;
      if (!out) return -1;
    }
    // A later modification time on every write, so a reload sees a change
    // whatever the file system's timestamp resolution.
    static int bump = 0;
    struct timespec times[2];
    clock_gettime(CLOCK_REALTIME, &times[0]);
    times[0].tv_sec += 2 + (++bump);
    times[1] = times[0];
    return utimensat(AT_FDCWD, path, times, 0) == 0 ? 0 : -1;
  } catch (...) {
    return -1;
  }
}

const char *iya_pep_test_name(void) { return kName; }

const char *iya_pep_test_application(void) { return kApp; }

}  // extern "C"
