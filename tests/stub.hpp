// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#ifndef IYA_PEP_TEST_STUB_HPP
#define IYA_PEP_TEST_STUB_HPP

#include "iya/json.hpp"

#include <atomic>
#include <chrono>
#include <deque>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace iya::pep::testing {

inline constexpr const char *kRealm = "r1";
inline constexpr const char *kName = "pep-orders";
inline constexpr const char *kIdentity = "cn=pep-orders,ou=users,dc=example,dc=com";
inline constexpr const char *kApp = "orders";

struct Seen {
  std::string method;
  std::string path;
  std::string query;
  std::vector<std::pair<std::string, std::string>> headers;
  std::string body;

  std::string Header(const std::string &name) const;
  J Json() const;
  std::string Form(const std::string &key) const;
  bool HasForm(const std::string &key) const;
  J Proof() const;
  J ProofHeader() const;
};

struct Scripted {
  int status = 200;
  J body = J::obj();
  std::vector<std::pair<std::string, std::string>> headers;
};

struct Script {
  bool token_nonce_first = false;
  bool token_refused = false;
  std::deque<Scripted> evaluations;
  int evaluation_status = 200;
  J evaluation_body = J::obj();
  // When set (and no scripted evaluation is queued), the evaluation's answer is
  // computed from the request body: the concurrency tests answer per subject.
  std::function<J(const J &body)> evaluation_by_body;
  int heartbeat_status = 200;
  bool heartbeat_current = true;
  std::vector<J> policies;
  std::string policy_token = "p1";
  // When set, the policy set's top-level revision: in the 200's body and in
  // the Policy-Revision header of the 200 and the 304, as iya-sts sends it.
  std::optional<int64_t> policy_revision;
  // Answers to the policy pull, taken in order before the scripted set: a
  // node of the service a moment behind (an older revision), a 503 with
  // Retry-After. A 304 is sent without a body.
  std::deque<Scripted> policy_answers;
  std::vector<J> catalogue_rows;
  std::string catalogue_token = "c1";
  bool obligations_profile = false;
  std::string pip_answer;
  int register_status = 201;
  Script();
};

class Stub {
 public:
  Stub();
  ~Stub();
  Stub(Stub &&) = delete;
  Stub &operator=(Stub &&) = delete;
  Stub(const Stub &) = delete;
  Stub &operator=(const Stub &) = delete;

  std::string base;
  std::mutex script_mu;
  Script script;

  std::vector<Seen> SeenEnding(const std::string &suffix) const;
  size_t Count(const std::string &suffix) const;
  bool Wait(std::chrono::milliseconds limit, const std::function<bool()> &ready) const;

 private:
  int listen_fd_ = -1;
  int wake_fd_ = -1;
  std::thread thread_;
  std::atomic<bool> stop_{false};
  mutable std::mutex seen_mu_;
  std::vector<Seen> seen_;
};

std::string KeyFile(const std::string &tag);

}  // namespace iya::pep::testing

#endif
