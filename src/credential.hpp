// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#ifndef IYA_PEP_CREDENTIAL_HPP
#define IYA_PEP_CREDENTIAL_HPP

#include "iya/pep.hpp"
#include "key.hpp"

#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "http.hpp"

namespace iya::pep {

enum class Audience { Pep, Audit, Access };

int AudienceIndex(Audience audience);
const char *AudiencePath(Audience audience);
const char *AudienceScope(Audience audience);

class Credential {
 public:
  explicit Credential(const PepConfig &config);
  std::string Thumbprint() const;
  bool ReloadKey();
  void DropToken(Audience audience, const std::string &token);
  HttpResult Call(Audience audience, const std::string &method, const std::string &url, const std::string &accept,
                  const std::vector<std::pair<std::string, std::string>> &extra, const std::string *body,
                  const std::string &content_type);

 private:
  struct Held {
    std::string value;
    int64_t renew_at = 0;
  };
  struct Refused {
    int64_t until = 0;
    std::string why;
  };
  struct Loaded {
    SigningKey key;
    std::optional<int64_t> modified;
    Loaded(SigningKey k, std::optional<int64_t> m) : key(std::move(k)), modified(m) {}
  };

  std::string Token(Audience audience);
  Held Fetch(Audience audience);
  std::optional<std::string> Fresh(Audience audience);
  std::string Proof(const std::string &method, const std::string &url, const std::string *token, const std::string *nonce);
  std::string Assertion(const std::string &audience);
  std::optional<std::string> Nonce(const std::string &url, const std::string &role);
  void RememberNonce(const std::string &url, const std::string &role, const HttpResult &answer);
  void Arm();

  std::string name_;
  std::string client_id_;
  std::string base_;
  std::string key_path_;
  std::string ca_;
  int timeout_ms_;
  mutable std::mutex key_mu_;
  Loaded loaded_;
  std::mutex token_mu_;
  std::optional<Held> tokens_[3];
  std::optional<Refused> refused_[3];
  std::mutex gates_[3];
  std::mutex nonce_mu_;
  std::vector<std::pair<std::string, std::string>> nonces_;
};

}  // namespace iya::pep

#endif
