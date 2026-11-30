// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "credential.hpp"

#include "b64.hpp"
#include "version.hpp"

#include <openssl/sha.h>

#include <cctype>
#include <chrono>
#include <fstream>
#include <sys/stat.h>

namespace iya::pep {
namespace {

constexpr int kAssertionLifetimeS = 120;
constexpr int kRenewBeforeS = 30;
constexpr int kRefusedHoldS = 5;
constexpr const char *kTokenPath = "/oauth2/token";
constexpr const char *kJwtBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer";

int64_t NowS() {
  return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

std::string RStrip(std::string text) {
  while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back()))) text.pop_back();
  return text;
}

std::string LowerCopy(std::string text) {
  for (char &c : text) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return text;
}

std::optional<int64_t> Mtime(const std::string &path) {
  struct stat st;
  if (stat(path.c_str(), &st) != 0) return std::nullopt;
#if defined(__APPLE__)
  return static_cast<int64_t>(st.st_mtimespec.tv_sec) * 1000000000LL + st.st_mtimespec.tv_nsec;
#else
  return static_cast<int64_t>(st.st_mtim.tv_sec) * 1000000000LL + st.st_mtim.tv_nsec;
#endif
}

std::string ReadFile(const std::string &path) {
  std::ifstream in(path);
  if (!in) {
    throw PepError("config", "the assertion key " + path + " could not be read");
  }
  std::string pem((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  return pem;
}

J ParseBody(const std::string &body) {
  if (body.empty()) return J::nul();
  try {
    return Parse(body);
  } catch (const std::exception &) {
    return J::nul();
  }
}

std::string TextOf(const J &node, const char *field) {
  if (node.type != JType::Object) return {};
  const J *v = node.find(field);
  if (!v || v->type != JType::String) return {};
  return v->s;
}

std::string OriginOf(const std::string &url) {
  URL u;
  if (!ParseURL(url, u) || u.host.empty()) return {};
  return u.origin();
}

std::string Ath(const std::string &token) {
  unsigned char hash[SHA256_DIGEST_LENGTH];
  SHA256(reinterpret_cast<const unsigned char *>(token.data()), token.size(), hash);
  return B64URLEncode(hash, SHA256_DIGEST_LENGTH);
}

}  // namespace

int AudienceIndex(Audience audience) { return static_cast<int>(audience); }

const char *AudiencePath(Audience audience) {
  if (audience == Audience::Pep) return "/xacml/pep";
  if (audience == Audience::Audit) return "/admin-api";
  return "/access/v1";
}

const char *AudienceScope(Audience audience) {
  if (audience == Audience::Pep) return "xacml:pep";
  if (audience == Audience::Audit) return "xacml:pep-audit";
  return "authzen:evaluate";
}

Credential::Credential(const PepConfig &config)
    : name_(config.name),
      client_id_(config.client_id),
      base_(config.Base()),
      key_path_(config.assertion_key),
      ca_(config.tls_ca),
      timeout_ms_(static_cast<int>(config.timeout_ms)),
      loaded_(SigningKey::FromPem(ReadFile(config.assertion_key)), Mtime(config.assertion_key)) {}

void Credential::Arm() { SetHttpTimeoutMs(timeout_ms_); }

std::string Credential::Thumbprint() const {
  std::lock_guard<std::mutex> lock(key_mu_);
  return loaded_.key.Thumbprint();
}

bool Credential::ReloadKey() {
  std::optional<int64_t> modified = Mtime(key_path_);
  {
    std::lock_guard<std::mutex> lock(key_mu_);
    if (modified == loaded_.modified) return false;
  }
  Loaded fresh(SigningKey::FromPem(ReadFile(key_path_)), modified);
  bool changed = false;
  {
    std::lock_guard<std::mutex> lock(key_mu_);
    changed = loaded_.key.Thumbprint() != fresh.key.Thumbprint();
    loaded_ = std::move(fresh);
  }
  if (changed) {
    std::lock_guard<std::mutex> lock(token_mu_);
    for (int i = 0; i < 3; i++) tokens_[i].reset();
  }
  return changed;
}

void Credential::DropToken(Audience audience, const std::string &token) {
  std::lock_guard<std::mutex> lock(token_mu_);
  int index = AudienceIndex(audience);
  if (tokens_[index] && tokens_[index]->value == token) tokens_[index].reset();
}

std::optional<std::string> Credential::Fresh(Audience audience) {
  std::lock_guard<std::mutex> lock(token_mu_);
  const std::optional<Held> &held = tokens_[AudienceIndex(audience)];
  if (held && NowS() < held->renew_at) return held->value;
  return std::nullopt;
}

std::string Credential::Token(Audience audience) {
  if (auto held = Fresh(audience)) return *held;
  std::lock_guard<std::mutex> gate(gates_[AudienceIndex(audience)]);
  if (auto held = Fresh(audience)) return *held;
  {
    std::lock_guard<std::mutex> lock(token_mu_);
    const std::optional<Refused> &refused = refused_[AudienceIndex(audience)];
    if (refused && NowS() < refused->until) throw PepError("refused", refused->why);
  }
  try {
    Held fetched = Fetch(audience);
    std::string value = fetched.value;
    std::lock_guard<std::mutex> lock(token_mu_);
    tokens_[AudienceIndex(audience)] = std::move(fetched);
    refused_[AudienceIndex(audience)].reset();
    return value;
  } catch (const PepError &error) {
    if (std::string(error.code) == "refused") {
      std::lock_guard<std::mutex> lock(token_mu_);
      refused_[AudienceIndex(audience)] = Refused{NowS() + kRefusedHoldS, error.message};
    }
    throw;
  }
}

Credential::Held Credential::Fetch(Audience audience) {
  std::string token_url = base_ + kTokenPath;
  bool retried = false;
  while (true) {
    std::optional<std::string> nonce = Nonce(token_url, "token");
    std::string proof = Proof("POST", token_url, nullptr, nonce ? &*nonce : nullptr);
    std::vector<std::pair<std::string, std::string>> form = {
        {"grant_type", kJwtBearer},
        {"assertion", Assertion(token_url)},
        {"client_id", client_id_},
        {"scope", AudienceScope(audience)},
        {"resource", base_ + AudiencePath(audience)},
    };
    std::string body = FormEncode(form);
    std::vector<std::pair<std::string, std::string>> headers = {{"DPoP", proof}, {"Accept", "application/json"},
                                                               {"Content-Type", "application/x-www-form-urlencoded"}};
    Arm();
    HttpResult answer = Send(token_url, "POST", headers, &body, ca_);
    RememberNonce(token_url, "token", answer);
    J json = ParseBody(answer.body);
    std::string error = TextOf(json, "error");
    std::string dpop = HeaderJoined(answer, "DPoP-Nonce");
    if (answer.status == 400 && error == "use_dpop_nonce" && !retried && !dpop.empty()) {
      retried = true;
      continue;
    }
    if (answer.status != 200) {
      std::string description = TextOf(json, "error_description");
      std::string message = "the token endpoint refused " + std::string(AudienceScope(audience)) + " for " + name_ + ": " +
                            std::to_string(answer.status) + " " + error + " " + description;
      throw PepError("refused", RStrip(message));
    }
    std::string value = TextOf(json, "access_token");
    if (value.empty()) throw PepError("transport", "the token endpoint answered 200 without an access_token");
    std::string kind = TextOf(json, "token_type");
    if (LowerCopy(kind) != "dpop") throw PepError("refused", "the token endpoint issued a token that is not DPoP-bound");
    int64_t expires_in = 60;
    if (json.type == JType::Object) {
      const J *expires = json.find("expires_in");
      if (expires && expires->type == JType::Int && expires->i >= 0) expires_in = expires->i;
    }
    int64_t life = expires_in - kRenewBeforeS;
    if (life < 0) life = 0;
    return Held{value, NowS() + life};
  }
}

std::string Credential::Proof(const std::string &method, const std::string &url, const std::string *token,
                              const std::string *nonce) {
  J claims = J::obj();
  claims.set("jti", J::str(RandomId()));
  claims.set("htm", J::str(method));
  claims.set("htu", J::str(Htu(url)));
  claims.set("iat", J::integer(NowS()));
  if (token) claims.set("ath", J::str(Ath(*token)));
  if (nonce) claims.set("nonce", J::str(*nonce));
  std::lock_guard<std::mutex> lock(key_mu_);
  J header = J::obj();
  header.set("typ", J::str("dpop+jwt"));
  header.set("jwk", loaded_.key.Jwk());
  return loaded_.key.Jws(std::move(header), claims);
}

std::string Credential::Assertion(const std::string &audience) {
  int64_t now = NowS();
  J claims = J::obj();
  claims.set("iss", J::str(name_));
  claims.set("sub", J::str(name_));
  claims.set("aud", J::str(audience));
  claims.set("iat", J::integer(now));
  claims.set("exp", J::integer(now + kAssertionLifetimeS));
  claims.set("jti", J::str(RandomId()));
  std::lock_guard<std::mutex> lock(key_mu_);
  J header = J::obj();
  header.set("typ", J::str("JWT"));
  return loaded_.key.Jws(std::move(header), claims);
}

std::optional<std::string> Credential::Nonce(const std::string &url, const std::string &role) {
  std::string key = OriginOf(url) + " " + role;
  std::lock_guard<std::mutex> lock(nonce_mu_);
  for (const auto &kv : nonces_)
    if (kv.first == key) return kv.second;
  return std::nullopt;
}

void Credential::RememberNonce(const std::string &url, const std::string &role, const HttpResult &answer) {
  std::string nonce = HeaderJoined(answer, "DPoP-Nonce");
  size_t a = 0;
  while (a < nonce.size() && std::isspace(static_cast<unsigned char>(nonce[a]))) a++;
  size_t b = nonce.size();
  while (b > a && std::isspace(static_cast<unsigned char>(nonce[b - 1]))) b--;
  nonce = nonce.substr(a, b - a);
  if (nonce.empty()) return;
  std::string key = OriginOf(url) + " " + role;
  std::lock_guard<std::mutex> lock(nonce_mu_);
  for (auto &kv : nonces_) {
    if (kv.first == key) {
      kv.second = nonce;
      return;
    }
  }
  nonces_.emplace_back(key, nonce);
}

HttpResult Credential::Call(Audience audience, const std::string &method, const std::string &url, const std::string &accept,
                            const std::vector<std::pair<std::string, std::string>> &extra, const std::string *body,
                            const std::string &content_type) {
  std::string role = AudienceScope(audience);
  bool nonce_retried = false;
  bool token_replaced = false;
  while (true) {
    std::string token = Token(audience);
    std::optional<std::string> nonce = Nonce(url, role);
    std::vector<std::pair<std::string, std::string>> headers = {
        {"Authorization", "DPoP " + token},
        {"DPoP", Proof(method, url, &token, nonce ? &*nonce : nullptr)},
        {"Accept", accept},
    };
    if (!content_type.empty()) headers.emplace_back("Content-Type", content_type);
    headers.insert(headers.end(), extra.begin(), extra.end());
    std::string empty;
    const std::string *payload = body;
    if (!payload && method == "POST") payload = &empty;
    Arm();
    HttpResult answer = Send(url, method, headers, payload, ca_);
    RememberNonce(url, role, answer);
    if (answer.status == 401) {
      std::string challenge = LowerCopy(HeaderJoined(answer, "WWW-Authenticate"));
      std::string dpop = HeaderJoined(answer, "DPoP-Nonce");
      if (challenge.find("use_dpop_nonce") != std::string::npos && !nonce_retried && !dpop.empty()) {
        nonce_retried = true;
        continue;
      }
      if (challenge.find("invalid_token") != std::string::npos && !token_replaced) {
        token_replaced = true;
        DropToken(audience, token);
        continue;
      }
    }
    return answer;
  }
}

}  // namespace iya::pep
