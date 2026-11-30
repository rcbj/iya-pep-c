// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#ifndef IYA_PEP_KEY_HPP
#define IYA_PEP_KEY_HPP

#include <openssl/evp.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <string>

#include "iya/json.hpp"

namespace iya::pep {

struct EvpFree {
  void operator()(EVP_PKEY *key) const {
    if (key) EVP_PKEY_free(key);
  }
};

class SigningKey {
 public:
  static SigningKey FromPem(const std::string &pem);
  const char *Alg() const { return alg_; }
  const J &Jwk() const { return jwk_; }
  const std::string &Thumbprint() const { return thumbprint_; }
  std::string Jws(J header, const J &claims) const;
  EVP_PKEY *Raw() const { return key_.get(); }

 private:
  std::unique_ptr<EVP_PKEY, EvpFree> key_;
  const char *alg_ = "ES256";
  J jwk_ = J::obj();
  std::string thumbprint_;
};

std::optional<std::string> JwkThumbprint(const J &jwk);
std::optional<std::string> PemThumbprint(const std::string &pem);
// 128 random bits in hex. Throws when the randomness source fails.
std::string RandomId();
// RandomId over a RAND_bytes-shaped source, for the tests.
std::string RandomIdFrom(int (*source)(unsigned char *, int));
std::string EcPemFromSecret(const uint8_t *secret, size_t n);
std::string RsaPem(int bits);

}  // namespace iya::pep

#endif
