// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "key.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/rand.h>

#include <vector>

#include "b64.hpp"
#include "error.hpp"

namespace iya::pep {
namespace {

constexpr int kMinRsaBits = 2048;

std::string BnB64(const BIGNUM *n) {
  if (!n) return {};
  int len = BN_num_bytes(n);
  if (len < 1) len = 1;
  std::vector<uint8_t> buf(static_cast<size_t>(len));
  BN_bn2bin(n, buf.data());
  return B64URLEncode(buf.data(), buf.size());
}

std::string Sha256B64(const std::string &text) {
  unsigned char sum[EVP_MAX_MD_SIZE];
  unsigned int n = 0;
  EVP_Digest(text.data(), text.size(), sum, &n, EVP_sha256(), nullptr);
  return B64URLEncode(sum, n);
}

std::vector<uint8_t> SignP1363(EVP_PKEY *key, const std::string &input) {
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  if (!ctx) throw PepError("config", "the assertion key could not sign");
  std::vector<uint8_t> sig;
  try {
    if (EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, key) != 1) throw std::runtime_error("sign");
    if (EVP_DigestSignUpdate(ctx, input.data(), input.size()) != 1) throw std::runtime_error("sign");
    size_t siglen = 0;
    if (EVP_DigestSignFinal(ctx, nullptr, &siglen) != 1) throw std::runtime_error("sign");
    sig.resize(siglen);
    if (EVP_DigestSignFinal(ctx, sig.data(), &siglen) != 1) throw std::runtime_error("sign");
    sig.resize(siglen);
    const unsigned char *p = sig.data();
    ECDSA_SIG *es = d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(sig.size()));
    if (!es) throw std::runtime_error("sign");
    const BIGNUM *r = nullptr;
    const BIGNUM *s = nullptr;
    ECDSA_SIG_get0(es, &r, &s);
    std::vector<uint8_t> raw(64);
    bool ok = BN_bn2binpad(r, raw.data(), 32) == 32 && BN_bn2binpad(s, raw.data() + 32, 32) == 32;
    ECDSA_SIG_free(es);
    if (!ok) throw std::runtime_error("sign");
    sig = std::move(raw);
  } catch (...) {
    EVP_MD_CTX_free(ctx);
    throw PepError("config", "the assertion key could not sign");
  }
  EVP_MD_CTX_free(ctx);
  return sig;
}

std::vector<uint8_t> SignRsa(EVP_PKEY *key, const std::string &input) {
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  if (!ctx) throw PepError("config", "the assertion key could not sign");
  std::vector<uint8_t> sig;
  if (EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, key) != 1 ||
      EVP_DigestSignUpdate(ctx, input.data(), input.size()) != 1) {
    EVP_MD_CTX_free(ctx);
    throw PepError("config", "the assertion key could not sign");
  }
  size_t siglen = 0;
  if (EVP_DigestSignFinal(ctx, nullptr, &siglen) != 1) {
    EVP_MD_CTX_free(ctx);
    throw PepError("config", "the assertion key could not sign");
  }
  sig.resize(siglen);
  if (EVP_DigestSignFinal(ctx, sig.data(), &siglen) != 1) {
    EVP_MD_CTX_free(ctx);
    throw PepError("config", "the assertion key could not sign");
  }
  sig.resize(siglen);
  EVP_MD_CTX_free(ctx);
  return sig;
}

// A key file must not be encrypted. Without a callback OpenSSL asks for the
// passphrase on the terminal, which would stop a server at start. This one
// gives no passphrase, so an encrypted key is refused.
int NoPassphrase(char *, int, int, void *) { return -1; }

}  // namespace

SigningKey SigningKey::FromPem(const std::string &pem) {
  BIO *bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
  if (!bio) throw PepError("config", "the assertion key is neither an EC P-256 nor an RSA private key in PEM");
  EVP_PKEY *raw = PEM_read_bio_PrivateKey(bio, nullptr, NoPassphrase, nullptr);
  BIO_free(bio);
  ERR_clear_error();
  if (!raw) throw PepError("config", "the assertion key is neither an EC P-256 nor an RSA private key in PEM");
  SigningKey out;
  out.key_.reset(raw);
  if (EVP_PKEY_is_a(raw, "EC") == 1) {
    char curve[64];
    size_t clen = 0;
    if (EVP_PKEY_get_utf8_string_param(raw, OSSL_PKEY_PARAM_GROUP_NAME, curve, sizeof curve, &clen) != 1 ||
        (std::string(curve) != "P-256" && std::string(curve) != "prime256v1")) {
      throw PepError("config", "the assertion key is neither an EC P-256 nor an RSA private key in PEM");
    }
    BIGNUM *x = nullptr;
    BIGNUM *y = nullptr;
    if (EVP_PKEY_get_bn_param(raw, OSSL_PKEY_PARAM_EC_PUB_X, &x) != 1 ||
        EVP_PKEY_get_bn_param(raw, OSSL_PKEY_PARAM_EC_PUB_Y, &y) != 1) {
      BN_free(x);
      BN_free(y);
      throw PepError("config", "the assertion key is neither an EC P-256 nor an RSA private key in PEM");
    }
    uint8_t xb[32];
    uint8_t yb[32];
    bool ok = BN_bn2binpad(x, xb, 32) == 32 && BN_bn2binpad(y, yb, 32) == 32;
    BN_free(x);
    BN_free(y);
    if (!ok) throw PepError("config", "the assertion key is neither an EC P-256 nor an RSA private key in PEM");
    std::string xs = B64URLEncode(xb, 32);
    std::string ys = B64URLEncode(yb, 32);
    out.alg_ = "ES256";
    out.jwk_ = J::obj();
    out.jwk_.set("kty", J::str("EC"));
    out.jwk_.set("crv", J::str("P-256"));
    out.jwk_.set("x", J::str(xs));
    out.jwk_.set("y", J::str(ys));
    out.thumbprint_ = Sha256B64(std::string("{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"") + xs + "\",\"y\":\"" + ys + "\"}");
    return out;
  }
  if (EVP_PKEY_is_a(raw, "RSA") == 1) {
    int bits = EVP_PKEY_get_bits(raw);
    if (bits < kMinRsaBits) {
      throw PepError("config", "the assertion key is RSA of " + std::to_string(bits) +
                                   " bits; at least " + std::to_string(kMinRsaBits) + " are required");
    }
    BIGNUM *n = nullptr;
    BIGNUM *e = nullptr;
    if (EVP_PKEY_get_bn_param(raw, OSSL_PKEY_PARAM_RSA_N, &n) != 1 ||
        EVP_PKEY_get_bn_param(raw, OSSL_PKEY_PARAM_RSA_E, &e) != 1) {
      BN_free(n);
      BN_free(e);
      throw PepError("config", "the assertion key is neither an EC P-256 nor an RSA private key in PEM");
    }
    std::string ns = BnB64(n);
    std::string es = BnB64(e);
    BN_free(n);
    BN_free(e);
    out.alg_ = "RS256";
    out.jwk_ = J::obj();
    out.jwk_.set("kty", J::str("RSA"));
    out.jwk_.set("n", J::str(ns));
    out.jwk_.set("e", J::str(es));
    out.thumbprint_ = Sha256B64(std::string("{\"e\":\"") + es + "\",\"kty\":\"RSA\",\"n\":\"" + ns + "\"}");
    return out;
  }
  throw PepError("config", "the assertion key is neither an EC P-256 nor an RSA private key in PEM");
}

std::string SigningKey::Jws(J header, const J &claims) const {
  header.set("alg", J::str(alg_));
  std::string input = B64URLEncode(Stringify(header)) + "." + B64URLEncode(Stringify(claims));
  std::vector<uint8_t> sig = alg_[0] == 'E' ? SignP1363(key_.get(), input) : SignRsa(key_.get(), input);
  return input + "." + B64URLEncode(sig.data(), sig.size());
}

std::optional<std::string> JwkThumbprint(const J &jwk) {
  auto str = [&](const char *name) -> const std::string * {
    const J *v = jwk.find(name);
    if (!v || v->type != JType::String) return nullptr;
    return &v->s;
  };
  const std::string *kty = str("kty");
  if (!kty) return std::nullopt;
  std::string canonical;
  if (*kty == "EC") {
    const std::string *crv = str("crv");
    const std::string *x = str("x");
    const std::string *y = str("y");
    if (!crv || !x || !y) return std::nullopt;
    canonical = std::string("{\"crv\":\"") + *crv + "\",\"kty\":\"EC\",\"x\":\"" + *x + "\",\"y\":\"" + *y + "\"}";
  } else if (*kty == "RSA") {
    const std::string *e = str("e");
    const std::string *n = str("n");
    if (!e || !n) return std::nullopt;
    canonical = std::string("{\"e\":\"") + *e + "\",\"kty\":\"RSA\",\"n\":\"" + *n + "\"}";
  } else if (*kty == "OKP") {
    const std::string *crv = str("crv");
    const std::string *x = str("x");
    if (!crv || !x) return std::nullopt;
    canonical = std::string("{\"crv\":\"") + *crv + "\",\"kty\":\"OKP\",\"x\":\"" + *x + "\"}";
  } else {
    return std::nullopt;
  }
  return Sha256B64(canonical);
}

std::optional<std::string> PemThumbprint(const std::string &pem) {
  try {
    return SigningKey::FromPem(pem).Thumbprint();
  } catch (...) {
    return std::nullopt;
  }
}

std::string RandomId() { return RandomIdFrom(RAND_bytes); }

std::string RandomIdFrom(int (*source)(unsigned char *, int)) {
  uint8_t bytes[16];
  // A jti that is not random is replayable. With no randomness there is no id.
  if (!source || source(bytes, 16) != 1) {
    ERR_clear_error();
    throw PepError("config", "no random bytes for an identifier");
  }
  static const char *hex = "0123456789abcdef";
  std::string out(32, '0');
  for (int i = 0; i < 16; i++) {
    out[static_cast<size_t>(i * 2)] = hex[bytes[i] >> 4];
    out[static_cast<size_t>(i * 2 + 1)] = hex[bytes[i] & 15];
  }
  return out;
}

std::string EcPemFromSecret(const uint8_t *secret, size_t n) {
  EC_KEY *ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
  BIGNUM *priv = BN_bin2bn(secret, static_cast<int>(n), nullptr);
  EC_POINT *pub = nullptr;
  int ok = ec && priv && EC_KEY_set_private_key(ec, priv) == 1;
  if (ok) {
    const EC_GROUP *group = EC_KEY_get0_group(ec);
    pub = EC_POINT_new(group);
    ok = pub && EC_POINT_mul(group, pub, priv, nullptr, nullptr, nullptr) == 1 &&
         EC_KEY_set_public_key(ec, pub) == 1;
  }
  EVP_PKEY *key = nullptr;
  if (ok) {
    key = EVP_PKEY_new();
    ok = key && EVP_PKEY_set1_EC_KEY(key, ec) == 1;
  }
  BN_free(priv);
  EC_POINT_free(pub);
  EC_KEY_free(ec);
  if (!ok || !key) {
    EVP_PKEY_free(key);
    throw PepError("config", "the assertion key could not be built");
  }
  BIO *bio = BIO_new(BIO_s_mem());
  if (!bio || PEM_write_bio_PrivateKey(bio, key, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
    BIO_free(bio);
    EVP_PKEY_free(key);
    throw PepError("config", "the assertion key could not be built");
  }
  EVP_PKEY_free(key);
  char *data = nullptr;
  long len = BIO_get_mem_data(bio, &data);
  std::string pem(data, data && len > 0 ? static_cast<size_t>(len) : 0);
  BIO_free(bio);
  return pem;
}

std::string RsaPem(int bits) {
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr);
  EVP_PKEY *key = nullptr;
  if (!ctx || EVP_PKEY_keygen_init(ctx) != 1 || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) != 1 ||
      EVP_PKEY_keygen(ctx, &key) != 1 || !key) {
    EVP_PKEY_CTX_free(ctx);
    throw PepError("config", "the assertion key could not be built");
  }
  EVP_PKEY_CTX_free(ctx);
  BIO *bio = BIO_new(BIO_s_mem());
  if (!bio || PEM_write_bio_PrivateKey(bio, key, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
    BIO_free(bio);
    EVP_PKEY_free(key);
    throw PepError("config", "the assertion key could not be built");
  }
  EVP_PKEY_free(key);
  char *data = nullptr;
  long len = BIO_get_mem_data(bio, &data);
  std::string pem(data, data && len > 0 ? static_cast<size_t>(len) : 0);
  BIO_free(bio);
  return pem;
}

}  // namespace iya::pep
