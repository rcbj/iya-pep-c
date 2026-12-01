// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#ifndef IYA_PEP_HPP
#define IYA_PEP_HPP

#include "iya/json.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace iya::pep {

inline constexpr const char *kDefaultClientId = "sts-remote-pep";
inline constexpr uint64_t kDefaultPollIntervalMs = 15000;
inline constexpr uint64_t kDefaultFallbackPollMs = 300000;
inline constexpr uint64_t kDefaultHeartbeatIntervalMs = 30000;
inline constexpr uint64_t kDefaultTimeoutMs = 10000;
inline constexpr uint64_t kMaxPermitCacheMs = 60000;
inline constexpr uint64_t kDefaultPermitCacheMaxEntries = 10000;
inline constexpr uint64_t kMaxPermitCacheMaxEntries = 1000000;
inline constexpr uint32_t kProtocolVersion = 1;
inline constexpr const char *kPoliciesChangedEvent = "urn:iya:sts:secevent:event-type:pep-policies-changed";

class PepError : public std::runtime_error {
 public:
  const char *code;
  std::string message;
  PepError(const char *c, std::string m);
};

enum class Mode { Central, Local };

const char *ModeName(Mode mode);

struct PepConfig {
  std::string name;
  Mode mode = Mode::Local;
  std::string assertion_key;
  std::string client_id = kDefaultClientId;
  std::string pdp_url;
  std::string application;
  uint64_t poll_interval_ms = kDefaultPollIntervalMs;
  uint64_t fallback_poll_ms = kDefaultFallbackPollMs;
  uint64_t heartbeat_interval_ms = kDefaultHeartbeatIntervalMs;
  bool decision_records = true;
  uint64_t permit_cache_ms = 0;
  uint64_t permit_cache_max_entries = kDefaultPermitCacheMaxEntries;
  bool signals = false;
  std::vector<std::string> supported_obligations;
  std::string tls_ca;
  uint64_t timeout_ms = kDefaultTimeoutMs;

  static PepConfig New(const std::string &name, Mode mode, const std::string &assertion_key, const std::string &pdp_url,
                       const std::string &application);
  static PepConfig FromJson(const J &section, const std::string &default_pdp_url, const std::string &default_application);
  void Validate() const;
  std::string Base() const;
  std::string Realm() const;
};

struct Subject {
  std::string kind = "user";
  std::string id;
  J properties = J::obj();
  static Subject User(std::string id, J properties = J::obj());
};

struct Access {
  std::string action;
  std::string resource_type;
  std::string resource_id;
  J action_properties = J::obj();
  J resource_properties = J::obj();
  J context = J::obj();
  static Access Of(std::string action, std::string resource_type, std::string resource_id);
};

struct Obligation {
  std::string id;
  std::string kind;
  J properties = J::obj();
  bool operator==(const Obligation &o) const;
};

enum class DecisionKind { Permit, Deny, Unavailable };

struct Decision {
  DecisionKind kind = DecisionKind::Unavailable;
  std::string why;
  std::vector<Obligation> obligations;
  std::vector<Obligation> advice;
  bool IsPermit() const { return kind == DecisionKind::Permit; }
  int HttpStatus() const { return IsPermit() ? 200 : 403; }
  bool operator==(const Decision &o) const;
  static Decision Permit(std::vector<Obligation> obligations = {}, std::vector<Obligation> advice = {});
  static Decision Deny(std::string why);
  static Decision Unavailable(std::string why);
};

enum class EventStream { None, Requested, Excluded, Down };
const char *EventStreamName(EventStream state);

struct Status {
  std::string name;
  Mode mode = Mode::Local;
  std::string application;
  bool registered = false;
  bool running = false;
  bool holds_policy = false;
  size_t policy_count = 0;
  std::string sync_token;
  // local mode: the repository revision of the policy set held, empty until a
  // service that numbers its policies has answered (an older one never does).
  std::optional<uint64_t> policy_revision;
  uint64_t decisions = 0;
  uint64_t allowed = 0;
  uint64_t refused = 0;
  uint64_t unavailable = 0;
  uint64_t undischargeable = 0;
  size_t records_queued = 0;
  std::string key_thumbprint;
  std::string last_error;
  std::string pdp_url;
  uint32_t protocol_version = kProtocolVersion;
  EventStream event_stream = EventStream::None;
  std::optional<std::chrono::milliseconds> uptime;
  std::optional<std::chrono::milliseconds> since_policy_update;
  std::optional<std::chrono::milliseconds> since_last_pull;
  std::optional<std::chrono::milliseconds> until_next_pull;
  std::optional<std::chrono::milliseconds> since_last_heartbeat;
  std::optional<std::chrono::milliseconds> until_next_heartbeat;
  std::optional<std::chrono::milliseconds> since_last_event;
  std::string catalogue_token;
  size_t catalogue_subject_properties = 0;
  uint64_t pulls = 0;
  uint64_t pulls_changed = 0;
  uint64_t pull_failures = 0;
  // Policy answers discarded as older than the set held (or naming the held
  // revision under another sync token), and 503 answers to poll again.
  uint64_t pulls_stale = 0;
  uint64_t pulls_deferred = 0;
  uint64_t heartbeats = 0;
  uint64_t heartbeat_failures = 0;
  uint64_t registrations = 0;
  uint64_t events_received = 0;
  uint64_t events_ignored = 0;
  uint64_t records_shipped = 0;
  uint64_t records_dropped = 0;
  size_t permit_cache_entries = 0;
  uint64_t permit_cache_hits = 0;
  uint64_t mean_decision_micros = 0;
  uint64_t max_decision_micros = 0;
};

class Pep {
 public:
  static Pep Create(PepConfig config);
  ~Pep();
  Pep(Pep &&) noexcept;
  Pep &operator=(Pep &&) noexcept;
  Pep(const Pep &) = delete;
  Pep &operator=(const Pep &) = delete;

  const PepConfig &Config() const;
  std::string KeyThumbprint() const;
  bool ReloadKey();
  void Start();
  void Stop();
  Decision Decide(const Subject &subject, const Access &access);
  bool OnPolicyEvent(const J &payload);
  void SetEventStream(EventStream state);
  void PullNow();
  Status GetStatus() const;

 private:
  struct Impl;
  std::shared_ptr<Impl> impl_;
  explicit Pep(std::shared_ptr<Impl> impl);
};

std::optional<std::string> JwkThumbprint(const J &jwk);
std::optional<std::string> PemThumbprint(const std::string &pem);

Decision Guarded(const std::function<Decision()> &decide, const std::function<void(const std::string &)> &note);
// Runs one step of the PEP's own thread. Anything it throws, a std::exception
// or not, is handed to note and the answer is false: never std::terminate.
bool Contained(const std::function<void()> &step, const std::function<void(const std::string &)> &note);

}  // namespace iya::pep

#endif
