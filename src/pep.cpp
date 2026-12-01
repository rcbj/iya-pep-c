// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "iya/pep.hpp"

#include "bodies.hpp"
#include "credential.hpp"
#include "http.hpp"
#include "key.hpp"
#include "local.hpp"
#include "permit_cache.hpp"
#include "records.hpp"
#include "version.hpp"

#include <cctype>
#include <chrono>
#include <climits>
#include <condition_variable>
#include <cstdio>
#include <map>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_set>

namespace iya::pep {
namespace {

constexpr int64_t kRecordsNs = 5000000000LL;
constexpr int64_t kKeyCheckNs = 30000000000LL;
constexpr int64_t kTickNs = 1000000000LL;
constexpr int64_t kRegisterFirstNs = 2000000000LL;

int64_t Mono() {
  return std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

int64_t NowSeconds() {
  return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

std::optional<std::chrono::milliseconds> Since(const std::optional<int64_t> &at, int64_t now) {
  if (!at) return std::nullopt;
  int64_t delta = now - *at;
  if (delta < 0) delta = 0;
  return std::chrono::milliseconds(delta / 1000000);
}

std::optional<std::chrono::milliseconds> Until(const std::optional<int64_t> &at, int64_t now) {
  if (!at) return std::nullopt;
  int64_t delta = *at - now;
  if (delta < 0) delta = 0;
  return std::chrono::milliseconds(delta / 1000000);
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
  const J *value = node.find(field);
  if (!value || value->type != JType::String) return {};
  return value->s;
}

Subject DeclaredOnly(const Subject &subject, const std::unordered_set<std::string> &roots) {
  Subject out;
  out.kind = subject.kind;
  out.id = subject.id;
  out.properties = J::obj();
  if (subject.properties.type == JType::Object) {
    for (const auto &kv : subject.properties.o) {
      if (roots.count(kv.first)) out.properties.set(kv.first, kv.second);
    }
  }
  return out;
}

std::optional<std::string> ReasonOf(const J &json) {
  if (json.type != JType::Object) return std::nullopt;
  const J *context = json.find("context");
  if (!context || context->type != JType::Object) return std::nullopt;
  for (const char *key : {"reason_admin", "reason_user"}) {
    const J *value = context->find(key);
    if (!value || value->type == JType::Null) continue;
    if (value->type == JType::String) {
      if (!value->s.empty()) return value->s;
    } else if (value->type == JType::Object) {
      for (const auto &item : value->o) {
        if (item.second.type == JType::String) return item.second.s;
      }
    }
  }
  return std::nullopt;
}

std::string RStrip(std::string text) {
  while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back()))) text.pop_back();
  return text;
}

}  // namespace

struct Pep::Impl {
  explicit Impl(PepConfig config)
      : config(std::move(config)),
        credential(this->config),
        records(RandomId()),
        permits(this->config.permit_cache_ms, static_cast<size_t>(this->config.permit_cache_max_entries)) {
    event_stream = this->config.signals ? EventStream::Down : EventStream::None;
  }

  PepConfig config;
  Credential credential;
  Records records;
  bool registered = false;
  bool service_failing = false;
  std::mutex flags_mu;
  struct Counters {
    std::mutex mu;
    uint64_t decisions = 0;
    uint64_t allowed = 0;
    uint64_t refused = 0;
    uint64_t unavailable = 0;
    uint64_t undischargeable = 0;
    uint64_t pulls = 0;
    uint64_t pulls_changed = 0;
    uint64_t pull_failures = 0;
    uint64_t pulls_stale = 0;
    uint64_t pulls_deferred = 0;
    uint64_t heartbeats = 0;
    uint64_t heartbeat_failures = 0;
    uint64_t registrations = 0;
    uint64_t events_received = 0;
    uint64_t events_ignored = 0;
    uint64_t permit_cache_hits = 0;
    uint64_t decision_micros_total = 0;
    uint64_t decision_micros_max = 0;
    void Inc(uint64_t &slot) {
      std::lock_guard<std::mutex> lock(mu);
      slot += 1;
    }
    // By reference: the read must happen under the lock, not at the call.
    uint64_t Get(const uint64_t &slot) {
      std::lock_guard<std::mutex> lock(mu);
      return slot;
    }
  } counters;
  std::mutex timing_mu;
  std::optional<int64_t> started;
  std::optional<int64_t> last_change;
  std::optional<int64_t> last_pull;
  std::optional<int64_t> next_pull;
  std::optional<int64_t> last_heartbeat;
  std::optional<int64_t> next_heartbeat;
  std::optional<int64_t> last_event;
  // Set by a pull the service answered 503 (it is still numbering a change):
  // the worker pulls again at this time if it is sooner than the next poll.
  std::optional<int64_t> retry_pull_at;
  std::mutex problems_mu;
  std::map<std::string, std::string> problems;
  std::mutex stream_mu;
  EventStream event_stream = EventStream::None;
  std::mutex wake_mu;
  std::condition_variable wake_cv;
  bool wake_pull = false;
  bool wake_stop = false;
  PermitCache permits;
  std::mutex roots_mu;
  std::string catalogue_token;
  std::unordered_set<std::string> subject_roots;
  std::mutex identity_mu;
  std::string identity;
  // The held policy is published whole and never changed in place: a decision
  // takes the pointer under held_mu and evaluates without the lock or a copy.
  std::mutex held_mu;
  std::shared_ptr<const Held> held;
  // The repository revision of the set held (held_mu): the revision of the
  // set last installed, raised by a 304's Policy-Revision, never lowered.
  // Empty while nothing with a revision is held (an older service).
  std::optional<uint64_t> held_revision;
  // Whether a heartbeat has reported a revision (held_mu): once it has, a
  // holder that no longer has one reports null, which clears it.
  bool revision_reported = false;
  // The answers in a row (held_mu) that said the same lower revision under
  // the same token: a set older than the one held, a set whose document is
  // older than the copy held, or a 304 that confirms such a set or names a
  // lower Policy-Revision. kRegressionAgreements of them are believed.
  std::optional<uint64_t> streak_revision;
  std::string streak_token;
  int streak_count = 0;
  // One pull at a time (the worker's and PullNow's), so a slower pull that
  // started earlier can never install an older policy over a newer one.
  std::mutex pull_mu;
  // worker_mu guards worker, starting, start_cancelled and stopping. It is never held
  // across a network call.
  std::mutex worker_mu;
  std::condition_variable worker_cv;
  std::thread worker;
  bool starting = false;
  bool start_cancelled = false;
  bool stopping = false;

  std::shared_ptr<const Held> Current() {
    std::lock_guard<std::mutex> lock(held_mu);
    return held;
  }

  void Note(const std::string &area, const std::string &problem) {
    std::lock_guard<std::mutex> lock(problems_mu);
    if (problem.empty()) problems.erase(area);
    else problems[area] = problem;
  }

  std::string Caller() {
    std::lock_guard<std::mutex> lock(identity_mu);
    return identity.empty() ? config.name : identity;
  }

  int64_t PollPeriod() {
    EventStream state;
    {
      std::lock_guard<std::mutex> lock(stream_mu);
      state = event_stream;
    }
    uint64_t millis = state == EventStream::Requested ? config.fallback_poll_ms : config.poll_interval_ms;
    return static_cast<int64_t>(millis) * 1000000LL;
  }

  J IdentityBody() {
    J body = J::obj();
    body.set("name", J::str(config.name));
    body.set("kind", J::str("embedded"));
    body.set("application", J::str(config.application));
    body.set("mode", J::str(ModeName(config.mode)));
    body.set("protocolVersion", J::integer(kProtocolVersion));
    body.set("version", J::str(kUserAgent));
    return body;
  }

  void Register() {
    std::string url = config.Base() + "/xacml/pep/register";
    HttpResult answer;
    try {
      std::string payload = Stringify(IdentityBody());
      answer = credential.Call(Audience::Pep, "POST", url, "application/json", {}, &payload, "application/json");
    } catch (const std::exception &error) {
      Note("register", std::string("registration: ") + error.what());
      return;
    } catch (...) {
      Note("register", "registration: an unexpected failure");
      return;
    }
    if (answer.status == 200 || answer.status == 201) {
      J json = ParseBody(answer.body);
      std::string named = TextOf(json, "identity");
      if (!named.empty()) {
        std::lock_guard<std::mutex> lock(identity_mu);
        identity = named;
      }
      counters.Inc(counters.registrations);
      std::lock_guard<std::mutex> lock(flags_mu);
      registered = true;
      Note("register", "");
    } else {
      J json = ParseBody(answer.body);
      Note("register", "registration answered " + std::to_string(answer.status) + " " + TextOf(json, "error") + " " +
                           TextOf(json, "error_description"));
    }
  }

  void ServiceFailed() {
    if (config.mode == Mode::Central && config.permit_cache_ms > 0) {
      {
        std::lock_guard<std::mutex> lock(flags_mu);
        service_failing = true;
      }
      permits.Clear();
    }
  }

  bool Heartbeat() {
    std::string url = config.Base() + "/xacml/pep/heartbeat";
    J body = IdentityBody();
    std::shared_ptr<const Held> current;
    std::optional<uint64_t> revision;
    bool reported = false;
    {
      std::lock_guard<std::mutex> lock(held_mu);
      current = held;
      revision = held_revision;
      reported = revision_reported;
      if (revision) revision_reported = true;
    }
    if (current) {
      body.set("syncToken", J::str(current->policy_token));
      body.set("policyCount", J::integer(static_cast<int64_t>(current->policies.len())));
    }
    // The revision the PEP holds, so the service counts it current only while
    // it holds the repository's revision as well as its sync token. Left out
    // until one is held, so an older service sees the body it always saw.
    if (revision) body.set("policyRevision", J::integer(static_cast<int64_t>(*revision)));
    else if (reported) body.set("policyRevision", J::nul());
    body.set("decisions", J::integer(static_cast<int64_t>(counters.Get(counters.decisions))));
    body.set("allowed", J::integer(static_cast<int64_t>(counters.Get(counters.allowed))));
    body.set("refused", J::integer(static_cast<int64_t>(counters.Get(counters.refused) + counters.Get(counters.unavailable))));
    body.set("undischargeable", J::integer(static_cast<int64_t>(counters.Get(counters.undischargeable))));
    {
      std::lock_guard<std::mutex> lock(stream_mu);
      body.set("policyEvents", J::str(EventStreamName(event_stream)));
    }
    HttpResult answer;
    try {
      std::string payload = Stringify(body);
      answer = credential.Call(Audience::Pep, "POST", url, "application/json", {}, &payload, "application/json");
    } catch (const std::exception &error) {
      counters.Inc(counters.heartbeat_failures);
      ServiceFailed();
      Note("heartbeat", std::string("the heartbeat: ") + error.what());
      return false;
    } catch (...) {
      counters.Inc(counters.heartbeat_failures);
      ServiceFailed();
      Note("heartbeat", "the heartbeat: an unexpected failure");
      return false;
    }
    if (answer.status == 200) {
      counters.Inc(counters.heartbeats);
      {
        std::lock_guard<std::mutex> lock(timing_mu);
        last_heartbeat = Mono();
      }
      Note("heartbeat", "");
      J json = ParseBody(answer.body);
      const J *current = json.type == JType::Object ? json.find("current") : nullptr;
      return current && current->type == JType::Bool && !current->b;
    }
    counters.Inc(counters.heartbeat_failures);
    if (answer.status == 404) {
      std::lock_guard<std::mutex> lock(flags_mu);
      registered = false;
      return false;
    }
    ServiceFailed();
    Note("heartbeat", "the heartbeat answered " + std::to_string(answer.status));
    return false;
  }

  // A 503: pull again after Retry-After, or at the next poll if that is
  // sooner, and never sooner than the worker's tick.
  void Defer(const std::optional<uint64_t> &retry_after_ms) {
    counters.Inc(counters.pulls_deferred);
    if (!retry_after_ms) return;
    int64_t delay = static_cast<int64_t>(*retry_after_ms) * 1000000LL;
    int64_t period = PollPeriod();
    if (delay > period) delay = period;
    if (delay < kTickNs) delay = kTickNs;
    std::lock_guard<std::mutex> lock(timing_mu);
    int64_t at = Mono() + delay;
    if (!retry_pull_at || at < *retry_pull_at) retry_pull_at = at;
  }

  // Says a revision regression at warn, once per state change. The package
  // has no logger, and this is rare (a restore, a memory store restarted),
  // so it goes to stderr.
  static void Warn(const std::string &name, const std::string &what) {
    std::fprintf(stderr, "iya-pep warn: %s: %s\n", name.c_str(), what.c_str());
  }

  static std::string RevisionText(const std::optional<uint64_t> &revision) {
    return revision ? std::to_string(*revision) : std::string("none");
  }

  // Installs what a local pull brought. The revision is compared and the set
  // installed under held_mu in one step, so no two pulls, in any order, can
  // leave an older set held: a set strictly older than the held revision is
  // discarded here whatever the pull saw. One at the held revision installs.
  // A full pull is installed whatever its revision.
  //
  // The answers that say the service went back are counted in the same step;
  // `adopt` is set by the kRegressionAgreements-th that agrees, and the
  // caller then makes a full pull, which the service's set wins.
  bool Install(iya::pep::Pull &fresh, bool &adopt) {
    std::shared_ptr<const Held> next;
    if (fresh.held) next = std::make_shared<const Held>(std::move(*fresh.held));
    RevisionVerdict verdict = fresh.verdict;
    bool started = false;
    std::optional<uint64_t> was;
    {
      std::lock_guard<std::mutex> lock(held_mu);
      was = held_revision;
      if (fresh.full) {
        verdict = RevisionVerdict::Install;
      } else if (fresh.policies_fresh && verdict == RevisionVerdict::Install) {
        verdict = JudgeRevision(fresh.revision, held_revision);
      }
      bool regressed = false;
      if (!fresh.full) {
        if (fresh.policies_fresh) {
          regressed = verdict == RevisionVerdict::Older || fresh.kept_older_documents;
        } else if (held) {
          regressed = (fresh.revision && held_revision && *fresh.revision < *held_revision) ||
                      (held->kept_older_documents && held->policy_token == fresh.token);
        }
      }
      if (regressed) {
        if (streak_count > 0 && streak_token == fresh.token && streak_revision == fresh.revision) {
          streak_count++;
        } else {
          streak_revision = fresh.revision;
          streak_token = fresh.token;
          streak_count = 1;
          started = true;
        }
        if (streak_count >= kRegressionAgreements) {
          adopt = true;
          streak_count = 0;
        }
      } else {
        streak_count = 0;
      }
      if (verdict == RevisionVerdict::Install) {
        bool new_set = fresh.policies_fresh && next;
        if (next) held = std::move(next);
        if (new_set) {
          // A new set: its revision, or none from a service that numbers
          // nothing (the heartbeat then clears the one it reported).
          held_revision = fresh.revision;
        } else if (fresh.revision && held && (!held_revision || *fresh.revision > *held_revision)) {
          // A 304: the set held is the repository's at this revision.
          held_revision = fresh.revision;
        }
      }
    }
    if (started) {
      Warn(config.name, "refusing an older policy revision " + RevisionText(fresh.revision) + " (token " +
                            fresh.token + ") while holding " + RevisionText(was) + "; it is adopted if " +
                            std::to_string(kRegressionAgreements) + " answers in a row agree");
    }
    if (verdict != RevisionVerdict::Install) {
      // Not an error: an answer from a node a moment behind.
      counters.Inc(counters.pulls_stale);
      return false;
    }
    return fresh.changed;
  }

  bool PullResult() {
    std::lock_guard<std::mutex> one_pull(pull_mu);
    if (config.mode == Mode::Local) {
      std::shared_ptr<const Held> current;
      std::optional<uint64_t> revision;
      {
        std::lock_guard<std::mutex> lock(held_mu);
        current = held;
        revision = held_revision;
      }
      iya::pep::Pull fresh = PullPolicies(credential, config.Base(), config.name, current.get(), revision);
      if (fresh.deferred) {
        Defer(fresh.retry_after_ms);
        return false;
      }
      bool adopt = false;
      bool changed = Install(fresh, adopt);
      if (!adopt) return changed;
      // kRegressionAgreements answers agreed that the service went back (a
      // restore, a memory store restarted): its set wins whole. A full pull
      // asks with no token and is installed as the service sends it, still
      // under pull_mu, so no other pull runs between.
      iya::pep::Pull full = PullPolicies(credential, config.Base(), config.name, nullptr, std::nullopt);
      if (full.deferred) {
        Defer(full.retry_after_ms);
        return changed;
      }
      bool again = false;
      changed = Install(full, again) || changed;
      Warn(config.name, "the service's policy revision went down (a restore from backup, or a memory store "
                        "restarted): adopted revision " +
                            RevisionText(full.revision) + " under token " + full.token + " after " +
                            std::to_string(kRegressionAgreements) + " agreeing answers, replacing revision " +
                            RevisionText(revision));
      return changed;
    }
    std::string token;
    {
      std::lock_guard<std::mutex> lock(roots_mu);
      token = catalogue_token;
    }
    std::optional<FreshRoots> fresh = PullSubjectRoots(credential, config.Base(), token);
    if (fresh) {
      std::lock_guard<std::mutex> lock(roots_mu);
      catalogue_token = fresh->token;
      subject_roots = std::move(fresh->roots);
    }
    return fresh.has_value();
  }

  bool PullCounted() {
    bool changed = false;
    try {
      changed = PullResult();
    } catch (...) {
      counters.Inc(counters.pull_failures);
      throw;
    }
    int64_t now = Mono();
    counters.Inc(counters.pulls);
    std::lock_guard<std::mutex> lock(timing_mu);
    last_pull = now;
    if (changed) {
      counters.Inc(counters.pulls_changed);
      last_change = now;
    }
    return changed;
  }

  void Pull() {
    try {
      PullCounted();
      Note("pull", "");
    } catch (const std::exception &error) {
      Note("pull", std::string("the pull: ") + error.what());
    } catch (...) {
      Note("pull", "the pull: an unexpected failure");
    }
  }

  void ShipRecords() {
    if (records.Queued() == 0) return;
    try {
      records.Ship(credential, config.Base() + "/admin-api/pep-audit");
      Note("records", "");
    } catch (const std::exception &error) {
      Note("records", std::string("the decision records: ") + error.what());
    } catch (...) {
      Note("records", "the decision records: an unexpected failure");
    }
  }

  // The worker thread's body. Whatever Run throws is noted and the loop starts
  // again after a tick: an exception on this thread must never reach
  // std::terminate and take the application down.
  void RunContained() {
    while (!Contained([this] { Run(); }, [this](const std::string &why) { Note("worker", why); })) {
    }
  }

  void Run() {
    int64_t now = Mono();
    int64_t next_beat = now;
    int64_t next_records = now + kRecordsNs;
    int64_t next_key = now + kKeyCheckNs;
    int64_t next_register = now;
    int64_t register_retry = kRegisterFirstNs;
    int64_t register_max = static_cast<int64_t>(config.heartbeat_interval_ms) * 1000000LL;
    if (register_max < kRegisterFirstNs) register_max = kRegisterFirstNs;
    int64_t next_policy = now + PollPeriod();
    while (true) {
      bool pull_asked = false;
      {
        std::unique_lock<std::mutex> lock(wake_mu);
        int64_t deadline = Mono() + kTickNs;
        while (!wake_stop && !wake_pull && Mono() < deadline) {
          int64_t remain = deadline - Mono();
          if (remain <= 0) break;
          wake_cv.wait_for(lock, std::chrono::nanoseconds(remain));
        }
        if (wake_stop) break;
        pull_asked = wake_pull;
        wake_pull = false;
      }
      now = Mono();
      if (now >= next_key) {
        next_key = now + kKeyCheckNs;
        try {
          credential.ReloadKey();
          Note("key", "");
        } catch (const std::exception &error) {
          Note("key", std::string("the assertion key: ") + error.what());
        } catch (...) {
          Note("key", "the assertion key: an unexpected failure");
        }
      }
      bool is_registered = false;
      {
        std::lock_guard<std::mutex> lock(flags_mu);
        is_registered = registered;
      }
      if (!is_registered && now >= next_register) {
        Register();
        {
          std::lock_guard<std::mutex> lock(flags_mu);
          is_registered = registered;
        }
        if (is_registered) register_retry = kRegisterFirstNs;
        else {
          next_register = now + register_retry;
          register_retry = register_retry * 2;
          if (register_retry > register_max) register_retry = register_max;
        }
      }
      int64_t period = PollPeriod();
      if (next_policy > now + period) next_policy = now + period;
      {
        std::lock_guard<std::mutex> lock(timing_mu);
        if (retry_pull_at) {
          if (*retry_pull_at < next_policy) next_policy = *retry_pull_at;
          retry_pull_at.reset();
        }
      }
      bool pull_due = pull_asked || now >= next_policy;
      if (now >= next_beat) {
        next_beat = now + static_cast<int64_t>(config.heartbeat_interval_ms) * 1000000LL;
        pull_due = Heartbeat() || pull_due;
      }
      if (pull_due) {
        next_policy = Mono() + PollPeriod();
        Pull();
      }
      if (now >= next_records) {
        next_records = now + kRecordsNs;
        ShipRecords();
      }
      if (config.permit_cache_ms > 0) permits.Sweep(Mono());
      std::lock_guard<std::mutex> lock(timing_mu);
      next_pull = next_policy;
      next_heartbeat = next_beat;
    }
    ShipRecords();
  }

  Decision DecideCentral(const Subject &subject, const Access &access) {
    std::unordered_set<std::string> roots;
    {
      std::lock_guard<std::mutex> lock(roots_mu);
      roots = subject_roots;
    }
    J body = EvaluationBody(DeclaredOnly(subject, roots), access, config.application,
                            config.supported_obligations.empty() ? nullptr : &config.supported_obligations);
    uint64_t cache_for = config.permit_cache_ms;
    std::string cache_key = Stringify(body);
    // Taken before the service is asked: a policy-change event or a failure
    // after this point makes the answer unfit for the cache.
    uint64_t generation = permits.Generation();
    bool failing = false;
    {
      std::lock_guard<std::mutex> lock(flags_mu);
      failing = service_failing;
    }
    if (cache_for > 0 && !failing) {
      if (std::optional<Decision> cached = permits.Get(cache_key, Mono())) {
        counters.Inc(counters.permit_cache_hits);
        return *cached;
      }
    }
    std::string url = config.Base() + "/access/v1/evaluation";
    HttpResult answer;
    try {
      std::string payload = Stringify(body);
      answer = credential.Call(Audience::Access, "POST", url, "application/json", {}, &payload, "application/json");
    } catch (const PepError &error) {
      ServiceFailed();
      return Decision::Unavailable(std::string("the service could not be asked: ") + error.what());
    }
    J json = ParseBody(answer.body);
    if (json.type != JType::Object) json = J::obj();
    const J *said = json.find("decision");
    Decision decision = Decision::Unavailable("");
    if (answer.status == 200 && said && said->type == JType::Bool && said->b) {
      std::vector<Obligation> obligations;
      std::vector<Obligation> advice;
      const J *context = json.find("context");
      if (context && context->type == JType::Object) {
        const J *listed = context->find("obligations");
        if (listed && listed->type == JType::Array) {
          for (const J &item : listed->a) {
            if (auto obligation = ObligationFrom(item)) obligations.push_back(*obligation);
          }
        }
        const J *advice_list = context->find("advice");
        if (advice_list && advice_list->type == JType::Array) {
          for (const J &item : advice_list->a) {
            if (auto obligation = AdviceFrom(item)) advice.push_back(*obligation);
          }
        }
      }
      decision = Decision::Permit(std::move(obligations), std::move(advice));
    } else if (answer.status == 200 && said && said->type == JType::Bool) {
      const J *context = json.find("context");
      const J *undischargeable = context && context->type == JType::Object ? context->find("undischargeable_obligations") : nullptr;
      if (undischargeable && undischargeable->type == JType::Array && !undischargeable->a.empty()) {
        counters.Inc(counters.undischargeable);
      }
      std::optional<std::string> why = ReasonOf(json);
      decision = Decision::Deny(why ? *why : "the service denied the access");
    } else if (answer.status == 400) {
      std::string error = TextOf(json, "error");
      if (error.empty()) error = TextOf(json, "code");
      std::string description = TextOf(json, "error_description");
      if (description.empty()) description = TextOf(json, "message");
      decision = Decision::Deny(RStrip("the service refused the evaluation: " + error + " " + description));
    } else {
      ServiceFailed();
      decision = Decision::Unavailable("the service answered " + std::to_string(answer.status) + " to the evaluation");
    }
    if (decision.kind != DecisionKind::Unavailable) {
      std::lock_guard<std::mutex> lock(flags_mu);
      service_failing = false;
    }
    if (cache_for > 0 && decision.IsPermit()) permits.Put(cache_key, decision, Mono(), generation);
    return decision;
  }

  Decision DecideHeld(const Subject &subject, const Access &access) {
    std::shared_ptr<const Held> current = Current();
    if (!current) return Decision::Unavailable("no policy is held yet");
    std::unordered_set<std::string> roots;
    for (const Row &row : current->catalogue.rows) {
      if (row.object == "subject") roots.insert(RootOf(row.property));
    }
    J body = EvaluationBody(DeclaredOnly(subject, roots), access, config.application,
                            config.supported_obligations.empty() ? nullptr : &config.supported_obligations);
    bool fga = false;
    for (const std::string &one : current->catalogue.fga_applications)
      if (one == config.application) fga = true;
    Trusted trusted;
    trusted.realm = config.Realm();
    trusted.caller = Caller();
    trusted.application = config.application;
    trusted.fga = fga;
    Made made = DecideLocal(credential, config.Base(), *current, body, trusted, subject.id, subject.kind == "application", NowSeconds());
    if (made.outcome) {
      if (!made.outcome->undischargeable.empty()) counters.Inc(counters.undischargeable);
      if (config.decision_records) {
        J record = J::obj();
        record.set("kind", J::str("authzen"));
        record.set("endpoint", J::str("evaluation"));
        record.set("decision", J::str(engine::DecisionName(made.outcome->xacml_decision)));
        record.set("allowed", J::boolean(made.decision.IsPermit()));
        record.set("fault", J::boolean(made.outcome->fault));
        record.set("subject", J::str(subject.id));
        record.set("subjectType", J::str(subject.kind));
        record.set("resource", J::str(access.resource_type + ":" + access.resource_id));
        record.set("action", J::str(access.action));
        record.set("application", J::str(config.application));
        record.set("caller", J::str(config.name));
        record.set("bias", J::str("deny-biased"));
        record.set("why", J::str(made.outcome->why));
        J discharged = J::arr();
        for (const std::string &one : made.outcome->discharged) discharged.a.push_back(J::str(one));
        J undischargeable = J::arr();
        for (const std::string &one : made.outcome->undischargeable) undischargeable.a.push_back(J::str(one));
        record.set("discharged", std::move(discharged));
        record.set("undischargeable", std::move(undischargeable));
        records.Push(std::move(record));
      }
    }
    return made.decision;
  }
};

Decision Guarded(const std::function<Decision()> &decide, const std::function<void(const std::string &)> &note) {
  try {
    return decide();
  } catch (const std::exception &thrown) {
    std::string what = thrown.what();
    if (what.empty()) what = "a panic";
    std::string why = "the PEP failed while deciding: " + what;
    if (note) note(why);
    return Decision::Unavailable(why);
  } catch (...) {
    // Not a std::exception: still a failure, never std::terminate.
    std::string why = "the PEP failed while deciding: a panic";
    try {
      if (note) note(why);
    } catch (...) {
    }
    return Decision::Unavailable(why);
  }
}

bool Contained(const std::function<void()> &step, const std::function<void(const std::string &)> &note) {
  std::string why;
  try {
    step();
    return true;
  } catch (const std::exception &thrown) {
    why = std::string("the PEP's worker: ") + thrown.what();
  } catch (...) {
    why = "the PEP's worker: an unexpected failure";
  }
  try {
    if (note) note(why);
  } catch (...) {
  }
  return false;
}

Pep::Pep(std::shared_ptr<Impl> impl) : impl_(std::move(impl)) {}

Pep::~Pep() {
  if (!impl_) return;
  try {
    Stop();
  } catch (...) {
    // A destructor that throws is std::terminate.
  }
}

Pep::Pep(Pep &&) noexcept = default;
Pep &Pep::operator=(Pep &&) noexcept = default;

Pep Pep::Create(PepConfig config) {
  config.Validate();
  CheckTlsCa(config.tls_ca);
  return Pep(std::make_shared<Impl>(std::move(config)));
}

const PepConfig &Pep::Config() const { return impl_->config; }

std::string Pep::KeyThumbprint() const { return impl_->credential.Thumbprint(); }

bool Pep::ReloadKey() { return impl_->credential.ReloadKey(); }

// Start registers and pulls without holding worker_mu, so GetStatus and Stop
// are never blocked behind the network. A second Start while one is starting or
// running does nothing. A Stop while Start is registering cancels it: Stop waits
// for that Start to finish, and no worker is left running. A Start during a
// Stop waits for the old worker to end before it resets the wake flags, which
// that worker is still reading.
void Pep::Start() {
  {
    std::unique_lock<std::mutex> lock(impl_->worker_mu);
    impl_->worker_cv.wait(lock, [this] { return !impl_->stopping; });
    if (impl_->worker.joinable() || impl_->starting) return;
    impl_->starting = true;
    impl_->start_cancelled = false;
  }
  auto finish = [this](bool spawn) {
    std::lock_guard<std::mutex> lock(impl_->worker_mu);
    bool cancelled = impl_->start_cancelled;
    impl_->starting = false;
    impl_->start_cancelled = false;
    if (spawn && !cancelled) impl_->worker = std::thread([impl = impl_] { impl->RunContained(); });
    impl_->worker_cv.notify_all();
  };
  try {
    {
      std::lock_guard<std::mutex> wake(impl_->wake_mu);
      impl_->wake_stop = false;
      impl_->wake_pull = false;
    }
    {
      std::lock_guard<std::mutex> timing(impl_->timing_mu);
      impl_->started = Mono();
      impl_->retry_pull_at.reset();
    }
    impl_->Register();
    impl_->Pull();
    finish(true);
  } catch (const std::exception &error) {
    try {
      finish(false);
    } catch (...) {
    }
    throw PepError("config", std::string("the PEP's thread could not start: ") + error.what());
  }
}

void Pep::Stop() {
  std::thread thread;
  {
    std::unique_lock<std::mutex> lock(impl_->worker_mu);
    if (impl_->starting) {
      impl_->start_cancelled = true;
      impl_->worker_cv.wait(lock, [this] { return !impl_->starting; });
    }
    if (impl_->stopping) {
      // Another Stop is joining the worker: return once it has ended.
      impl_->worker_cv.wait(lock, [this] { return !impl_->stopping; });
      return;
    }
    if (!impl_->worker.joinable()) return;
    thread = std::move(impl_->worker);
    impl_->stopping = true;
  }
  {
    std::lock_guard<std::mutex> wake(impl_->wake_mu);
    impl_->wake_stop = true;
    impl_->wake_cv.notify_all();
  }
  thread.join();
  std::lock_guard<std::mutex> lock(impl_->worker_mu);
  impl_->stopping = false;
  impl_->worker_cv.notify_all();
}

Decision Pep::Decide(const Subject &subject, const Access &access) {
  int64_t began = Mono();
  Decision decision = Guarded(
      [&] {
        if (impl_->config.mode == Mode::Central) return impl_->DecideCentral(subject, access);
        return impl_->DecideHeld(subject, access);
      },
      [&](const std::string &why) { impl_->Note("decide", why); });
  int64_t micros = (Mono() - began) / 1000;
  if (micros < 0) micros = INT64_MAX;
  {
    std::lock_guard<std::mutex> lock(impl_->counters.mu);
    impl_->counters.decision_micros_total += static_cast<uint64_t>(micros);
    if (static_cast<uint64_t>(micros) > impl_->counters.decision_micros_max) {
      impl_->counters.decision_micros_max = static_cast<uint64_t>(micros);
    }
  }
  impl_->counters.Inc(impl_->counters.decisions);
  if (decision.kind == DecisionKind::Permit) impl_->counters.Inc(impl_->counters.allowed);
  else if (decision.kind == DecisionKind::Deny) impl_->counters.Inc(impl_->counters.refused);
  else impl_->counters.Inc(impl_->counters.unavailable);
  return decision;
}

bool Pep::OnPolicyEvent(const J &payload) {
  if (payload.type == JType::Object) {
    const J *pep = payload.find("pep");
    if (pep && pep->type == JType::String && pep->s != impl_->config.name) {
      impl_->counters.Inc(impl_->counters.events_ignored);
      return false;
    }
  }
  impl_->counters.Inc(impl_->counters.events_received);
  {
    std::lock_guard<std::mutex> lock(impl_->timing_mu);
    impl_->last_event = Mono();
  }
  impl_->permits.Clear();
  {
    std::lock_guard<std::mutex> lock(impl_->wake_mu);
    impl_->wake_pull = true;
    impl_->wake_cv.notify_all();
  }
  return true;
}

void Pep::SetEventStream(EventStream state) {
  std::lock_guard<std::mutex> lock(impl_->stream_mu);
  impl_->event_stream = state;
}

void Pep::PullNow() { impl_->PullCounted(); }

Status Pep::GetStatus() const {
  bool running = false;
  {
    std::lock_guard<std::mutex> lock(impl_->worker_mu);
    running = impl_->worker.joinable();
  }
  std::shared_ptr<const Held> current;
  std::optional<uint64_t> revision;
  {
    std::lock_guard<std::mutex> lock(impl_->held_mu);
    current = impl_->held;
    revision = impl_->held_revision;
  }
  Status status;
  status.policy_revision = revision;
  status.name = impl_->config.name;
  status.mode = impl_->config.mode;
  status.application = impl_->config.application;
  status.holds_policy = current != nullptr;
  status.policy_count = current ? current->policies.len() : 0;
  status.sync_token = current ? current->policy_token : "";
  if (current) {
    status.catalogue_token = current->catalogue_token;
    std::unordered_set<std::string> roots;
    for (const Row &row : current->catalogue.rows)
      if (row.object == "subject") roots.insert(RootOf(row.property));
    status.catalogue_subject_properties = roots.size();
  } else {
    std::lock_guard<std::mutex> lock(impl_->roots_mu);
    status.catalogue_token = impl_->catalogue_token;
    status.catalogue_subject_properties = impl_->subject_roots.size();
  }
  {
    std::lock_guard<std::mutex> lock(impl_->flags_mu);
    status.registered = impl_->registered;
  }
  status.running = running;
  status.decisions = impl_->counters.Get(impl_->counters.decisions);
  status.allowed = impl_->counters.Get(impl_->counters.allowed);
  status.refused = impl_->counters.Get(impl_->counters.refused);
  status.unavailable = impl_->counters.Get(impl_->counters.unavailable);
  status.undischargeable = impl_->counters.Get(impl_->counters.undischargeable);
  status.records_queued = impl_->records.Queued();
  status.key_thumbprint = impl_->credential.Thumbprint();
  {
    std::lock_guard<std::mutex> lock(impl_->problems_mu);
    std::string joined;
    for (const auto &kv : impl_->problems) {
      if (!joined.empty()) joined += "; ";
      joined += kv.second;
    }
    status.last_error = joined;
  }
  status.pdp_url = impl_->config.Base();
  status.protocol_version = kProtocolVersion;
  {
    std::lock_guard<std::mutex> lock(impl_->stream_mu);
    status.event_stream = impl_->event_stream;
  }
  int64_t now = Mono();
  {
    std::lock_guard<std::mutex> lock(impl_->timing_mu);
    status.uptime = Since(impl_->started, now);
    status.since_policy_update = Since(impl_->last_change, now);
    status.since_last_pull = Since(impl_->last_pull, now);
    status.until_next_pull = running ? Until(impl_->next_pull, now) : std::nullopt;
    status.since_last_heartbeat = Since(impl_->last_heartbeat, now);
    status.until_next_heartbeat = running ? Until(impl_->next_heartbeat, now) : std::nullopt;
    status.since_last_event = Since(impl_->last_event, now);
  }
  status.pulls = impl_->counters.Get(impl_->counters.pulls);
  status.pulls_changed = impl_->counters.Get(impl_->counters.pulls_changed);
  status.pull_failures = impl_->counters.Get(impl_->counters.pull_failures);
  status.pulls_stale = impl_->counters.Get(impl_->counters.pulls_stale);
  status.pulls_deferred = impl_->counters.Get(impl_->counters.pulls_deferred);
  status.heartbeats = impl_->counters.Get(impl_->counters.heartbeats);
  status.heartbeat_failures = impl_->counters.Get(impl_->counters.heartbeat_failures);
  status.registrations = impl_->counters.Get(impl_->counters.registrations);
  status.events_received = impl_->counters.Get(impl_->counters.events_received);
  status.events_ignored = impl_->counters.Get(impl_->counters.events_ignored);
  auto shipped = impl_->records.Counts();
  status.records_shipped = shipped.first;
  status.records_dropped = shipped.second;
  status.permit_cache_entries = impl_->permits.Size();
  status.permit_cache_hits = impl_->counters.Get(impl_->counters.permit_cache_hits);
  uint64_t total = impl_->counters.Get(impl_->counters.decision_micros_total);
  status.mean_decision_micros = status.decisions == 0 ? 0 : total / status.decisions;
  status.max_decision_micros = impl_->counters.Get(impl_->counters.decision_micros_max);
  return status;
}

}  // namespace iya::pep
