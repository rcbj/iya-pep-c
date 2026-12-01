// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The concurrency suite: many threads against one Pep (and its Permit cache),
// released together, over many rounds. Each test runs in a few seconds and is
// also run under ThreadSanitizer by the docker test stage (tests/tsan.sh), which
// fails on any data race the run reaches.

#include "harness.hpp"
#include "stub.hpp"

#include "iya/pep.hpp"
#include "permit_cache.hpp"
#include "xacml.hpp"

#include <atomic>
#include <chrono>
#include <clocale>
#include <condition_variable>
#include <cstring>
#include <future>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

using namespace iya::pep;
using namespace iya::pep::testing;

namespace {

constexpr int kThreads = 8;

// Releases every waiting thread at once.
class Gate {
 public:
  explicit Gate(int parties) : parties_(parties) {}
  void Arrive() {
    std::unique_lock<std::mutex> lock(mu_);
    if (++arrived_ == parties_) {
      cv_.notify_all();
      return;
    }
    cv_.wait(lock, [this] { return arrived_ >= parties_; });
  }

 private:
  std::mutex mu_;
  std::condition_variable cv_;
  int parties_;
  int arrived_ = 0;
};

PepConfig Central(Stub &stub, const std::string &tag) {
  PepConfig config = PepConfig::New(kName, Mode::Central, KeyFile(tag), stub.base, kApp);
  config.heartbeat_interval_ms = 1000;
  return config;
}

PepConfig Local(Stub &stub, const std::string &tag) {
  PepConfig config = PepConfig::New(kName, Mode::Local, KeyFile(tag), stub.base, kApp);
  config.heartbeat_interval_ms = 1000;
  config.decision_records = false;
  return config;
}

std::string SubjectIdOf(const J &body) {
  const J *subject = body.type == JType::Object ? body.find("subject") : nullptr;
  const J *id = subject && subject->type == JType::Object ? subject->find("id") : nullptr;
  return id && id->type == JType::String ? id->s : std::string();
}

// "user-<n>" is permitted when n is even.
J PerSubject(const J &body) {
  std::string id = SubjectIdOf(body);
  bool even = !id.empty() && ((id.back() - '0') % 2 == 0);
  J answer = J::obj();
  answer.set("decision", J::boolean(even));
  return answer;
}

J ReadPolicy() {
  const char *string_type = "http://www.w3.org/2001/XMLSchema#string";
  std::string document =
      std::string("<Policy xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" PolicyId=\"orders\" Version=\"1.0\" "
                  "RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit\"><Target/>"
                  "<Rule RuleId=\"eng\" Effect=\"Permit\"><Condition><Apply "
                  "FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:string-is-in\"><AttributeValue DataType=\"") +
      string_type + "\">eng</AttributeValue><AttributeDesignator Category=\"urn:oasis:names:tc:xacml:1.0:subject-category:access-subject\" "
                    "AttributeId=\"urn:example:dept\" DataType=\"" +
      string_type + "\" MustBePresent=\"false\"/></Apply></Condition></Rule></Policy>";
  J row = J::obj();
  row.set("name", J::str("orders"));
  row.set("policyId", J::str("orders"));
  row.set("kind", J::str("Policy"));
  row.set("version", J::str("1.0"));
  row.set("combiningAlgId", J::str("urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit"));
  row.set("isRoot", J::boolean(true));
  row.set("description", J::str(""));
  row.set("document", J::str(document));
  return row;
}

Subject User(int n, bool eng) {
  J properties = J::obj();
  properties.set("dept", J::str(eng ? "eng" : "sales"));
  return Subject::User("user-" + std::to_string(n), std::move(properties));
}

int TokenNumber(const std::string &token) {
  if (token.size() < 2 || token[0] != 'p') return -1;
  return std::atoi(token.c_str() + 1);
}

}  // namespace

// The LRU: a hit moves an entry to the front, the cap evicts the least recently
// used, an expired entry is gone on read and on the sweep.
TEST(concurrency_permit_cache_is_an_lru_with_expiry) {
  Decision permit = Decision::Permit({}, {});
  PermitCache cache(1000, 3);
  uint64_t g = cache.Generation();
  int64_t t = 1000000000;
  CHECK(cache.Put("a", permit, t, g));
  CHECK(cache.Put("b", permit, t, g));
  CHECK(cache.Put("c", permit, t, g));
  CHECK(cache.Get("a", t).has_value());  // a is now the most recent; b the least
  CHECK(cache.Put("d", permit, t, g));
  CHECK(cache.Size() == 3);
  CHECK(!cache.Get("b", t).has_value());
  CHECK(cache.Get("a", t) && cache.Get("c", t) && cache.Get("d", t));
  // Expiry: 1000 ms.
  int64_t later = t + 1000LL * 1000000LL;
  CHECK(!cache.Get("a", later).has_value());
  CHECK(cache.Size() == 2);
  cache.Sweep(later);
  CHECK(cache.Size() == 0);
  // An insert drops expired entries from the tail.
  CHECK(cache.Put("x", permit, t, g));
  CHECK(cache.Put("y", permit, later, g));
  CHECK(cache.Size() == 1);
}

// A Permit evaluated before a Clear (a policy-change event, a failure) is
// refused by Put afterwards.
TEST(concurrency_permit_cache_refuses_a_permit_from_before_a_clear) {
  Decision permit = Decision::Permit({}, {});
  PermitCache cache(60000, 10);
  uint64_t before = cache.Generation();
  cache.Clear();
  CHECK(!cache.Put("k", permit, 1, before));
  CHECK(cache.Size() == 0);
  CHECK(cache.Put("k", permit, 1, cache.Generation()));
}

// The cap holds under concurrent inserts, hits and clears.
TEST(concurrency_permit_cache_holds_its_cap_under_concurrent_inserts) {
  Decision permit = Decision::Permit({}, {});
  PermitCache cache(60000, 100);
  std::atomic<bool> over{false};
  std::atomic<bool> done{false};
  for (int round = 0; round < 5; round++) {
    Gate gate(kThreads + 1);
    std::vector<std::thread> threads;
    for (int i = 0; i < kThreads; i++) {
      threads.emplace_back([&, i] {
        gate.Arrive();
        for (int k = 0; k < 2000; k++) {
          std::string key = std::to_string(i) + ":" + std::to_string(k);
          cache.Put(key, permit, 1, cache.Generation());
          cache.Get(std::to_string(i) + ":" + std::to_string(k / 2), 1);
          if (k % 500 == 0 && i == 0) cache.Clear();
        }
      });
    }
    threads.emplace_back([&] {
      gate.Arrive();
      while (!done) {
        if (cache.Size() > 100) over = true;
      }
    });
    for (int i = 0; i < kThreads; i++) threads[i].join();
    done = true;
    threads.back().join();
    done = false;
    CHECK(!over);
    CHECK(cache.Size() <= 100);
  }
}

// permitCacheMaxEntries: default 10000, 1 to 1000000, refused outside.
TEST(concurrency_permit_cache_max_entries_is_validated) {
  Stub stub;
  auto section = [&](const std::string &extra) {
    return Parse(std::string("{\"name\":\"") + kName + "\",\"assertionKey\":\"" + KeyFile("max-entries") +
                 "\",\"mode\":\"central\",\"permitCacheMs\":1000" + extra + "}");
  };
  CHECK(PepConfig::FromJson(section(""), stub.base, kApp).permit_cache_max_entries == 10000);
  CHECK(PepConfig::FromJson(section(",\"permitCacheMaxEntries\":1"), stub.base, kApp).permit_cache_max_entries == 1);
  CHECK(PepConfig::FromJson(section(",\"permitCacheMaxEntries\":1000000"), stub.base, kApp).permit_cache_max_entries ==
        1000000);
  for (const char *bad : {",\"permitCacheMaxEntries\":0", ",\"permitCacheMaxEntries\":1000001",
                          ",\"permitCacheMaxEntries\":-1", ",\"permitCacheMaxEntries\":\"5\""}) {
    bool refused = false;
    try {
      PepConfig::FromJson(section(bad), stub.base, kApp);
    } catch (const PepError &) {
      refused = true;
    }
    CHECK_MSG(refused, bad);
  }
  PepConfig config = Central(stub, "max-entries");
  config.permit_cache_max_entries = 0;
  bool refused = false;
  try {
    Pep::Create(std::move(config));
  } catch (const PepError &) {
    refused = true;
  }
  CHECK(refused);
}

// The Pep's own cache keeps at most permitCacheMaxEntries Permits.
TEST(concurrency_the_pep_keeps_at_most_max_entries_permits) {
  Stub stub;
  PepConfig config = Central(stub, "lru");
  config.permit_cache_ms = 30000;
  config.permit_cache_max_entries = 2;
  Pep pep = Pep::Create(std::move(config));
  Subject alice = Subject::User("alice", J::obj());
  CHECK(pep.Decide(alice, Access::Of("read", "order", "1")).IsPermit());
  CHECK(pep.Decide(alice, Access::Of("read", "order", "2")).IsPermit());
  CHECK(pep.Decide(alice, Access::Of("read", "order", "1")).IsPermit());  // a hit: 1 is now the most recent
  CHECK(pep.Decide(alice, Access::Of("read", "order", "3")).IsPermit());  // evicts 2
  CHECK(pep.GetStatus().permit_cache_entries == 2);
  size_t asked = stub.Count("/access/v1/evaluation");
  CHECK(pep.Decide(alice, Access::Of("read", "order", "1")).IsPermit());
  CHECK(stub.Count("/access/v1/evaluation") == asked);
  CHECK(pep.Decide(alice, Access::Of("read", "order", "2")).IsPermit());
  CHECK(stub.Count("/access/v1/evaluation") == asked + 1);
}

// A Permit the PDP evaluated before a policy-change event must not be cached
// after it: the next decision asks the PDP, which now denies.
TEST(concurrency_a_policy_event_during_a_decision_leaves_no_stale_permit) {
  Stub stub;
  PepConfig config = Central(stub, "stale");
  config.permit_cache_ms = 30000;
  Pep pep = Pep::Create(std::move(config));
  Subject alice = Subject::User("alice", J::obj());
  pep.Decide(alice, Access::Of("read", "warm", "1"));  // the token is fetched
  Decision inflight = Decision::Unavailable("");
  {
    std::unique_lock<std::mutex> hold(stub.script_mu);  // the PDP's answer waits
    size_t before = stub.Count("/access/v1/evaluation");
    std::thread decide([&] { inflight = pep.Decide(alice, Access::Of("read", "order", "42")); });
    while (stub.Count("/access/v1/evaluation") == before) std::this_thread::sleep_for(std::chrono::milliseconds(2));
    CHECK(pep.OnPolicyEvent(Parse(std::string("{\"pep\":\"") + kName + "\"}")));
    hold.unlock();  // the PDP answers under the old policy
    decide.join();
  }
  CHECK(inflight.IsPermit());
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.evaluation_body = Parse("{\"decision\":false}");  // the new policy denies
  }
  size_t asked = stub.Count("/access/v1/evaluation");
  Decision after = pep.Decide(alice, Access::Of("read", "order", "42"));
  CHECK_MSG(!after.IsPermit(), "a Permit from before the policy event was answered from the cache");
  CHECK(stub.Count("/access/v1/evaluation") == asked + 1);
}

// Many threads decide for different subjects, with the Permit cache on and
// GetStatus polled alongside: each gets its own subject's answer.
TEST(concurrency_parallel_central_decides_get_their_own_subjects_answer) {
  Stub stub;
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.evaluation_by_body = PerSubject;
  }
  PepConfig config = Central(stub, "parallel-central");
  config.permit_cache_ms = 30000;
  Pep pep = Pep::Create(std::move(config));
  std::atomic<int> wrong{0};
  std::atomic<bool> done{false};
  Gate gate(kThreads + 1);
  std::vector<std::thread> threads;
  for (int i = 0; i < kThreads; i++) {
    threads.emplace_back([&, i] {
      gate.Arrive();
      for (int k = 0; k < 30; k++) {
        Subject who = Subject::User("user-" + std::to_string(i), J::obj());
        Decision decision = pep.Decide(who, Access::Of("read", "order", std::to_string(k % 5)));
        if (decision.IsPermit() != (i % 2 == 0)) wrong++;
      }
    });
  }
  std::thread status([&] {
    gate.Arrive();
    while (!done) pep.GetStatus();
  });
  for (auto &thread : threads) thread.join();
  done = true;
  status.join();
  CHECK(wrong == 0);
  Status st = pep.GetStatus();
  CHECK(st.decisions == static_cast<uint64_t>(kThreads * 30));
  CHECK(st.permit_cache_hits > 0);
}

// The same in local mode: the held policy is shared, never copied per decision,
// while pulls replace it.
TEST(concurrency_parallel_local_decides_get_their_own_subjects_answer) {
  Stub stub;
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.policies = {ReadPolicy()};
    stub.script.catalogue_rows = {
        Parse("{\"object\":\"subject\",\"property\":\"dept\",\"attributeId\":\"urn:example:dept\"}")};
  }
  Pep pep = Pep::Create(Local(stub, "parallel-local"));
  pep.PullNow();
  std::atomic<int> wrong{0};
  std::atomic<bool> done{false};
  Gate gate(kThreads + 1);
  std::vector<std::thread> threads;
  for (int i = 0; i < kThreads; i++) {
    threads.emplace_back([&, i] {
      gate.Arrive();
      for (int k = 0; k < 50; k++) {
        bool eng = (i + k) % 2 == 0;
        Decision decision = pep.Decide(User(i, eng), Access::Of("read", "order", "1"));
        if (decision.IsPermit() != eng) wrong++;
      }
    });
  }
  std::thread puller([&] {
    gate.Arrive();
    int n = 2;
    while (!done) {
      {
        std::lock_guard<std::mutex> lock(stub.script_mu);
        stub.script.policy_token = "p" + std::to_string(n++);
      }
      pep.PullNow();
      pep.GetStatus();
    }
  });
  for (auto &thread : threads) thread.join();
  done = true;
  puller.join();
  CHECK(wrong == 0);
}

// Concurrent pulls (PullNow from many threads) while the service's set moves
// on: the held set's token never goes backwards.
TEST(concurrency_concurrent_pulls_never_install_an_older_policy) {
  Stub stub;
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.policies = {ReadPolicy()};
  }
  Pep pep = Pep::Create(Local(stub, "pulls"));
  std::atomic<bool> done{false};
  std::atomic<int> backwards{0};
  Gate gate(kThreads + 2);
  std::vector<std::thread> threads;
  for (int i = 0; i < kThreads; i++) {
    threads.emplace_back([&] {
      gate.Arrive();
      for (int k = 0; k < 15; k++) pep.PullNow();
    });
  }
  std::thread mover([&] {
    gate.Arrive();
    for (int n = 2; !done; n++) {
      {
        std::lock_guard<std::mutex> lock(stub.script_mu);
        stub.script.policy_token = "p" + std::to_string(n);
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
  });
  std::thread watcher([&] {
    gate.Arrive();
    int seen = -1;
    while (!done) {
      int now = TokenNumber(pep.GetStatus().sync_token);
      if (now >= 0 && now < seen) backwards++;
      if (now > seen) seen = now;
    }
  });
  for (auto &thread : threads) thread.join();
  done = true;
  mover.join();
  watcher.join();
  CHECK(backwards == 0);
}

// Two pulls released together, a poll and an SSF-triggered refresh, are
// answered by two nodes of the service a moment apart: one with revision N,
// one with N-1. Whichever answer comes back second, the PEP ends holding N.
// The stub serves its scripted answers in the order the pulls reach it, and
// the rounds alternate which is queued first, so every other round the older
// answer arrives after the newer one.
TEST(concurrency_parallel_pulls_of_revisions_n_and_n_minus_1_end_on_n) {
  Stub stub;
  {
    std::lock_guard<std::mutex> lock(stub.script_mu);
    stub.script.policies = {ReadPolicy()};
    stub.script.policy_token = "r1";
    stub.script.policy_revision = 1;
  }
  Pep pep = Pep::Create(Local(stub, "pull-revisions"));
  pep.PullNow();
  auto answer = [](int64_t revision) {
    Scripted one;
    one.status = 200;
    one.body = J::obj();
    one.body.set("syncToken", J::str("r" + std::to_string(revision)));
    one.body.set("revision", J::integer(revision));
    one.body.set("root", J::str("orders"));
    J row = ReadPolicy();
    row.set("revision", J::integer(revision));
    J policies = J::arr();
    policies.a.push_back(std::move(row));
    one.body.set("policies", std::move(policies));
    one.body.set("withheld", J::arr());
    one.body.set("note", J::str(""));
    one.headers.emplace_back("Policy-Revision", std::to_string(revision));
    return one;
  };
  constexpr int kRounds = 40;
  int wrong = 0;
  for (int round = 0; round < kRounds; round++) {
    int64_t n = 2 * round + 3;
    {
      std::lock_guard<std::mutex> lock(stub.script_mu);
      if (round % 2 == 0) {
        stub.script.policy_answers.push_back(answer(n));
        stub.script.policy_answers.push_back(answer(n - 1));
      } else {
        stub.script.policy_answers.push_back(answer(n - 1));
        stub.script.policy_answers.push_back(answer(n));
      }
      stub.script.policy_token = "r" + std::to_string(n);
      stub.script.policy_revision = n;
    }
    Gate gate(2);
    std::atomic<int> failed{0};
    std::thread poll([&] {
      gate.Arrive();
      try {
        pep.PullNow();
      } catch (...) {
        failed++;
      }
    });
    std::thread refresh([&] {
      gate.Arrive();
      try {
        pep.OnPolicyEvent(Parse(std::string("{\"pep\":\"") + kName + "\"}"));
        pep.PullNow();
      } catch (...) {
        failed++;
      }
    });
    poll.join();
    refresh.join();
    CHECK(failed == 0);
    Status status = pep.GetStatus();
    if (status.policy_revision != std::optional<uint64_t>(static_cast<uint64_t>(n)) ||
        status.sync_token != "r" + std::to_string(n)) {
      wrong++;
    }
  }
  CHECK_MSG(wrong == 0, std::to_string(wrong) + " of " + std::to_string(kRounds) + " rounds ended on an older revision");
  CHECK(pep.GetStatus().pulls_stale == static_cast<uint64_t>(kRounds / 2));
}

// The library never reads or changes the host's global locale, and lowercases
// Unicode the same from every thread.
TEST(concurrency_lowercasing_leaves_the_host_locale_alone) {
  std::setlocale(LC_CTYPE, "C");
  std::string before = std::setlocale(LC_CTYPE, nullptr);
  std::atomic<int> wrong{0};
  Gate gate(kThreads);
  std::vector<std::thread> threads;
  for (int i = 0; i < kThreads; i++) {
    threads.emplace_back([&] {
      gate.Arrive();
      for (int k = 0; k < 300; k++) {
        if (engine::ToLowerText("BOB@EXAMPLE.COM \xC3\x89T\xC3\x89") != "bob@example.com \xC3\xA9t\xC3\xA9") wrong++;
        engine::ParseValue(engine::Type::Rfc822Name, "bob@EXAMPLE.com");
      }
    });
  }
  for (auto &thread : threads) thread.join();
  CHECK(wrong == 0);
  CHECK_MSG(before == std::setlocale(LC_CTYPE, nullptr), "the library changed the host's LC_CTYPE");
}

// GetStatus and a second Start do not wait for a Start that is registering, and
// a Stop during that Start leaves nothing running.
TEST(concurrency_start_does_not_hold_its_lock_across_the_network) {
  Stub stub;
  Pep pep = Pep::Create(Central(stub, "start-lock"));
  std::thread starter;
  {
    std::unique_lock<std::mutex> hold(stub.script_mu);  // the service's answers wait
    size_t before = stub.Count("");
    starter = std::thread([&] { pep.Start(); });
    while (stub.Count("") == before) std::this_thread::sleep_for(std::chrono::milliseconds(2));
    auto status = std::async(std::launch::async, [&] { return pep.GetStatus().running; });
    bool answered = status.wait_for(std::chrono::seconds(3)) == std::future_status::ready;
    auto second = std::async(std::launch::async, [&] { pep.Start(); });
    bool second_returned = second.wait_for(std::chrono::seconds(3)) == std::future_status::ready;
    std::thread stopper([&] { pep.Stop(); });
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    hold.unlock();
    starter.join();
    stopper.join();
    if (answered) CHECK(!status.get());
    second.wait();
    CHECK_MSG(answered, "GetStatus waited for Start's network calls");
    CHECK_MSG(second_returned, "a second Start waited for the first");
  }
  CHECK(!pep.GetStatus().running);
}

// Start, Stop, GetStatus and decisions from many threads at once, many rounds:
// no deadlock, no race, and after the last Stop nothing runs.
TEST(concurrency_start_and_stop_from_many_threads) {
  Stub stub;
  Pep pep = Pep::Create(Central(stub, "start-stop"));
  Subject alice = Subject::User("alice", J::obj());
  for (int round = 0; round < 10; round++) {
    Gate gate(kThreads);
    std::vector<std::thread> threads;
    for (int i = 0; i < kThreads; i++) {
      threads.emplace_back([&, i] {
        gate.Arrive();
        switch (i % 4) {
          case 0:
            pep.Start();
            break;
          case 1:
            pep.Stop();
            break;
          case 2:
            pep.GetStatus();
            break;
          default:
            pep.Decide(alice, Access::Of("read", "order", "1"));
        }
      });
    }
    for (auto &thread : threads) thread.join();
  }
  pep.Stop();
  CHECK(!pep.GetStatus().running);
}
