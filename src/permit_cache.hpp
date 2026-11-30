// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#ifndef IYA_PEP_PERMIT_CACHE_HPP
#define IYA_PEP_PERMIT_CACHE_HPP

#include "iya/pep.hpp"

#include <cstddef>
#include <cstdint>
#include <list>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>

namespace iya::pep {

// The central mode's Permit cache: a bounded LRU, safe to share between
// threads. Get and Put are O(1). A hit moves the entry to the front; a Put over
// the cap evicts the least recently used entry. An expired entry is dropped when
// it is read, from the tail on every Put, and by Sweep (the worker's tick).
//
// Clear starts a new generation. A decision takes the generation before it asks
// the service, and its Permit is stored only if the generation is unchanged, so
// a Permit evaluated under a policy that a policy-change event (or a failure)
// has since dropped is never cached after the event.
class PermitCache {
 public:
  PermitCache(uint64_t ttl_ms, size_t max_entries) : ttl_ns_(static_cast<int64_t>(ttl_ms) * 1000000LL), max_(max_entries) {
    if (max_ == 0) max_ = 1;
  }

  uint64_t Generation() {
    std::lock_guard<std::mutex> lock(mu_);
    return generation_;
  }

  std::optional<Decision> Get(const std::string &key, int64_t now) {
    std::lock_guard<std::mutex> lock(mu_);
    auto found = index_.find(key);
    if (found == index_.end()) return std::nullopt;
    if (Expired(*found->second, now)) {
      order_.erase(found->second);
      index_.erase(found);
      return std::nullopt;
    }
    order_.splice(order_.begin(), order_, found->second);
    return found->second->decision;
  }

  // Stores the Permit unless the cache was cleared since `generation` was
  // taken. Returns whether it was stored.
  bool Put(const std::string &key, const Decision &decision, int64_t now, uint64_t generation) {
    std::lock_guard<std::mutex> lock(mu_);
    if (generation != generation_) return false;
    while (!order_.empty() && Expired(order_.back(), now)) {
      index_.erase(order_.back().key);
      order_.pop_back();
    }
    auto found = index_.find(key);
    if (found != index_.end()) {
      found->second->at = now;
      found->second->decision = decision;
      order_.splice(order_.begin(), order_, found->second);
      return true;
    }
    order_.push_front(Entry{key, now, decision});
    index_[key] = order_.begin();
    while (order_.size() > max_) {
      index_.erase(order_.back().key);
      order_.pop_back();
    }
    return true;
  }

  void Clear() {
    std::lock_guard<std::mutex> lock(mu_);
    generation_++;
    order_.clear();
    index_.clear();
  }

  // Drops every expired entry. O(n); run from the worker's tick, never from a
  // decision.
  void Sweep(int64_t now) {
    std::lock_guard<std::mutex> lock(mu_);
    for (auto it = order_.begin(); it != order_.end();) {
      if (Expired(*it, now)) {
        index_.erase(it->key);
        it = order_.erase(it);
      } else {
        ++it;
      }
    }
  }

  size_t Size() {
    std::lock_guard<std::mutex> lock(mu_);
    return order_.size();
  }

 private:
  struct Entry {
    std::string key;
    int64_t at;
    Decision decision;
  };

  bool Expired(const Entry &entry, int64_t now) const { return now - entry.at >= ttl_ns_; }

  std::mutex mu_;
  int64_t ttl_ns_;
  size_t max_;
  uint64_t generation_ = 0;
  std::list<Entry> order_;
  std::unordered_map<std::string, std::list<Entry>::iterator> index_;
};

}  // namespace iya::pep

#endif
