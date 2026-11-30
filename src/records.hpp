// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#ifndef IYA_PEP_RECORDS_HPP
#define IYA_PEP_RECORDS_HPP

#include "iya/json.hpp"

#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <utility>

namespace iya::pep {

class Credential;

inline constexpr size_t kRecordBuffer = 10000;
inline constexpr size_t kRecordBatch = 500;

class Records {
 public:
  explicit Records(std::string instance);
  void Push(J record);
  size_t Queued() const;
  std::pair<uint64_t, uint64_t> Counts() const;
  size_t Ship(Credential &credential, const std::string &url);

 private:
  std::string instance_;
  mutable std::mutex mu_;
  std::deque<J> queue_;
  uint64_t seq_ = 0;
  uint64_t dropped_ = 0;
  uint64_t shipped_ = 0;
};

void DaysToDate(int64_t days, int &year, int &month, int &day);
std::string NowRfc3339();

}  // namespace iya::pep

#endif
