// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "records.hpp"

#include "credential.hpp"
#include "xacml.hpp"

#include <chrono>
#include <cstdio>
#include <vector>

namespace iya::pep {
namespace {

J ParseBody(const std::string &body) {
  if (body.empty()) return J::nul();
  try {
    return Parse(body);
  } catch (const std::exception &) {
    return J::nul();
  }
}

}  // namespace

Records::Records(std::string instance) : instance_(std::move(instance)) {}

void Records::Push(J record) {
  if (record.type != JType::Object) record = J::obj();
  std::lock_guard<std::mutex> lock(mu_);
  seq_ += 1;
  record.set("seq", J::integer(static_cast<int64_t>(seq_)));
  record.set("at", J::str(NowRfc3339()));
  if (queue_.size() >= kRecordBuffer) {
    queue_.pop_front();
    dropped_ += 1;
  }
  queue_.push_back(std::move(record));
}

size_t Records::Queued() const {
  std::lock_guard<std::mutex> lock(mu_);
  return queue_.size();
}

std::pair<uint64_t, uint64_t> Records::Counts() const {
  std::lock_guard<std::mutex> lock(mu_);
  return {shipped_, dropped_};
}

size_t Records::Ship(Credential &credential, const std::string &url) {
  std::vector<J> batch;
  {
    std::lock_guard<std::mutex> lock(mu_);
    size_t n = queue_.size() < kRecordBatch ? queue_.size() : kRecordBatch;
    for (size_t i = 0; i < n; i++) batch.push_back(queue_[i]);
  }
  if (batch.empty()) return 0;
  J body = J::obj();
  body.set("instance", J::str(instance_));
  J events = J::arr();
  events.a = std::move(batch);
  body.set("events", std::move(events));
  std::string payload = Stringify(body);
  HttpResult answer = credential.Call(Audience::Audit, "POST", url, "application/json", {}, &payload, "application/json");
  if (answer.status != 200) {
    std::string text = answer.body.size() > 200 ? answer.body.substr(0, 200) : answer.body;
    throw PepError("refused", url + " answered " + std::to_string(answer.status) + ": " + text);
  }
  J json = ParseBody(answer.body);
  int64_t acknowledged = 0;
  if (json.type == JType::Object) {
    const J *ack = json.find("acknowledged");
    if (ack && ack->type == JType::Int && ack->i >= 0) acknowledged = ack->i;
  }
  std::lock_guard<std::mutex> lock(mu_);
  size_t before = queue_.size();
  while (!queue_.empty()) {
    const J *seq = queue_.front().find("seq");
    if (!seq || seq->type != JType::Int || seq->i > acknowledged) break;
    queue_.pop_front();
  }
  size_t gone = before - queue_.size();
  shipped_ += gone;
  return gone;
}

void DaysToDate(int64_t days, int &year, int &month, int &day) {
  int64_t y = 0;
  int64_t m = 0;
  int64_t d = 0;
  engine::CivilFromDays(days, y, m, d);
  year = static_cast<int>(y);
  month = static_cast<int>(m);
  day = static_cast<int>(d);
}

std::string NowRfc3339() {
  int64_t millis = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
  if (millis < 0) millis = 0;
  int64_t secs = millis / 1000;
  int fraction = static_cast<int>(millis % 1000);
  int64_t days = secs / 86400;
  int rem = static_cast<int>(secs % 86400);
  int year = 0;
  int month = 0;
  int day = 0;
  DaysToDate(days, year, month, day);
  char buf[40];
  std::snprintf(buf, sizeof buf, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", year, month, day, rem / 3600, (rem % 3600) / 60,
                rem % 60, fraction);
  return buf;
}

}  // namespace iya::pep
