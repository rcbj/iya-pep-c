// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "stub.hpp"

#include "b64.hpp"
#include "key.hpp"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cctype>
#include <cstring>
#include <fstream>
#include <sstream>

namespace iya::pep::testing {
namespace {

bool EqIgnore(const std::string &a, const std::string &b) {
  if (a.size() != b.size()) return false;
  for (size_t i = 0; i < a.size(); i++) {
    if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) return false;
  }
  return true;
}

int Hex(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

std::string Pct(const std::string &text) {
  std::string out;
  for (size_t i = 0; i < text.size(); i++) {
    if (text[i] == '+') {
      out.push_back(' ');
    } else if (text[i] == '%' && i + 2 < text.size()) {
      int hi = Hex(text[i + 1]);
      int lo = Hex(text[i + 2]);
      if (hi >= 0 && lo >= 0) {
        out.push_back(static_cast<char>((hi << 4) | lo));
        i += 2;
      } else {
        out.push_back(text[i]);
      }
    } else {
      out.push_back(text[i]);
    }
  }
  return out;
}

J Part(const std::string &jws, size_t index) {
  size_t start = 0;
  size_t which = 0;
  for (size_t i = 0; i <= jws.size(); i++) {
    if (i == jws.size() || jws[i] == '.') {
      if (which == index) {
        try {
          std::vector<uint8_t> raw = B64URLDecode(jws.substr(start, i - start), "jws");
          return Parse(std::string(raw.begin(), raw.end()));
        } catch (const std::exception &) {
          return J::nul();
        }
      }
      which++;
      start = i + 1;
    }
  }
  return J::nul();
}

struct Reply {
  int status = 200;
  std::string body;
  std::vector<std::pair<std::string, std::string>> headers;
};

Reply JsonReply(int status, const J &value) {
  Reply reply;
  reply.status = status;
  reply.body = Stringify(value);
  reply.headers.emplace_back("Content-Type", "application/json");
  return reply;
}

J CatalogueBody(const Script &script) {
  J body = J::obj();
  body.set("syncToken", J::str(script.catalogue_token));
  body.set("realm", J::str(kRealm));
  body.set("apiObject", J::nul());
  J rows = J::arr();
  for (const J &row : script.catalogue_rows) rows.a.push_back(row);
  body.set("rows", std::move(rows));
  body.set("leftOut", J::integer(0));
  J types = J::arr();
  types.a.push_back(J::str("user"));
  J details = J::arr();
  J tokens = J::arr();
  J settings = J::obj();
  settings.set("enabled", J::boolean(true));
  settings.set("resolveSubjectTypes", std::move(types));
  settings.set("batchEnabled", J::boolean(true));
  settings.set("maxEvaluations", J::integer(100));
  settings.set("maxBodyBytes", J::integer(65536));
  settings.set("returnReasons", J::boolean(false));
  settings.set("obligationsProfile", J::boolean(script.obligations_profile));
  settings.set("tokenExchange", J::boolean(false));
  settings.set("tokenExchangeDetailTypes", std::move(details));
  settings.set("tokenExchangeTokenTypes", std::move(tokens));
  body.set("settings", std::move(settings));
  body.set("note", J::str(""));
  return body;
}

Reply Answer(const Seen &seen, Script &script, uint32_t &tokens, bool &nonce_asked) {
  std::string prefix = std::string("/realm/") + kRealm;
  std::string path = seen.path;
  if (path.compare(0, prefix.size(), prefix) == 0) path = path.substr(prefix.size());
  bool authorized = false;
  std::string authorization = seen.Header("Authorization");
  if (authorization.compare(0, 5, "DPoP ") == 0 && !seen.Header("DPoP").empty()) authorized = true;
  if (seen.method == "POST" && path == "/oauth2/token") {
    if (script.token_refused) {
      J body = J::obj();
      body.set("error", J::str("invalid_grant"));
      body.set("error_description", J::str("no key is registered for the PEP"));
      return JsonReply(400, body);
    }
    if (script.token_nonce_first && !nonce_asked) {
      nonce_asked = true;
      J body = J::obj();
      body.set("error", J::str("use_dpop_nonce"));
      Reply reply = JsonReply(400, body);
      reply.headers.emplace_back("DPoP-Nonce", "n-token");
      return reply;
    }
    tokens++;
    std::string scope = seen.Form("scope");
    J body = J::obj();
    body.set("access_token", J::str("tok-" + scope + "-" + std::to_string(tokens)));
    body.set("token_type", J::str("DPoP"));
    body.set("expires_in", J::integer(300));
    return JsonReply(200, body);
  }
  if (!authorized) {
    J body = J::obj();
    body.set("error", J::str("invalid_token"));
    Reply reply = JsonReply(401, body);
    reply.headers.emplace_back("WWW-Authenticate", "DPoP error=\"invalid_token\"");
    return reply;
  }
  if (seen.method == "POST" && path == "/xacml/pep/register") {
    J body = J::obj();
    body.set("registered", J::boolean(true));
    body.set("name", J::str(kName));
    body.set("created", J::boolean(true));
    body.set("identity", J::str(kIdentity));
    return JsonReply(script.register_status, body);
  }
  if (seen.method == "POST" && path == "/xacml/pep/heartbeat") {
    J body = J::obj();
    body.set("acknowledged", J::boolean(true));
    body.set("name", J::str(kName));
    body.set("syncToken", J::str(script.policy_token));
    body.set("current", J::boolean(script.heartbeat_current));
    body.set("action", J::str(""));
    return JsonReply(script.heartbeat_status, body);
  }
  if (seen.method == "GET" && path == "/xacml/pep/policies") {
    if (!script.policy_answers.empty()) {
      Scripted one = std::move(script.policy_answers.front());
      script.policy_answers.pop_front();
      Reply reply;
      reply.status = one.status;
      if (one.status != 304) reply = JsonReply(one.status, one.body);
      for (const auto &header : one.headers) reply.headers.push_back(header);
      return reply;
    }
    std::string etag = "\"" + script.policy_token + "\"";
    if (seen.Header("If-None-Match") == etag) {
      Reply reply;
      reply.status = 304;
      reply.headers.emplace_back("ETag", etag);
      if (script.policy_revision) reply.headers.emplace_back("Policy-Revision", std::to_string(*script.policy_revision));
      return reply;
    }
    J body = J::obj();
    body.set("syncToken", J::str(script.policy_token));
    if (script.policy_revision) body.set("revision", J::integer(*script.policy_revision));
    body.set("root", J::str("root"));
    J policies = J::arr();
    for (const J &row : script.policies) policies.a.push_back(row);
    body.set("policies", std::move(policies));
    body.set("withheld", J::arr());
    body.set("note", J::str(""));
    Reply reply = JsonReply(200, body);
    reply.headers.emplace_back("ETag", etag);
    if (script.policy_revision) reply.headers.emplace_back("Policy-Revision", std::to_string(*script.policy_revision));
    return reply;
  }
  if (seen.method == "GET" && path == "/xacml/pep/authzen-catalogue") {
    std::string etag = "\"" + script.catalogue_token + "\"";
    if (seen.Header("If-None-Match") == etag) {
      Reply reply;
      reply.status = 304;
      reply.headers.emplace_back("ETag", etag);
      return reply;
    }
    Reply reply = JsonReply(200, CatalogueBody(script));
    reply.headers.emplace_back("ETag", etag);
    return reply;
  }
  if (seen.method == "POST" && path == "/xacml/pip") {
    Reply reply;
    reply.status = 200;
    reply.body = script.pip_answer;
    reply.headers.emplace_back("Content-Type", "application/xml");
    return reply;
  }
  if (seen.method == "POST" && path == "/access/v1/evaluation") {
    Scripted one;
    if (!script.evaluations.empty()) {
      one = std::move(script.evaluations.front());
      script.evaluations.pop_front();
    } else if (script.evaluation_by_body) {
      one.status = 200;
      one.body = script.evaluation_by_body(seen.Json());
    } else {
      one.status = script.evaluation_status;
      one.body = script.evaluation_body;
    }
    Reply reply = JsonReply(one.status, one.body);
    for (const auto &header : one.headers) reply.headers.push_back(header);
    return reply;
  }
  if (seen.method == "POST" && path == "/admin-api/pep-audit") {
    J json = seen.Json();
    int64_t last = 0;
    const J *events = json.type == JType::Object ? json.find("events") : nullptr;
    if (events && events->type == JType::Array && !events->a.empty()) {
      const J &event = events->a.back();
      const J *seq = event.type == JType::Object ? event.find("seq") : nullptr;
      if (seq && seq->type == JType::Int) last = seq->i;
    }
    J body = J::obj();
    body.set("acknowledged", J::integer(last));
    body.set("recorded", J::integer(1));
    body.set("duplicates", J::integer(0));
    body.set("ignored", J::integer(0));
    body.set("recording", J::boolean(true));
    return JsonReply(200, body);
  }
  J missing = J::obj();
  missing.set("error", J::str("not_found"));
  return JsonReply(404, missing);
}

bool ReadRequest(int fd, Seen &seen) {
  std::string buf;
  while (buf.find("\r\n\r\n") == std::string::npos) {
    char tmp[4096];
    ssize_t n = ::recv(fd, tmp, sizeof tmp, 0);
    if (n <= 0) return false;
    buf.append(tmp, tmp + n);
    if (buf.size() > 8 * 1024 * 1024) return false;
  }
  auto head_end = buf.find("\r\n\r\n");
  std::string head = buf.substr(0, head_end);
  auto line_end = head.find("\r\n");
  std::string request = line_end == std::string::npos ? head : head.substr(0, line_end);
  auto sp1 = request.find(' ');
  auto sp2 = sp1 == std::string::npos ? std::string::npos : request.find(' ', sp1 + 1);
  if (sp1 == std::string::npos) return false;
  seen.method = request.substr(0, sp1);
  std::string target = sp2 == std::string::npos ? request.substr(sp1 + 1) : request.substr(sp1 + 1, sp2 - sp1 - 1);
  auto q = target.find('?');
  if (q == std::string::npos) {
    seen.path = target;
  } else {
    seen.path = target.substr(0, q);
    seen.query = target.substr(q + 1);
  }
  size_t content_len = 0;
  bool have_len = false;
  size_t at = line_end == std::string::npos ? head.size() : line_end + 2;
  while (at < head.size()) {
    auto next = head.find("\r\n", at);
    if (next == std::string::npos) next = head.size();
    if (next == at) break;
    std::string line = head.substr(at, next - at);
    at = next + 2;
    auto colon = line.find(':');
    if (colon == std::string::npos) continue;
    std::string name = line.substr(0, colon);
    std::string value = line.substr(colon + 1);
    while (!value.empty() && (value[0] == ' ' || value[0] == '\t')) value.erase(value.begin());
    seen.headers.emplace_back(name, value);
    if (EqIgnore(name, "content-length")) {
      try {
        content_len = static_cast<size_t>(std::stoull(value));
        have_len = true;
      } catch (const std::exception &) {
        return false;
      }
    }
  }
  if (!have_len) content_len = 0;
  size_t body_at = head_end + 4;
  while (buf.size() < body_at + content_len) {
    char tmp[4096];
    ssize_t n = ::recv(fd, tmp, sizeof tmp, 0);
    if (n <= 0) return false;
    buf.append(tmp, tmp + n);
  }
  seen.body = buf.substr(body_at, content_len);
  return true;
}

void SendReply(int fd, const Reply &reply) {
  std::ostringstream out;
  out << "HTTP/1.1 " << reply.status << " x\r\n";
  out << "Connection: close\r\n";
  out << "Content-Length: " << reply.body.size() << "\r\n";
  for (const auto &header : reply.headers) out << header.first << ": " << header.second << "\r\n";
  out << "\r\n";
  out << reply.body;
  std::string bytes = out.str();
  size_t sent = 0;
  while (sent < bytes.size()) {
    ssize_t n = ::send(fd, bytes.data() + sent, bytes.size() - sent, MSG_NOSIGNAL);
    if (n <= 0) return;
    sent += static_cast<size_t>(n);
  }
}

}  // namespace

Script::Script() {
  evaluation_body = J::obj();
  evaluation_body.set("decision", J::boolean(true));
}

std::string Seen::Header(const std::string &name) const {
  for (const auto &header : headers)
    if (EqIgnore(header.first, name)) return header.second;
  return {};
}

J Seen::Json() const {
  try {
    return Parse(body);
  } catch (const std::exception &) {
    return J::nul();
  }
}

bool Seen::HasForm(const std::string &key) const {
  size_t at = 0;
  while (at <= body.size()) {
    auto amp = body.find('&', at);
    std::string pair = body.substr(at, amp == std::string::npos ? std::string::npos : amp - at);
    auto eq = pair.find('=');
    std::string name = Pct(eq == std::string::npos ? pair : pair.substr(0, eq));
    if (name == key) return true;
    if (amp == std::string::npos) break;
    at = amp + 1;
  }
  return false;
}

std::string Seen::Form(const std::string &key) const {
  size_t at = 0;
  while (at <= body.size()) {
    auto amp = body.find('&', at);
    std::string pair = body.substr(at, amp == std::string::npos ? std::string::npos : amp - at);
    auto eq = pair.find('=');
    std::string name = Pct(eq == std::string::npos ? pair : pair.substr(0, eq));
    if (name == key) return Pct(eq == std::string::npos ? std::string() : pair.substr(eq + 1));
    if (amp == std::string::npos) break;
    at = amp + 1;
  }
  return {};
}

J Seen::Proof() const { return Part(Header("DPoP"), 1); }
J Seen::ProofHeader() const { return Part(Header("DPoP"), 0); }

Stub::Stub() {
  int fds[2] = {-1, -1};
  if (::pipe(fds) != 0) throw std::runtime_error("the stub pipe failed");
  wake_fd_ = fds[1];
  int listen_fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (listen_fd < 0) throw std::runtime_error("the stub socket failed");
  int yes = 1;
  ::setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
  sockaddr_in addr;
  std::memset(&addr, 0, sizeof addr);
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  if (::bind(listen_fd, reinterpret_cast<sockaddr *>(&addr), sizeof addr) != 0 || ::listen(listen_fd, 64) != 0) {
    ::close(listen_fd);
    throw std::runtime_error("the stub bind failed");
  }
  socklen_t len = sizeof addr;
  ::getsockname(listen_fd, reinterpret_cast<sockaddr *>(&addr), &len);
  listen_fd_ = listen_fd;
  base = "http://127.0.0.1:" + std::to_string(ntohs(addr.sin_port)) + "/realm/" + kRealm;
  int read_fd = fds[0];
  thread_ = std::thread([this, read_fd] {
    uint32_t tokens = 0;
    bool nonce_asked = false;
    while (!stop_) {
      pollfd wait[2];
      wait[0].fd = listen_fd_;
      wait[0].events = POLLIN;
      wait[1].fd = read_fd;
      wait[1].events = POLLIN;
      int rc = ::poll(wait, 2, 200);
      if (rc < 0) {
        if (errno == EINTR) continue;
        break;
      }
      if (stop_ || (wait[1].revents & POLLIN)) break;
      if (!(wait[0].revents & POLLIN)) continue;
      int client = ::accept(listen_fd_, nullptr, nullptr);
      if (client < 0) continue;
      Seen seen;
      if (ReadRequest(client, seen)) {
        {
          std::lock_guard<std::mutex> lock(seen_mu_);
          seen_.push_back(seen);
        }
        Reply reply;
        {
          std::lock_guard<std::mutex> lock(script_mu);
          reply = Answer(seen, script, tokens, nonce_asked);
        }
        SendReply(client, reply);
      }
      ::close(client);
    }
    ::close(read_fd);
  });
}

Stub::~Stub() {
  stop_ = true;
  if (wake_fd_ >= 0) {
    char b = 1;
    ssize_t n = ::write(wake_fd_, &b, 1);
    (void)n;
  }
  if (thread_.joinable()) thread_.join();
  if (listen_fd_ >= 0) ::close(listen_fd_);
  if (wake_fd_ >= 0) ::close(wake_fd_);
}

std::vector<Seen> Stub::SeenEnding(const std::string &suffix) const {
  std::lock_guard<std::mutex> lock(seen_mu_);
  std::vector<Seen> out;
  for (const Seen &seen : seen_)
    if (seen.path.size() >= suffix.size() && seen.path.compare(seen.path.size() - suffix.size(), suffix.size(), suffix) == 0)
      out.push_back(seen);
  return out;
}

size_t Stub::Count(const std::string &suffix) const { return SeenEnding(suffix).size(); }

bool Stub::Wait(std::chrono::milliseconds limit, const std::function<bool()> &ready) const {
  auto until = std::chrono::steady_clock::now() + limit;
  while (std::chrono::steady_clock::now() < until) {
    if (ready()) return true;
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  return ready();
}

std::string KeyFile(const std::string &tag) {
  uint8_t secret[32];
  std::memset(secret, 9, sizeof secret);
  std::string pem = EcPemFromSecret(secret, sizeof secret);
  std::string path = "/tmp/iya-pep-test-" + tag + "-" + std::to_string(::getpid()) + ".pem";
  std::ofstream out(path, std::ios::binary);
  out << pem;
  if (!out) throw std::runtime_error("the test key could not be written");
  return path;
}

}  // namespace iya::pep::testing
