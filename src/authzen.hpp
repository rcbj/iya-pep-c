// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#ifndef IYA_PEP_AUTHZEN_HPP
#define IYA_PEP_AUTHZEN_HPP

#include <optional>
#include <string>
#include <vector>

#include "iya/json.hpp"
#include "xacml.hpp"

namespace iya::pep {

struct Refusal {
  int status = 400;
  const char *code = "";
  std::string message;
};

struct Row {
  std::string object;
  std::string property;
  std::string attribute_id;
  std::string category;
  std::string data_type;
  bool bag = false;
  static bool Read(const J &value, Row &out, Refusal *err);
};

struct Catalogue {
  std::vector<Row> rows;
  bool obligations_profile = false;
  std::vector<std::string> fga_applications;
  static bool FromPull(const J &body, Catalogue &out, Refusal *err);
};

struct Trusted {
  std::string realm;
  std::string caller;
  std::string application;
  bool fga = false;
};

struct Mapped {
  engine::Request request;
  std::optional<std::vector<std::string>> supported_obligations;
};

struct MapResult {
  bool ok = false;
  Refusal refusal;
  Mapped mapped;
};

struct Handed {
  std::string kind;
  J obligation = J::obj();
};

struct Outcome {
  bool decision = false;
  bool fault = false;
  engine::Decision xacml_decision = engine::Decision::Indeterminate;
  std::string why;
  std::vector<std::string> discharged;
  std::vector<std::string> undischargeable;
  std::vector<Handed> handed;
  std::vector<std::string> obligation_problems;
};

MapResult MapEvaluation(const J &body, const Catalogue &catalogue, const Trusted &trusted);
Outcome MakeOutcome(const engine::Response &response, const std::vector<std::string> *supported, bool profile);
Outcome MakeOutcomeWithFault(const engine::Response &response, bool fault, const std::vector<std::string> *supported,
                             bool profile);

std::string NumberText(double n);
std::optional<std::string> Lexical(const std::string &data_type, const J &value);
bool LexicallyValid(const std::string &data_type, const std::string &text);
std::vector<std::string> KeysInJsOrder(const J &object);

}  // namespace iya::pep

#endif
