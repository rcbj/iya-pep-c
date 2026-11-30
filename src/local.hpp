// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#ifndef IYA_PEP_LOCAL_HPP
#define IYA_PEP_LOCAL_HPP

#include "authzen.hpp"
#include "credential.hpp"
#include "iya/pep.hpp"

#include <cstdint>
#include <optional>
#include <string>

namespace iya::pep {

struct Held {
  engine::Policies policies;
  Catalogue catalogue;
  std::string policy_token;
  std::string catalogue_token;
  std::vector<engine::Designator> subject_designators;
};

struct Pull {
  bool changed = false;
  std::optional<Held> held;
};

struct Made {
  Decision decision;
  std::optional<Outcome> outcome;
};

class PipAnswers : public engine::Resolver {
 public:
  std::optional<std::vector<engine::AttributeValue>> Resolve(const engine::Designator &designator) const override;
  std::vector<std::pair<std::string, std::vector<engine::AttributeValue>>> answers;
};

Pull PullPolicies(Credential &credential, const std::string &base, const std::string &name, const Held *held);
Made DecideLocal(Credential &credential, const std::string &base, const Held &held, const J &body, const Trusted &trusted,
                 const std::string &subject_id, bool application_subject, int64_t now_seconds);

std::string PipQuery(const std::string &subject_id, bool application_subject, const std::vector<engine::Designator> &designators);
PipAnswers ReadPipAnswer(const std::string &text);

}  // namespace iya::pep

#endif
