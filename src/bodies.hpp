// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#ifndef IYA_PEP_BODIES_HPP
#define IYA_PEP_BODIES_HPP

#include "credential.hpp"
#include "iya/pep.hpp"

#include <optional>
#include <string>
#include <unordered_set>

namespace iya::pep {

J EvaluationBody(const Subject &subject, const Access &access, const std::string &application,
                 const std::vector<std::string> *supported);

std::optional<Obligation> ObligationFrom(const J &value);
std::optional<Obligation> AdviceFrom(const J &value);

struct FreshRoots {
  std::string token;
  std::unordered_set<std::string> roots;
};

std::optional<FreshRoots> PullSubjectRoots(Credential &credential, const std::string &base, const std::string &token);

std::string RootOf(const std::string &property);

}  // namespace iya::pep

#endif
