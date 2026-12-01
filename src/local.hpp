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
#include <vector>

namespace iya::pep {

// The largest revision the service assigns (2^53 - 1, its JSON's safe
// integer). A revision outside 0..kMaxRevision, a negative one or one that is
// not an integer, is refused.
inline constexpr uint64_t kMaxRevision = 9007199254740991ULL;

// One policy document as held, with the revision at which the service last
// changed it (absent from a service that does not number its policies).
struct HeldRow {
  std::string name;
  engine::PolicyDocument document;
  std::optional<uint64_t> revision;
};

struct Held {
  engine::Policies policies;
  Catalogue catalogue;
  std::string policy_token;
  std::string catalogue_token;
  std::vector<engine::Designator> subject_designators;
  std::vector<HeldRow> rows;
};

// What a pulled set's revision says against the one held.
enum class RevisionVerdict {
  Install,  // the held revision or newer, or no revision on either side: the set may replace the held one
  Older,    // strictly lower than the one held: discarded, the held set kept
};

// The rule, in one place: the pull uses it to skip compiling a set it would
// discard, and the install decides by it again under the lock it installs
// under. Only a STRICTLY lower revision is refused: the service changes the
// sync token without a new revision for a change that alters no decision (a
// description, an orphan mark), so a set at the held revision under a new
// token is installed and its token adopted; refusing it would leave the PEP
// on a stale token, never current and pulling the set again every poll. A set
// or a holder without a revision (an older service) is decided by its sync
// token alone, as before revisions.
RevisionVerdict JudgeRevision(const std::optional<uint64_t> &incoming, const std::optional<uint64_t> &held);

struct Pull {
  bool changed = false;
  std::optional<Held> held;
  // A 200 with a policy set (not a 304 that kept it).
  bool policies_fresh = false;
  // The top-level revision the policy answer carried: the body's on a 200
  // (or its Policy-Revision header), the header on a 304.
  std::optional<uint64_t> revision;
  // The verdict against the revision held when the pull began; anything but
  // Install means nothing was compiled and held is empty.
  RevisionVerdict verdict = RevisionVerdict::Install;
  // A 503: the service is still numbering a change. Nothing is installed and
  // it is not a failure; poll again after retry_after_ms when it is given.
  bool deferred = false;
  std::optional<uint64_t> retry_after_ms;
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

Pull PullPolicies(Credential &credential, const std::string &base, const std::string &name, const Held *held,
                  const std::optional<uint64_t> &held_revision);

// A revision in a JSON member: nullopt when the member is absent or null, the
// value when it is an integer in 0..kMaxRevision; anything else throws.
std::optional<uint64_t> RevisionOf(const J &node, const char *member, const std::string &what);
// A Policy-Revision header: nullopt when empty, else 1 to 16 decimal digits
// no larger than kMaxRevision; anything else throws.
std::optional<uint64_t> RevisionHeader(const std::string &text);
// A Retry-After header in delta-seconds, in milliseconds; nullopt for anything
// else (an HTTP date included: the next poll is soon enough).
std::optional<uint64_t> RetryAfterMs(const std::string &text);
Made DecideLocal(Credential &credential, const std::string &base, const Held &held, const J &body, const Trusted &trusted,
                 const std::string &subject_id, bool application_subject, int64_t now_seconds);

std::string PipQuery(const std::string &subject_id, bool application_subject, const std::vector<engine::Designator> &designators);
PipAnswers ReadPipAnswer(const std::string &text);

}  // namespace iya::pep

#endif
