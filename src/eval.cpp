// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "xacml.hpp"

#include <algorithm>

namespace iya::pep::engine {
namespace {

const char *CURRENT_TIME = "urn:oasis:names:tc:xacml:1.0:environment:current-time";
const char *CURRENT_DATE = "urn:oasis:names:tc:xacml:1.0:environment:current-date";
const char *CURRENT_DATETIME = "urn:oasis:names:tc:xacml:1.0:environment:current-dateTime";

enum class Ext { Permit, Deny, NotApplicable, IndD, IndP, IndDP };

bool IsIndeterminate(Ext decision) {
  return decision == Ext::IndD || decision == Ext::IndP || decision == Ext::IndDP;
}

Ext ExtOf(Effect effect) { return effect == Effect::Permit ? Ext::Permit : Ext::Deny; }

Ext FailedEffect(Effect effect) { return effect == Effect::Permit ? Ext::IndP : Ext::IndD; }

struct Outcome {
  Ext decision = Ext::NotApplicable;
  std::optional<Status> status;
  std::vector<Obligation> obligations;
  std::vector<Obligation> advice;
  static Outcome Of(Ext decision) { return Outcome{decision, std::nullopt, {}, {}}; }
  static Outcome Failed(Ext decision, Indet error) { return Outcome{decision, error.status, {}, {}}; }
};

enum class MatchResult { Match, NoMatch, Indeterminate };

struct Context {
  const Tree &tree;
  const Request &request;
  const Resolver &resolver;
  int64_t now = 0;
  std::vector<std::optional<R<Bag>>> bags;
  std::vector<std::optional<R<Bag>>> variables;

  R<Bag> BagOf(uint32_t id);
  R<Bag> Resolve(uint32_t id);
  R<Bag> Variable(uint32_t index);
  R<Bag> ExprOf(const Expr &expr);
  R<bool> Matches(const Match &match);
  std::pair<MatchResult, std::optional<Indet>> TargetOf(const Target &target);
  Outcome RuleOf(const Rule &rule);
  R<Outcome> NodeOf(uint32_t index);
  R<std::vector<Obligation>> Collect(const std::vector<Holder> &holders, Ext decision);
  R<bool> Assign(const AssignmentExpr &assignment, std::vector<Assignment> &out);
  R<Outcome> Attach(const Node &node, Outcome outcome);
  R<Outcome> OnlyOne(const std::vector<uint32_t> &children, const std::vector<char> *skip);
};

std::string KeyOf(const Value &value) {
  if (value.kind == VKind::String) return std::string("s:") + value.s;
  if (value.kind == VKind::AnyUri) return std::string("u:") + value.s;
  if (value.kind == VKind::Integer) return std::string("i:") + I128ToString(value.i);
  if (value.kind == VKind::Boolean) return value.b ? "b:1" : "b:0";
  return {};
}

std::vector<char> Candidates(const Node &node, const std::function<R<Bag>(uint32_t)> &bag) {
  size_t len = node.body == BodyKind::Rules ? node.rules.size() : node.children.size();
  std::vector<char> set(len, 0);
  for (uint32_t child : node.unkeyed) {
    if (child < len) set[child] = 1;
  }
  for (const Node::Group &group : node.groups) {
    R<Bag> got = bag(group.designator);
    if (!got.ok) {
      for (uint32_t child : group.members) {
        if (child < len) set[child] = 1;
      }
      continue;
    }
    for (const Value &value : got.value.values) {
      std::string key = KeyOf(value);
      if (key.empty() && value.kind != VKind::String && value.kind != VKind::AnyUri) continue;
      for (const auto &entry : group.by_key) {
        if (entry.first != key) continue;
        for (uint32_t child : entry.second) {
          if (child < len) set[child] = 1;
        }
      }
    }
  }
  return set;
}

R<Bag> Context::BagOf(uint32_t id) {
  if (id < bags.size() && bags[id]) return *bags[id];
  R<Bag> result = Resolve(id);
  if (id < bags.size()) bags[id] = result;
  return result;
}

R<Bag> Context::Resolve(uint32_t id) {
  const Designator &designator = tree.designators[id];
  Type ty = tree.designator_types[id];
  std::vector<Value> values;
  auto parse = [&](const std::string &data_type, const std::string &lexical) -> R<std::optional<Value>> {
    if (std::string(CanonicalUri(data_type)) != designator.data_type) return R<std::optional<Value>>::Success(std::nullopt);
    auto parsed = ParseValue(ty, lexical);
    if (!parsed) return R<std::optional<Value>>::Failure(Indet::Syntax("a request value is not a valid lexical form of its type"));
    return R<std::optional<Value>>::Success(parsed);
  };
  for (const Category &category : request.categories) {
    if (category.category != designator.category) continue;
    for (const Attribute &attribute : category.attributes) {
      if (attribute.attribute_id != designator.attribute_id) continue;
      if (designator.issuer && attribute.issuer != designator.issuer) continue;
      for (const AttributeValue &value : attribute.values) {
        auto parsed = parse(value.data_type, value.value);
        if (!parsed.ok) return R<Bag>::Failure(parsed.error);
        if (parsed.value) values.push_back(*parsed.value);
      }
    }
  }
  if (values.empty()) {
    auto supplied = resolver.Resolve(designator);
    if (supplied) {
      for (const AttributeValue &value : *supplied) {
        auto parsed = parse(value.data_type, value.value);
        if (!parsed.ok) return R<Bag>::Failure(parsed.error);
        if (parsed.value) values.push_back(*parsed.value);
      }
    }
  }
  if (values.empty() && designator.category == ENVIRONMENT) {
    std::optional<Shape> shape;
    if (designator.attribute_id == CURRENT_DATETIME && ty == Type::DateTime) shape = Shape::DateTime;
    else if (designator.attribute_id == CURRENT_DATE && ty == Type::Date) shape = Shape::Date;
    else if (designator.attribute_id == CURRENT_TIME && ty == Type::Time) shape = Shape::Time;
    if (shape) {
      Value value;
      value.kind = VKind::Temporal;
      value.temporal = NowTemporal(now, *shape);
      values.push_back(std::move(value));
    }
  }
  return R<Bag>::Success(Bag::From(ty, std::move(values)));
}

R<Bag> Context::Variable(uint32_t index) {
  if (index < variables.size() && variables[index]) return *variables[index];
  R<Bag> result = index < tree.variables.size() ? ExprOf(tree.variables[index])
                                                : R<Bag>::Failure(Indet::Syntax("an unknown variable"));
  if (index < variables.size()) variables[index] = result;
  return result;
}

R<Bag> Context::ExprOf(const Expr &expr) {
  switch (expr.kind) {
    case ExprKind::Literal:
      return R<Bag>::Success(expr.literal);
    case ExprKind::BadLiteral:
      return R<Bag>::Failure(Indet::Syntax("a literal is not a valid lexical form of its type"));
    case ExprKind::Designator: {
      R<Bag> bag = BagOf(expr.id);
      if (!bag.ok) return bag;
      if (expr.must && bag.value.len() == 0) {
        return R<Bag>::Failure(Indet::Missing("a MustBePresent attribute is absent"));
      }
      return bag;
    }
    case ExprKind::Selector:
      return R<Bag>::Failure(Indet::Processing("AttributeSelector needs XPath, which this engine does not evaluate"));
    case ExprKind::Variable:
      return Variable(expr.id);
    case ExprKind::Function:
      return R<Bag>::Failure(Indet::Syntax("a <Function> is only an argument of a higher-order function"));
    case ExprKind::Apply: {
      if (expr.func.IsLazy()) return CallLazy(expr.func, expr.args, [&](const Expr &arg) { return ExprOf(arg); });
      std::vector<Bag> bags;
      bags.reserve(expr.args.size());
      for (const Expr &arg : expr.args) {
        R<Bag> bag = ExprOf(arg);
        if (!bag.ok) return bag;
        bags.push_back(std::move(bag.value));
      }
      return Call(expr.func, bags);
    }
  }
  return R<Bag>::Failure(Indet::Processing("a function was given the wrong number of arguments"));
}

R<bool> Context::Matches(const Match &match) {
  R<Bag> bag = ExprOf(match.attribute);
  if (!bag.ok) return R<bool>::Failure(bag.error);
  R<Bag> literal = ExprOf(match.literal);
  if (!literal.ok) return R<bool>::Failure(literal.error);
  std::optional<Indet> first;
  for (const Value &value : bag.value.values) {
    std::vector<Bag> args{literal.value, Bag::One(bag.value.ty, value)};
    R<Bag> result = Call(match.func, args);
    if (result.ok && result.value.values.size() == 1 && result.value.values[0].kind == VKind::Boolean &&
        result.value.values[0].b) {
      return R<bool>::Success(true);
    }
    if (!result.ok && !first) first = result.error;
  }
  if (first) return R<bool>::Failure(*first);
  return R<bool>::Success(false);
}

std::pair<MatchResult, std::optional<Indet>> Context::TargetOf(const Target &target) {
  std::optional<Indet> error;
  for (const auto &any_of : target) {
    std::optional<Indet> any_error;
    bool indeterminate = false;
    bool matched = false;
    for (const auto &all_of : any_of) {
      std::optional<Indet> all_error;
      bool no_match = false;
      for (const Match &match : all_of) {
        R<bool> got = Matches(match);
        if (!got.ok) {
          if (!all_error) all_error = got.error;
          continue;
        }
        if (!got.value) {
          no_match = true;
          break;
        }
      }
      if (no_match) continue;
      if (!all_error) {
        matched = true;
        break;
      }
      indeterminate = true;
      if (!any_error) any_error = all_error;
    }
    if (matched) continue;
    if (!indeterminate) return {MatchResult::NoMatch, std::nullopt};
    if (!error) error = any_error.value_or(Indet::Processing("a Target could not be evaluated"));
  }
  if (error) return {MatchResult::Indeterminate, error};
  return {MatchResult::Match, std::nullopt};
}

R<bool> Context::Assign(const AssignmentExpr &assignment, std::vector<Assignment> &out) {
  R<Bag> bag = ExprOf(assignment.expr);
  if (!bag.ok) return R<bool>::Failure(bag.error);
  const char *data_type = TypeUri(bag.value.ty);
  if (!data_type) return R<bool>::Failure(Indet::Syntax("an assignment's datatype is unknown"));
  for (const Value &value : bag.value.values) {
    auto written = WriteValue(bag.value.ty, value);
    if (!written) return R<bool>::Failure(Indet::Syntax("an assignment's value cannot be written"));
    Assignment item;
    item.attribute_id = assignment.attribute_id;
    item.category = assignment.category;
    item.issuer = assignment.issuer;
    item.data_type = data_type;
    item.value = *written;
    out.push_back(std::move(item));
  }
  return R<bool>::Success(true);
}

R<std::vector<Obligation>> Context::Collect(const std::vector<Holder> &holders, Ext decision) {
  std::vector<Obligation> resolved;
  for (const Holder &holder : holders) {
    if (!holder.on || ExtOf(*holder.on) != decision) continue;
    Obligation obligation;
    obligation.id = holder.id;
    for (const AssignmentExpr &assignment : holder.assignments) {
      R<bool> got = Assign(assignment, obligation.assignments);
      if (!got.ok) return R<std::vector<Obligation>>::Failure(got.error);
    }
    resolved.push_back(std::move(obligation));
  }
  return R<std::vector<Obligation>>::Success(std::move(resolved));
}

Outcome Context::RuleOf(const Rule &rule) {
  Ext failed = FailedEffect(rule.effect);
  auto target = TargetOf(rule.target);
  if (target.first == MatchResult::NoMatch) return Outcome::Of(Ext::NotApplicable);
  if (target.first == MatchResult::Indeterminate) {
    return Outcome::Failed(failed, target.second.value_or(Indet::Processing("a Target could not be evaluated")));
  }
  if (rule.condition) {
    R<Bag> bag = ExprOf(*rule.condition);
    R<bool> holds = bag.ok ? R<bool>::Failure(Indet::Processing("a Condition must evaluate to exactly one boolean"))
                           : R<bool>::Failure(bag.error);
    if (bag.ok && bag.value.ty == Type::Boolean && bag.value.values.size() == 1 &&
        bag.value.values[0].kind == VKind::Boolean) {
      holds = R<bool>::Success(bag.value.values[0].b);
    } else if (bag.ok) {
      holds = R<bool>::Failure(Indet::Processing("a Condition must evaluate to exactly one boolean"));
    }
    if (!holds.ok) return Outcome::Failed(failed, holds.error);
    if (!holds.value) return Outcome::Of(Ext::NotApplicable);
  }
  Ext decision = ExtOf(rule.effect);
  auto obligations = Collect(rule.obligations, decision);
  if (!obligations.ok) return Outcome::Failed(failed, obligations.error);
  auto advice = Collect(rule.advice, decision);
  if (!advice.ok) return Outcome::Failed(failed, advice.error);
  return Outcome{decision, std::nullopt, std::move(obligations.value), std::move(advice.value)};
}

R<Outcome> Context::Attach(const Node &node, Outcome outcome) {
  if (outcome.decision == Ext::Permit || outcome.decision == Ext::Deny) {
    auto obligations = Collect(node.obligations, outcome.decision);
    if (!obligations.ok) return R<Outcome>::Failure(obligations.error);
    auto advice = Collect(node.advice, outcome.decision);
    if (!advice.ok) return R<Outcome>::Failure(advice.error);
    outcome.obligations.insert(outcome.obligations.end(), obligations.value.begin(), obligations.value.end());
    outcome.advice.insert(outcome.advice.end(), advice.value.begin(), advice.value.end());
  }
  return R<Outcome>::Success(std::move(outcome));
}

R<Outcome> Context::OnlyOne(const std::vector<uint32_t> &children, const std::vector<char> *skip) {
  std::optional<uint32_t> selected;
  for (size_t i = 0; i < children.size(); i++) {
    if (skip && (i >= skip->size() || !(*skip)[i])) continue;
    if (children[i] >= tree.nodes.size()) {
      return R<Outcome>::Failure(Indet::Processing("a Target could not be evaluated"));
    }
    auto target = TargetOf(tree.nodes[children[i]].target);
    if (target.first == MatchResult::Indeterminate) {
      return R<Outcome>::Success(
          Outcome::Failed(Ext::IndDP, target.second.value_or(Indet::Processing("a Target could not be evaluated"))));
    }
    if (target.first == MatchResult::Match) {
      if (selected) {
        return R<Outcome>::Success(Outcome::Failed(
            Ext::IndDP, Indet::Processing("more than one policy of an only-one-applicable set applies")));
      }
      selected = children[i];
    }
  }
  if (!selected) return R<Outcome>::Success(Outcome::Of(Ext::NotApplicable));
  return NodeOf(*selected);
}

struct Gathered {
  std::optional<Status> status;
  std::vector<Obligation> permit_obligations;
  std::vector<Obligation> permit_advice;
  std::vector<Obligation> deny_obligations;
  std::vector<Obligation> deny_advice;
  Ext Add(Outcome outcome) {
    if (!status) status = outcome.status;
    if (outcome.decision == Ext::Permit) {
      permit_obligations.insert(permit_obligations.end(), outcome.obligations.begin(), outcome.obligations.end());
      permit_advice.insert(permit_advice.end(), outcome.advice.begin(), outcome.advice.end());
    } else if (outcome.decision == Ext::Deny) {
      deny_obligations.insert(deny_obligations.end(), outcome.obligations.begin(), outcome.obligations.end());
      deny_advice.insert(deny_advice.end(), outcome.advice.begin(), outcome.advice.end());
    }
    return outcome.decision;
  }
  Outcome Finish(Ext decision) const {
    Outcome outcome;
    outcome.decision = decision;
    outcome.status = status;
    if (decision == Ext::Permit) {
      outcome.obligations = permit_obligations;
      outcome.advice = permit_advice;
    } else if (decision == Ext::Deny) {
      outcome.obligations = deny_obligations;
      outcome.advice = deny_advice;
    }
    return outcome;
  }
};

R<Outcome> Combine(const Node &node, size_t count, const std::function<R<Outcome>(size_t)> &child) {
  Gathered gathered;
  Ext decision = Ext::NotApplicable;
  if (node.alg.alg == Alg::DenyOverrides || node.alg.alg == Alg::PermitOverrides) {
    Ext wins = node.alg.alg == Alg::DenyOverrides ? Ext::Deny : Ext::Permit;
    Ext loses = node.alg.alg == Alg::DenyOverrides ? Ext::Permit : Ext::Deny;
    bool seen_d = false, seen_p = false, seen_dp = false, saw_loser = false;
    for (size_t i = 0; i < count; i++) {
      R<Outcome> got = child(i);
      if (!got.ok) return got;
      Ext one = gathered.Add(std::move(got.value));
      if (one == wins) return R<Outcome>::Success(gathered.Finish(wins));
      if (one == loses) saw_loser = true;
      if (one == Ext::IndD) seen_d = true;
      else if (one == Ext::IndP) seen_p = true;
      else if (one == Ext::IndDP) seen_dp = true;
    }
    bool win_ind = wins == Ext::Deny ? seen_d : seen_p;
    bool lose_ind = wins == Ext::Deny ? seen_p : seen_d;
    Ext win_ext = wins == Ext::Deny ? Ext::IndD : Ext::IndP;
    Ext lose_ext = wins == Ext::Deny ? Ext::IndP : Ext::IndD;
    if (seen_dp || (win_ind && (lose_ind || saw_loser))) decision = Ext::IndDP;
    else if (win_ind) decision = win_ext;
    else if (saw_loser) decision = loses;
    else if (lose_ind) decision = lose_ext;
    else decision = Ext::NotApplicable;
  } else if (node.alg.alg == Alg::DenyUnlessPermit || node.alg.alg == Alg::PermitUnlessDeny) {
    Ext wins = node.alg.alg == Alg::DenyUnlessPermit ? Ext::Permit : Ext::Deny;
    Ext otherwise = node.alg.alg == Alg::DenyUnlessPermit ? Ext::Deny : Ext::Permit;
    for (size_t i = 0; i < count; i++) {
      R<Outcome> got = child(i);
      if (!got.ok) return got;
      if (gathered.Add(std::move(got.value)) == wins) return R<Outcome>::Success(gathered.Finish(wins));
    }
    decision = otherwise;
  } else if (node.alg.alg == Alg::FirstApplicable) {
    for (size_t i = 0; i < count; i++) {
      R<Outcome> got = child(i);
      if (!got.ok) return got;
      Ext one = gathered.Add(std::move(got.value));
      if (one == Ext::NotApplicable) continue;
      if (IsIndeterminate(one)) return R<Outcome>::Success(gathered.Finish(Ext::IndDP));
      return R<Outcome>::Success(gathered.Finish(one));
    }
    decision = Ext::NotApplicable;
  } else if (node.alg.alg == Alg::LegacyRuleOverrides || node.alg.alg == Alg::LegacyPolicyOverrides) {
    Ext overriding = ExtOf(node.alg.effect);
    Ext other = node.alg.effect == Effect::Deny ? Ext::Permit : Ext::Deny;
    Ext could = node.alg.effect == Effect::Deny ? Ext::IndD : Ext::IndP;
    bool error = false, potential = false, saw_other = false;
    for (size_t i = 0; i < count; i++) {
      R<Outcome> got = child(i);
      if (!got.ok) return got;
      Ext one = gathered.Add(std::move(got.value));
      if (one == overriding) return R<Outcome>::Success(gathered.Finish(overriding));
      if (one == other) saw_other = true;
      else if (IsIndeterminate(one)) {
        error = true;
        potential = potential || one == could || one == Ext::IndDP;
      }
    }
    if (node.alg.alg == Alg::LegacyRuleOverrides) {
      if (potential) decision = Ext::IndDP;
      else if (saw_other) decision = other;
      else if (error) decision = Ext::IndDP;
      else decision = Ext::NotApplicable;
    } else if (error) decision = overriding;
    else if (saw_other) decision = other;
    else decision = Ext::NotApplicable;
  } else {
    return R<Outcome>::Failure(Indet::Syntax("only-one-applicable combines policies, not rules"));
  }
  return R<Outcome>::Success(gathered.Finish(decision));
}

R<Outcome> Context::NodeOf(uint32_t index) {
  if (index >= tree.nodes.size()) return R<Outcome>::Failure(Indet::Processing("a Target could not be evaluated"));
  const Node &node = tree.nodes[index];
  auto target = TargetOf(node.target);
  if (target.first == MatchResult::NoMatch) return R<Outcome>::Success(Outcome::Of(Ext::NotApplicable));
  if (target.first == MatchResult::Indeterminate) {
    return R<Outcome>::Success(
        Outcome::Failed(Ext::IndDP, target.second.value_or(Indet::Processing("a Target could not be evaluated"))));
  }
  std::optional<std::vector<char>> candidates;
  if (node.indexed) candidates = Candidates(node, [&](uint32_t id) { return BagOf(id); });
  auto skip = [&](size_t i) { return candidates && (i >= candidates->size() || !(*candidates)[i]); };
  R<Outcome> combined = R<Outcome>::Failure(Indet::Processing("a Target could not be evaluated"));
  if (node.body == BodyKind::Rules) {
    combined = Combine(node, node.rules.size(), [&](size_t i) {
      if (skip(i)) return R<Outcome>::Success(Outcome::Of(Ext::NotApplicable));
      return R<Outcome>::Success(RuleOf(node.rules[i]));
    });
  } else if (node.alg.alg == Alg::OnlyOneApplicable) {
    std::vector<char> flags;
    const std::vector<char> *flags_ptr = nullptr;
    if (candidates) {
      flags.resize(node.children.size(), 1);
      for (size_t i = 0; i < node.children.size(); i++) flags[i] = skip(i) ? 0 : 1;
      flags_ptr = &flags;
    }
    combined = OnlyOne(node.children, flags_ptr);
  } else {
    combined = Combine(node, node.children.size(), [&](size_t i) {
      if (skip(i)) return R<Outcome>::Success(Outcome::Of(Ext::NotApplicable));
      return NodeOf(node.children[i]);
    });
  }
  if (!combined.ok) return combined;
  return Attach(node, std::move(combined.value));
}

Decision Fold(Ext decision) {
  if (decision == Ext::Permit) return Decision::Permit;
  if (decision == Ext::Deny) return Decision::Deny;
  if (decision == Ext::NotApplicable) return Decision::NotApplicable;
  return Decision::Indeterminate;
}

}  // namespace

Response EvaluateTree(const Tree &tree, const Request &request, int64_t now, const Resolver &resolver) {
  Context context{tree, request, resolver, now, std::vector<std::optional<R<Bag>>>(tree.designators.size()),
                  std::vector<std::optional<R<Bag>>>(tree.variables.size())};
  R<Outcome> outcome = context.NodeOf(tree.root);
  Outcome settled = outcome.ok ? std::move(outcome.value) : Outcome::Failed(Ext::IndDP, outcome.error);
  Response response;
  response.decision = Fold(settled.decision);
  response.obligations = std::move(settled.obligations);
  response.advice = std::move(settled.advice);
  if (response.decision == Decision::Indeterminate && settled.status) response.status_code = StatusUri(*settled.status);
  else response.status_code = STATUS_OK;
  return response;
}

Response Policies::Evaluate(const Request &request, int64_t now_seconds, const Resolver &resolver) const {
  return EvaluateTree(tree_, request, now_seconds, resolver);
}

}  // namespace iya::pep::engine
