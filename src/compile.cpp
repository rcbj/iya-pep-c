// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "xacml.hpp"
#include "xml.hpp"

#include <unordered_map>
#include <unordered_set>

namespace iya::pep::engine {
namespace {

constexpr size_t MAX_DEPTH = 200;
constexpr size_t MAX_XML_DEPTH = 256;

using Res = std::optional<std::string>;

struct PendingReference {
  uint32_t node = 0;
  size_t slot = 0;
  std::string target;
  size_t row = 0;
};

struct Compiler {
  std::vector<Node> nodes;
  std::vector<Expr> variables;
  std::vector<Designator> designators;
  std::vector<Type> designator_types;
  std::unordered_map<Designator, uint32_t> interned;
  std::vector<PendingReference> pending;
  size_t row = 0;

  std::string Fail(const std::string &message) { return message; }

  uint32_t Push(Node node) {
    nodes.push_back(std::move(node));
    return static_cast<uint32_t>(nodes.size() - 1);
  }

  uint32_t Intern(const Designator &designator) {
    auto found = interned.find(designator);
    if (found != interned.end()) return found->second;
    uint32_t id = static_cast<uint32_t>(designators.size());
    designator_types.push_back(TypeFromUri(designator.data_type));
    designators.push_back(designator);
    interned.emplace(designator, id);
    return id;
  }
};

bool NestsDeeperThan(const std::string &xml, size_t limit) {
  const auto *bytes = reinterpret_cast<const unsigned char *>(xml.data());
  size_t n = xml.size();
  auto skip_past = [&](size_t from, const char *end) {
    size_t elen = 0;
    while (end[elen]) elen++;
    for (size_t i = from; i + elen <= n; i++) {
      bool match = true;
      for (size_t k = 0; k < elen; k++) {
        if (bytes[i + k] != static_cast<unsigned char>(end[k])) {
          match = false;
          break;
        }
      }
      if (match) return i + elen;
    }
    return n;
  };
  size_t i = 0;
  size_t depth = 0;
  while (i < n) {
    size_t at = i;
    while (at < n && bytes[at] != '<') at++;
    if (at >= n) break;
    i = at;
    if (i + 4 <= n && bytes[i] == '<' && bytes[i + 1] == '!' && bytes[i + 2] == '-' && bytes[i + 3] == '-') {
      i = skip_past(i, "-->");
    } else if (i + 9 <= n && std::string(xml, i, 9) == "<![CDATA[") {
      i = skip_past(i, "]]>");
    } else if (i + 2 <= n && bytes[i] == '<' && bytes[i + 1] == '?') {
      i = skip_past(i, "?>");
    } else if (i + 2 <= n && bytes[i] == '<' && bytes[i + 1] == '!') {
      i = skip_past(i, ">");
    } else if (i + 2 <= n && bytes[i] == '<' && bytes[i + 1] == '/') {
      depth = depth == 0 ? 0 : depth - 1;
      i = skip_past(i, ">");
    } else {
      unsigned char quote = 0;
      size_t j = i + 1;
      while (j < n) {
        unsigned char c = bytes[j];
        if (!quote && (c == '"' || c == '\'')) quote = c;
        else if (quote && c == quote) quote = 0;
        else if (!quote && c == '>') break;
        j++;
      }
      bool self = j > i + 1 && j < n && bytes[j - 1] == '/';
      if (!self) {
        depth++;
        if (depth > limit) return true;
      }
      i = j + 1 < n ? j + 1 : n;
      if (j >= n) i = n;
    }
  }
  return false;
}

std::optional<std::string> Required(const XmlNode &node, const char *name) {
  auto value = XmlAttr(node, name);
  if (!value) return std::nullopt;
  return value;
}

bool Flag(const XmlNode &node, const char *name) {
  for (const auto &attr : node.attrs) {
    if (attr.first == name) return attr.second == "true" || attr.second == "1";
  }
  return false;
}

std::optional<AlgValue> Algorithm(const std::string &uri, bool in_policy_set) {
  const char *prefix = "urn:oasis:names:tc:xacml:";
  if (uri.compare(0, std::char_traits<char>::length(prefix), prefix) != 0) return std::nullopt;
  std::string rest = uri.substr(std::char_traits<char>::length(prefix));
  auto colon = rest.find(':');
  if (colon == std::string::npos) return std::nullopt;
  std::string version = rest.substr(0, colon);
  rest = rest.substr(colon + 1);
  std::string name;
  bool policy_level = rest.compare(0, 7, "policy-") == 0;
  const char *policy = "policy-combining-algorithm:";
  const char *rule = "rule-combining-algorithm:";
  if (in_policy_set && rest.compare(0, std::char_traits<char>::length(policy), policy) == 0) {
    name = rest.substr(std::char_traits<char>::length(policy));
  } else if (!in_policy_set && rest.compare(0, std::char_traits<char>::length(rule), rule) == 0) {
    name = rest.substr(std::char_traits<char>::length(rule));
  } else if (rest.compare(0, std::char_traits<char>::length(policy), policy) == 0) {
    name = rest.substr(std::char_traits<char>::length(policy));
  } else if (rest.compare(0, std::char_traits<char>::length(rule), rule) == 0) {
    name = rest.substr(std::char_traits<char>::length(rule));
  } else {
    return std::nullopt;
  }
  AlgValue alg;
  if (version == "3.0" && (name == "deny-overrides" || name == "ordered-deny-overrides")) {
    alg.alg = Alg::DenyOverrides;
  } else if (version == "3.0" && (name == "permit-overrides" || name == "ordered-permit-overrides")) {
    alg.alg = Alg::PermitOverrides;
  } else if (version == "3.0" && name == "deny-unless-permit") {
    alg.alg = Alg::DenyUnlessPermit;
  } else if (version == "3.0" && name == "permit-unless-deny") {
    alg.alg = Alg::PermitUnlessDeny;
  } else if (version == "1.0" && name == "first-applicable") {
    alg.alg = Alg::FirstApplicable;
  } else if (version == "1.0" && name == "only-one-applicable" && policy_level && in_policy_set) {
    alg.alg = Alg::OnlyOneApplicable;
  } else if ((version == "1.0" && name == "deny-overrides") || (version == "1.1" && name == "ordered-deny-overrides")) {
    alg.alg = policy_level ? Alg::LegacyPolicyOverrides : Alg::LegacyRuleOverrides;
    alg.effect = Effect::Deny;
  } else if ((version == "1.0" && name == "permit-overrides") ||
             (version == "1.1" && name == "ordered-permit-overrides")) {
    alg.alg = policy_level ? Alg::LegacyPolicyOverrides : Alg::LegacyRuleOverrides;
    alg.effect = Effect::Permit;
  } else {
    return std::nullopt;
  }
  return alg;
}

std::string KeyOf(const Value &value) {
  if (value.kind == VKind::String) return std::string("s:") + value.s;
  if (value.kind == VKind::AnyUri) return std::string("u:") + value.s;
  if (value.kind == VKind::Integer) return std::string("i:") + I128ToString(value.i);
  if (value.kind == VKind::Boolean) return value.b ? "b:1" : "b:0";
  return {};
}

bool Keyable(Type ty) {
  return ty == Type::String || ty == Type::AnyUri || ty == Type::Integer || ty == Type::Boolean;
}

std::optional<std::pair<uint32_t, std::vector<std::string>>> KeysOf(const Target &target) {
  for (const auto &any_of : target) {
    std::optional<uint32_t> designator;
    std::vector<std::string> keys;
    bool ok = true;
    if (any_of.empty()) ok = false;
    for (const auto &all_of : any_of) {
      bool found = false;
      for (const Match &m : all_of) {
        if (m.func.kind != FuncKind::Equal || !Keyable(m.func.ty)) continue;
        if (m.attribute.kind != ExprKind::Designator || m.attribute.must) continue;
        if (m.literal.kind != ExprKind::Literal || m.literal.literal.values.empty()) continue;
        std::string key = KeyOf(m.literal.literal.values[0]);
        if (key.empty() && m.literal.literal.values[0].kind != VKind::String) continue;
        if (!designator) designator = m.attribute.id;
        else if (*designator != m.attribute.id) {
          ok = false;
          break;
        }
        keys.push_back(std::move(key));
        found = true;
        break;
      }
      if (!ok) break;
      if (!found) {
        ok = false;
        break;
      }
    }
    if (ok && designator) return std::make_pair(*designator, keys);
  }
  return std::nullopt;
}

void BuildIndex(Node &node, const std::vector<Target> &targets) {
  node.indexed = false;
  node.groups.clear();
  node.unkeyed.clear();
  size_t keyed = 0;
  for (size_t child = 0; child < targets.size(); child++) {
    auto keys = KeysOf(targets[child]);
    if (!keys) {
      node.unkeyed.push_back(static_cast<uint32_t>(child));
      continue;
    }
    Node::Group *group = nullptr;
    for (auto &existing : node.groups) {
      if (existing.designator == keys->first) group = &existing;
    }
    if (!group) {
      node.groups.push_back(Node::Group{});
      group = &node.groups.back();
      group->designator = keys->first;
    }
    group->members.push_back(static_cast<uint32_t>(child));
    keyed++;
    for (const std::string &key : keys->second) {
      std::vector<uint32_t> *children = nullptr;
      for (auto &entry : group->by_key) {
        if (entry.first == key) children = &entry.second;
      }
      if (!children) {
        group->by_key.emplace_back(key, std::vector<uint32_t>{});
        children = &group->by_key.back().second;
      }
      if (children->empty() || children->back() != child) children->push_back(static_cast<uint32_t>(child));
    }
  }
  node.indexed = keyed >= 2;
  if (!node.indexed) {
    node.groups.clear();
    node.unkeyed.clear();
  }
}

void References(const Expr &expr, std::vector<uint32_t> &out) {
  if (expr.kind == ExprKind::Variable) out.push_back(expr.id);
  else if (expr.kind == ExprKind::Apply) {
    for (const Expr &arg : expr.args) References(arg, out);
  }
}

std::optional<std::string> CheckVariables(const Compiler &compiler, uint32_t base, size_t count) {
  std::vector<std::vector<size_t>> depends(count);
  for (size_t i = 0; i < count; i++) {
    std::vector<uint32_t> found;
    References(compiler.variables[base + i], found);
    for (uint32_t v : found) depends[i].push_back(static_cast<size_t>(v - base));
  }
  std::vector<uint8_t> marks(count, 0);
  for (size_t start = 0; start < count; start++) {
    if (marks[start] != 0) continue;
    marks[start] = 1;
    std::vector<std::pair<size_t, size_t>> stack{{start, 0}};
    while (!stack.empty()) {
      auto [v, next] = stack.back();
      stack.pop_back();
      if (next < depends[v].size()) {
        size_t w = depends[v][next];
        stack.push_back({v, next + 1});
        if (w >= count) return std::string("a VariableDefinition refers to itself, directly or through another");
        if (marks[w] == 1) return std::string("a VariableDefinition refers to itself, directly or through another");
        if (marks[w] == 0) {
          marks[w] = 1;
          stack.push_back({w, 0});
        }
      } else {
        marks[v] = 2;
      }
    }
  }
  return std::nullopt;
}

Func Precompile(Func func, const Expr *first) {
  if (func.kind == FuncKind::RegexpMatch && func.pattern.kind == PatternKind::Dynamic && first &&
      first->kind == ExprKind::Literal && first->literal.values.size() == 1 &&
      first->literal.values[0].kind == VKind::String) {
    auto compiled = CompileXsd(first->literal.values[0].s);
    if (compiled) {
      func.pattern.kind = PatternKind::Ready;
      func.pattern.ready = std::make_shared<std::string>(*compiled);
    } else {
      func.pattern.kind = PatternKind::Invalid;
    }
  }
  return func;
}

struct Walk {
  Compiler &compiler;

  std::optional<std::string> Expression(const XmlNode &node, const std::unordered_map<std::string, uint32_t> *scope,
                                        size_t depth, Expr &out) {
    if (depth > MAX_DEPTH) return "an expression nests more than " + std::to_string(MAX_DEPTH) + " deep";
    if (node.name == "AttributeValue") {
      auto type_name = Required(node, "DataType");
      if (!type_name) return "<AttributeValue> lacks its DataType attribute";
      Type ty = TypeFromUri(*type_name);
      auto parsed = ParseValue(ty, XmlText(node));
      if (parsed) {
        out.kind = ExprKind::Literal;
        out.literal = Bag::One(ty, *parsed);
      } else {
        out.kind = ExprKind::BadLiteral;
      }
      return std::nullopt;
    }
    if (node.name == "AttributeDesignator") {
      auto category = Required(node, "Category");
      auto id = Required(node, "AttributeId");
      auto type_name = Required(node, "DataType");
      if (!category) return "<AttributeDesignator> lacks its Category attribute";
      if (!id) return "<AttributeDesignator> lacks its AttributeId attribute";
      if (!type_name) return "<AttributeDesignator> lacks its DataType attribute";
      Designator designator;
      designator.category = *category;
      designator.attribute_id = *id;
      designator.data_type = CanonicalUri(*type_name);
      designator.issuer = XmlAttr(node, "Issuer");
      out.kind = ExprKind::Designator;
      out.id = compiler.Intern(designator);
      out.must = Flag(node, "MustBePresent");
      return std::nullopt;
    }
    if (node.name == "AttributeSelector") {
      for (const char *name : {"Category", "Path", "DataType"}) {
        if (!Required(node, name)) return std::string("<AttributeSelector> lacks its ") + name + " attribute";
      }
      out.kind = ExprKind::Selector;
      return std::nullopt;
    }
    if (node.name == "Apply") {
      auto function_id = Required(node, "FunctionId");
      if (!function_id) return "<Apply> lacks its FunctionId attribute";
      auto func = LookupFunction(*function_id);
      if (!func) return "unknown function \"" + *function_id + "\"";
      std::vector<Expr> args;
      for (const XmlNode *child : XmlElements(node)) {
        if (child->name == "Description") continue;
        Expr arg;
        auto error = Expression(*child, scope, depth + 1, arg);
        if (error) return error;
        args.push_back(std::move(arg));
      }
      out.kind = ExprKind::Apply;
      out.func = Precompile(*func, args.empty() ? nullptr : &args[0]);
      out.args = std::move(args);
      return std::nullopt;
    }
    if (node.name == "Function") {
      auto function_id = Required(node, "FunctionId");
      if (!function_id) return "<Function> lacks its FunctionId attribute";
      auto func = LookupFunction(*function_id);
      if (!func) return "unknown function \"" + *function_id + "\"";
      out.kind = ExprKind::Function;
      out.func = *func;
      return std::nullopt;
    }
    if (node.name == "VariableReference") {
      auto variable = Required(node, "VariableId");
      if (!variable) return "<VariableReference> lacks its VariableId attribute";
      if (!scope) {
        return "VariableReference names \"" + *variable +
               "\", which no VariableDefinition of the Policy defines";
      }
      auto found = scope->find(*variable);
      if (found == scope->end()) {
        return "VariableReference names \"" + *variable +
               "\", which no VariableDefinition of the Policy defines";
      }
      out.kind = ExprKind::Variable;
      out.id = found->second;
      return std::nullopt;
    }
    return "<" + node.name + "> is not a XACML expression";
  }

  std::optional<std::string> MatchElement(const XmlNode &node, Match &out) {
    auto match_id = Required(node, "MatchId");
    if (!match_id) return "<Match> lacks its MatchId attribute";
    auto func = LookupFunction(*match_id);
    if (!func) return "unknown function \"" + *match_id + "\"";
    const XmlNode *literal = XmlFirst(node, "AttributeValue");
    if (!literal) return std::string("<Match> must hold an <AttributeValue>");
    const XmlNode *attribute = XmlFirst(node, "AttributeDesignator");
    if (!attribute) attribute = XmlFirst(node, "AttributeSelector");
    if (!attribute) return std::string("<Match> must hold an <AttributeDesignator> or an <AttributeSelector>");
    auto error = Expression(*literal, nullptr, 0, out.literal);
    if (error) return error;
    out.func = Precompile(*func, &out.literal);
    return Expression(*attribute, nullptr, 0, out.attribute);
  }

  std::optional<std::string> TargetOf(const XmlNode *node, Target &target) {
    target.clear();
    if (!node) return std::nullopt;
    for (const XmlNode *any_of : XmlNamed(*node, "AnyOf")) {
      std::vector<std::vector<Match>> alls;
      for (const XmlNode *all_of : XmlNamed(*any_of, "AllOf")) {
        std::vector<Match> matches;
        for (const XmlNode *m : XmlNamed(*all_of, "Match")) {
          Match match;
          auto error = MatchElement(*m, match);
          if (error) return error;
          matches.push_back(std::move(match));
        }
        if (matches.empty()) return std::string("<AllOf> must hold at least one <Match>");
        alls.push_back(std::move(matches));
      }
      if (alls.empty()) return std::string("<AnyOf> must hold at least one <AllOf>");
      target.push_back(std::move(alls));
    }
    return std::nullopt;
  }

  std::optional<std::string> Holders(const XmlNode &parent, const char *wrapper, const char *item,
                                     const char *id_attribute, const char *on_attribute,
                                     const std::unordered_map<std::string, uint32_t> *scope,
                                     std::vector<Holder> &holders) {
    const XmlNode *container = XmlFirst(parent, wrapper);
    if (!container) return std::nullopt;
    for (const XmlNode *node : XmlNamed(*container, item)) {
      Holder holder;
      auto id = Required(*node, id_attribute);
      if (!id) return "<" + std::string(item) + "> lacks its " + id_attribute + " attribute";
      auto on = Required(*node, on_attribute);
      if (!on) return "<" + std::string(item) + "> lacks its " + on_attribute + " attribute";
      holder.id = *id;
      holder.on = ParseEffect(*on);
      for (const XmlNode *assignment : XmlNamed(*node, "AttributeAssignmentExpression")) {
        auto elements = XmlElements(*assignment);
        if (elements.size() != 1) return "<AttributeAssignmentExpression> must hold exactly one expression";
        AssignmentExpr expr;
        auto attribute = Required(*assignment, "AttributeId");
        if (!attribute) return std::string("<AttributeAssignmentExpression> lacks its AttributeId attribute");
        expr.attribute_id = *attribute;
        expr.category = XmlAttr(*assignment, "Category");
        expr.issuer = XmlAttr(*assignment, "Issuer");
        auto error = Expression(*elements[0], scope, 0, expr.expr);
        if (error) return error;
        holder.assignments.push_back(std::move(expr));
      }
      holders.push_back(std::move(holder));
    }
    return std::nullopt;
  }

  std::optional<std::string> RuleOf(const XmlNode &node, const std::unordered_map<std::string, uint32_t> &scope,
                                    Rule &rule) {
    auto effect_text = Required(node, "Effect");
    if (!effect_text) return std::string("<Rule> lacks its Effect attribute");
    auto effect = ParseEffect(*effect_text);
    if (!effect) return "a Rule's Effect cannot be \"" + *effect_text + "\"";
    rule.effect = *effect;
    auto error = TargetOf(XmlFirst(node, "Target"), rule.target);
    if (error) return error;
    if (const XmlNode *condition = XmlFirst(node, "Condition")) {
      auto elements = XmlElements(*condition);
      if (elements.size() != 1) return std::string("<Condition> must hold exactly one expression");
      Expr expr;
      error = Expression(*elements[0], &scope, 0, expr);
      if (error) return error;
      rule.condition = std::move(expr);
    }
    error = Holders(node, "ObligationExpressions", "ObligationExpression", "ObligationId", "FulfillOn", &scope,
                    rule.obligations);
    if (error) return error;
    return Holders(node, "AdviceExpressions", "AdviceExpression", "AdviceId", "AppliesTo", &scope, rule.advice);
  }

  std::optional<std::string> Policy(const XmlNode &node, size_t depth, uint32_t &index) {
    if (depth > MAX_DEPTH) return "policies nest more than " + std::to_string(MAX_DEPTH) + " deep";
    auto id = Required(node, "PolicyId");
    if (!id) return std::string("<Policy> lacks its PolicyId attribute");
    auto alg_id = Required(node, "RuleCombiningAlgId");
    if (!alg_id) return std::string("<Policy> lacks its RuleCombiningAlgId attribute");
    auto alg = Algorithm(*alg_id, false);
    if (!alg) return "unknown rule-combining algorithm \"" + *alg_id + "\"";
    std::unordered_map<std::string, uint32_t> scope;
    auto definitions = XmlNamed(node, "VariableDefinition");
    uint32_t base = static_cast<uint32_t>(compiler.variables.size());
    for (size_t i = 0; i < definitions.size(); i++) {
      auto variable = Required(*definitions[i], "VariableId");
      if (!variable) return std::string("<VariableDefinition> lacks its VariableId attribute");
      if (!scope.emplace(*variable, base + static_cast<uint32_t>(i)).second) {
        return "VariableId \"" + *variable + "\" is defined twice";
      }
      compiler.variables.push_back(Expr{});
    }
    for (size_t i = 0; i < definitions.size(); i++) {
      auto elements = XmlElements(*definitions[i]);
      if (elements.size() != 1) return std::string("<VariableDefinition> must hold exactly one expression");
      Expr expr;
      auto error = Expression(*elements[0], &scope, 0, expr);
      if (error) return error;
      compiler.variables[base + i] = std::move(expr);
    }
    auto cycle = CheckVariables(compiler, base, definitions.size());
    if (cycle) return cycle;
    Node built;
    built.id = *id;
    built.alg = *alg;
    built.body = BodyKind::Rules;
    auto error = TargetOf(XmlFirst(node, "Target"), built.target);
    if (error) return error;
    std::unordered_set<std::string> rule_ids;
    for (const XmlNode *rule_node : XmlNamed(node, "Rule")) {
      auto rule_id = Required(*rule_node, "RuleId");
      if (!rule_id) return std::string("<Rule> lacks its RuleId attribute");
      if (!rule_ids.insert(*rule_id).second) return "RuleId \"" + *rule_id + "\" appears twice";
      Rule rule;
      error = RuleOf(*rule_node, scope, rule);
      if (error) return error;
      built.rules.push_back(std::move(rule));
    }
    error = Holders(node, "ObligationExpressions", "ObligationExpression", "ObligationId", "FulfillOn", &scope,
                    built.obligations);
    if (error) return error;
    error = Holders(node, "AdviceExpressions", "AdviceExpression", "AdviceId", "AppliesTo", &scope, built.advice);
    if (error) return error;
    index = compiler.Push(std::move(built));
    return std::nullopt;
  }

  std::optional<std::string> PolicySet(const XmlNode &node, size_t depth, uint32_t &index) {
    if (depth > MAX_DEPTH) return "policies nest more than " + std::to_string(MAX_DEPTH) + " deep";
    auto id = Required(node, "PolicySetId");
    if (!id) return std::string("<PolicySet> lacks its PolicySetId attribute");
    auto alg_id = Required(node, "PolicyCombiningAlgId");
    if (!alg_id) return std::string("<PolicySet> lacks its PolicyCombiningAlgId attribute");
    auto alg = Algorithm(*alg_id, true);
    if (!alg) return "unknown policy-combining algorithm \"" + *alg_id + "\"";
    Node built;
    built.id = *id;
    built.alg = *alg;
    built.body = BodyKind::Children;
    auto error = TargetOf(XmlFirst(node, "Target"), built.target);
    if (error) return error;
    std::vector<std::pair<size_t, std::string>> references;
    for (const XmlNode *child : XmlElements(node)) {
      if (child->name == "Policy") {
        uint32_t child_index = 0;
        error = Policy(*child, depth + 1, child_index);
        if (error) return error;
        built.children.push_back(child_index);
      } else if (child->name == "PolicySet") {
        uint32_t child_index = 0;
        error = PolicySet(*child, depth + 1, child_index);
        if (error) return error;
        built.children.push_back(child_index);
      } else if (child->name == "PolicyIdReference" || child->name == "PolicySetIdReference") {
        references.emplace_back(built.children.size(), TrimText(XmlText(*child)));
        built.children.push_back(UINT32_MAX);
      }
    }
    error = Holders(node, "ObligationExpressions", "ObligationExpression", "ObligationId", "FulfillOn", nullptr,
                    built.obligations);
    if (error) return error;
    error = Holders(node, "AdviceExpressions", "AdviceExpression", "AdviceId", "AppliesTo", nullptr, built.advice);
    if (error) return error;
    index = compiler.Push(std::move(built));
    for (const auto &reference : references) {
      compiler.pending.push_back(PendingReference{index, reference.first, reference.second, compiler.row});
    }
    return std::nullopt;
  }

  std::optional<std::string> Document(const std::string &xml, uint32_t &index) {
    if (NestsDeeperThan(xml, MAX_XML_DEPTH)) {
      return "the document's elements nest more than " + std::to_string(MAX_XML_DEPTH) + " deep";
    }
    XmlDocument document;
    std::string error;
    if (!ParseXml(xml, document, error)) return "the document is not well-formed XML: " + error;
    if (document.root.name == "Policy") return Policy(document.root, 1, index);
    if (document.root.name == "PolicySet") return PolicySet(document.root, 1, index);
    return "a policy document's root must be <Policy> or <PolicySet>, not <" + document.root.name + ">";
  }
};

std::optional<uint32_t> CheckAcyclic(const Tree &tree) {
  enum class Mark { New, Open, Done };
  std::vector<Mark> marks(tree.nodes.size(), Mark::New);
  for (uint32_t start = 0; start < tree.nodes.size(); start++) {
    if (marks[start] != Mark::New) continue;
    std::vector<std::pair<uint32_t, size_t>> stack{{start, 0}};
    marks[start] = Mark::Open;
    while (!stack.empty()) {
      auto [node, next] = stack.back();
      stack.pop_back();
      const auto &children = tree.nodes[node].body == BodyKind::Children ? tree.nodes[node].children
                                                                         : std::vector<uint32_t>{};
      if (next < children.size()) {
        uint32_t child = children[next];
        stack.push_back({node, next + 1});
        if (child >= marks.size()) return node;
        if (marks[child] == Mark::Open) return node;
        if (marks[child] == Mark::New) {
          marks[child] = Mark::Open;
          stack.push_back({child, 0});
        }
      } else {
        marks[node] = Mark::Done;
      }
    }
  }
  return std::nullopt;
}

std::optional<uint32_t> TooDeep(const Tree &tree) {
  std::vector<size_t> depth(tree.nodes.size(), 1);
  for (size_t pass = 0; pass <= MAX_DEPTH; pass++) {
    bool changed = false;
    for (size_t i = 0; i < tree.nodes.size(); i++) {
      if (tree.nodes[i].body != BodyKind::Children) continue;
      size_t deepest = 0;
      for (uint32_t child : tree.nodes[i].children) {
        if (child < depth.size() && depth[child] > deepest) deepest = depth[child];
      }
      deepest += 1;
      if (deepest > depth[i]) {
        depth[i] = deepest;
        changed = true;
      }
      if (depth[i] > MAX_DEPTH) return static_cast<uint32_t>(i);
    }
    if (!changed) return std::nullopt;
  }
  return std::nullopt;
}

void BuildIndexes(Tree &tree) {
  for (size_t i = 0; i < tree.nodes.size(); i++) {
    std::vector<Target> targets;
    if (tree.nodes[i].body == BodyKind::Rules) {
      for (const Rule &rule : tree.nodes[i].rules) targets.push_back(rule.target);
    } else {
      for (uint32_t child : tree.nodes[i].children) {
        if (child < tree.nodes.size()) targets.push_back(tree.nodes[child].target);
        else targets.push_back(Target{});
      }
    }
    BuildIndex(tree.nodes[i], targets);
  }
}

}  // namespace

std::optional<Tree> CompileRows(const std::vector<PolicyDocument> &rows, CompileError *error) {
  auto fail = [&](const std::string &policy_id, const std::string &message) {
    if (error) {
      error->policy_id = policy_id;
      error->message = message;
    }
    return std::optional<Tree>{};
  };
  std::vector<const PolicyDocument *> roots;
  for (const auto &row : rows) {
    if (row.is_root) roots.push_back(&row);
  }
  if (roots.size() != 1) {
    std::string ids;
    for (size_t i = 0; i < roots.size(); i++) {
      if (i) ids += ", ";
      ids += roots[i]->policy_id;
    }
    return fail(ids, "a set needs exactly one root row, and this one has " + std::to_string(roots.size()));
  }
  Compiler compiler;
  std::unordered_map<std::string, uint32_t> by_id;
  uint32_t root = 0;
  Walk walk{compiler};
  for (size_t i = 0; i < rows.size(); i++) {
    compiler.row = i;
    uint32_t node = 0;
    auto problem = walk.Document(rows[i].document, node);
    if (problem) return fail(rows[i].policy_id, *problem);
    if (!by_id.emplace(rows[i].policy_id, node).second) {
      return fail(rows[i].policy_id, "two rows of the set carry this policy id");
    }
    if (rows[i].is_root) root = node;
  }
  auto pending = std::move(compiler.pending);
  for (const auto &reference : pending) {
    auto found = by_id.find(reference.target);
    if (found == by_id.end()) {
      return fail(rows[reference.row].policy_id,
                  "the reference to \"" + reference.target + "\" names no row of the set");
    }
    if (compiler.nodes[reference.node].body == BodyKind::Children &&
        reference.slot < compiler.nodes[reference.node].children.size()) {
      compiler.nodes[reference.node].children[reference.slot] = found->second;
    }
  }
  Tree tree;
  tree.nodes = std::move(compiler.nodes);
  tree.root = root;
  tree.variables = std::move(compiler.variables);
  tree.designators = std::move(compiler.designators);
  tree.designator_types = std::move(compiler.designator_types);
  if (auto cycle = CheckAcyclic(tree)) {
    return fail(tree.nodes[*cycle].id, "the policy references itself, directly or through others");
  }
  if (auto deep = TooDeep(tree)) {
    std::string id = tree.nodes[*deep].id;
    for (const auto &entry : by_id) {
      if (entry.second == *deep) id = entry.first;
    }
    return fail(id, "policies nest more than " + std::to_string(MAX_DEPTH) + " deep");
  }
  BuildIndexes(tree);
  return tree;
}

Policies Policies::Compile(const std::vector<PolicyDocument> &rows, CompileError *error) {
  Policies policies;
  auto tree = CompileRows(rows, error);
  if (!tree) return policies;
  policies.tree_ = std::move(*tree);
  policies.documents_ = rows.size();
  policies.compiled_ = true;
  return policies;
}

std::vector<Designator> Policies::Designators(const std::string &category) const {
  std::vector<Designator> found;
  for (const Designator &designator : tree_.designators) {
    if (designator.category == category) found.push_back(designator);
  }
  std::sort(found.begin(), found.end());
  return found;
}

}  // namespace iya::pep::engine
