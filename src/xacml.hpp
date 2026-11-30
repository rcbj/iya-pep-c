// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#ifndef IYA_PEP_XACML_HPP
#define IYA_PEP_XACML_HPP

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace iya::pep::engine {

inline constexpr const char *ACCESS_SUBJECT =
    "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject";
inline constexpr const char *RESOURCE =
    "urn:oasis:names:tc:xacml:3.0:attribute-category:resource";
inline constexpr const char *ACTION =
    "urn:oasis:names:tc:xacml:3.0:attribute-category:action";
inline constexpr const char *ENVIRONMENT =
    "urn:oasis:names:tc:xacml:3.0:attribute-category:environment";
inline constexpr const char *STATUS_OK = "urn:oasis:names:tc:xacml:1.0:status:ok";
inline constexpr const char *STRING = "http://www.w3.org/2001/XMLSchema#string";

enum class Type {
  String, Boolean, Integer, Double, Time, Date, DateTime, DayTimeDuration,
  YearMonthDuration, AnyUri, HexBinary, Base64Binary, Rfc822Name, X500Name,
  DnsName, IpAddress, XPathExpression, Other
};

enum class Shape { Date, Time, DateTime };

struct Temporal {
  Shape shape = Shape::Date;
  int64_t year = 1970;
  uint8_t month = 1;
  uint8_t day = 1;
  uint8_t hour = 0;
  uint8_t minute = 0;
  double second = 0;
  std::optional<int32_t> tz;
};

struct Ports {
  std::optional<int64_t> low;
  std::optional<int64_t> high;
  bool operator==(const Ports &o) const { return low == o.low && high == o.high; }
};

struct Rdn {
  std::string attribute;
  std::string value;
};

struct Ip {
  std::string address;
  std::optional<std::string> mask;
  Ports ports;
};

enum class VKind {
  String, Boolean, Integer, Double, Temporal, YearMonth, DayTime, AnyUri, Hex,
  Base64, Rfc822, X500, Dns, Ip, XPath
};

struct Value {
  VKind kind = VKind::Boolean;
  bool b = false;
  __int128 i = 0;
  double d = 0;
  std::string s;
  std::string s2;
  Temporal temporal{};
  std::vector<uint8_t> bytes;
  std::vector<Rdn> rdns;
  Ports ports{};
  Ip ip{};
  int64_t months = 0;

  const std::string *Text() const;
};

struct Bag {
  Type ty = Type::Other;
  std::vector<Value> values;
  static Bag Empty(Type ty);
  static Bag One(Type ty, Value v);
  static Bag Boolean(bool b);
  static Bag From(Type ty, std::vector<Value> values);
  size_t len() const { return values.size(); }
};

enum class Status { MissingAttribute, SyntaxError, ProcessingError };
const char *StatusUri(Status s);

struct Indet {
  Status status = Status::ProcessingError;
  const char *message = "";
  static Indet Processing(const char *m) { return Indet{Status::ProcessingError, m}; }
  static Indet Syntax(const char *m) { return Indet{Status::SyntaxError, m}; }
  static Indet Missing(const char *m) { return Indet{Status::MissingAttribute, m}; }
};

template <typename T>
struct R {
  bool ok = false;
  T value{};
  Indet error{};
  static R Success(T v) {
    R r;
    r.ok = true;
    r.value = std::move(v);
    return r;
  }
  static R Failure(Indet e) {
    R r;
    r.error = e;
    return r;
  }
};

Type TypeFromUri(const std::string &uri);
const char *TypeUri(Type t);
const char *TypeName(Type t);
bool TypeOrdered(Type t);
const char *CanonicalUri(const std::string &uri);

std::optional<Value> ParseValue(Type ty, const std::string &lexical);
std::optional<std::string> WriteValue(Type ty, const Value &value);
bool ValuesEqual(const Value &a, const Value &b);
std::optional<int> CompareValues(const Value &a, const Value &b);
bool X500Equal(const std::vector<Rdn> &a, const std::vector<Rdn> &b);
std::string JsNumber(double v);
std::string TrimText(const std::string &text);
std::string ToLowerText(const std::string &text);
int64_t DaysFromCivil(int64_t year, int64_t month, int64_t day);
void CivilFromDays(int64_t days, int64_t &year, int64_t &month, int64_t &day);
std::optional<Temporal> AddMonths(const Temporal &t, int64_t months);
std::optional<Temporal> AddSeconds(const Temporal &t, double seconds);
Temporal NowTemporal(int64_t seconds, Shape shape);
std::string I128ToString(__int128 v);

// An XML Schema regex compiled once, for RE2 (src/xsd_regex.cpp).
struct XsdRegex;
std::optional<std::string> TranslateXsd(const std::string &pattern);
// Null when the pattern is refused or invalid.
std::shared_ptr<const XsdRegex> CompileXsd(const std::string &pattern);
bool XsdMatch(const XsdRegex &compiled, const std::string &subject);

enum class Cmp { Gt, Ge, Lt, Le };
enum class Arith { Add, Subtract, Multiply };
enum class TextTest { Contains, StartsWith, EndsWith };
enum class HigherOrder { AnyOf, AllOf, AnyOfAny, AllOfAll, AllOfAny, AnyOfAll };
enum class PatternKind { Dynamic, Ready, Invalid };

struct Pattern {
  PatternKind kind = PatternKind::Dynamic;
  std::shared_ptr<const XsdRegex> ready;
};

enum class FuncKind {
  Equal, Compare, MakeBag, BagSize, OneAndOnly, IsIn, Intersection, Union,
  AtLeastOneMemberOf, Subset, SetEquals, And, Or, Not, NOf, IntegerArith,
  IntegerAbs, IntegerDivide, IntegerMod, DoubleArith, DoubleAbs, DoubleDivide,
  Round, Floor, DoubleToInteger, IntegerToDouble, Text, Substring,
  NormalizeSpace, NormalizeToLowerCase, Concatenate, StringFrom, FromString,
  TemporalArith, RegexpMatch, Rfc822NameMatch, X500NameMatch, HigherOrder,
  Map, XPathNodeCount
};

struct Func {
  FuncKind kind = FuncKind::Equal;
  Type ty = Type::String;
  Cmp cmp = Cmp::Gt;
  Arith arith = Arith::Add;
  TextTest text = TextTest::Contains;
  HigherOrder higher = HigherOrder::AnyOf;
  int8_t sign = 1;
  Pattern pattern;
  bool IsLazy() const;
  std::optional<Type> Returns() const;
};

std::optional<Func> LookupFunction(const std::string &uri);

enum class ExprKind {
  Literal, BadLiteral, Designator, Selector, Variable, Apply, Function
};

struct Expr {
  ExprKind kind = ExprKind::BadLiteral;
  Bag literal;
  uint32_t id = 0;
  bool must = false;
  Func func;
  std::vector<Expr> args;
};

R<Bag> Call(const Func &func, const std::vector<Bag> &args);
R<Bag> CallLazy(const Func &func, const std::vector<Expr> &args,
                const std::function<R<Bag>(const Expr &)> &eval);

struct Match {
  Func func;
  Expr literal;
  Expr attribute;
};

using Target = std::vector<std::vector<std::vector<Match>>>;

enum class Effect { Permit, Deny };
std::optional<Effect> ParseEffect(const std::string &text);

struct AssignmentExpr {
  std::string attribute_id;
  std::optional<std::string> category;
  std::optional<std::string> issuer;
  Expr expr;
};

struct Holder {
  std::string id;
  std::optional<Effect> on;
  std::vector<AssignmentExpr> assignments;
};

struct Rule {
  Effect effect = Effect::Permit;
  Target target;
  std::optional<Expr> condition;
  std::vector<Holder> obligations;
  std::vector<Holder> advice;
};

enum class Alg {
  DenyOverrides, PermitOverrides, DenyUnlessPermit, PermitUnlessDeny,
  FirstApplicable, OnlyOneApplicable, LegacyRuleOverrides, LegacyPolicyOverrides
};

struct AlgValue {
  Alg alg = Alg::DenyOverrides;
  Effect effect = Effect::Deny;
};

enum class BodyKind { Rules, Children };

struct Node {
  std::string id;
  Target target;
  AlgValue alg;
  BodyKind body = BodyKind::Rules;
  std::vector<Rule> rules;
  std::vector<uint32_t> children;
  bool indexed = false;
  struct Group {
    uint32_t designator = 0;
    std::vector<std::pair<std::string, std::vector<uint32_t>>> by_key;
    std::vector<uint32_t> members;
  };
  std::vector<Group> groups;
  std::vector<uint32_t> unkeyed;
  std::vector<Holder> obligations;
  std::vector<Holder> advice;
};

struct Designator {
  std::string category;
  std::string attribute_id;
  std::string data_type;
  std::optional<std::string> issuer;
  bool operator==(const Designator &o) const {
    return category == o.category && attribute_id == o.attribute_id && data_type == o.data_type &&
           issuer == o.issuer;
  }
  bool operator<(const Designator &o) const {
    if (category != o.category) return category < o.category;
    if (attribute_id != o.attribute_id) return attribute_id < o.attribute_id;
    if (data_type != o.data_type) return data_type < o.data_type;
    return issuer < o.issuer;
  }
};

struct Tree {
  std::vector<Node> nodes;
  uint32_t root = 0;
  std::vector<Expr> variables;
  std::vector<Designator> designators;
  std::vector<Type> designator_types;
};

struct PolicyDocument {
  std::string policy_id;
  std::string kind;
  std::string version;
  bool is_root = false;
  std::string document;
};

struct AttributeValue {
  std::string data_type;
  std::string value;
  static AttributeValue String(std::string v) { return AttributeValue{STRING, std::move(v)}; }
};

struct Attribute {
  std::string attribute_id;
  std::optional<std::string> issuer;
  bool include_in_result = false;
  std::vector<AttributeValue> values;
};

struct Category {
  std::string category;
  bool has_content = false;
  std::vector<Attribute> attributes;
};

struct Request {
  bool return_policy_id_list = false;
  bool combined_decision = false;
  std::vector<Category> categories;
};

enum class Decision { Permit, Deny, NotApplicable, Indeterminate };
const char *DecisionName(Decision d);

struct Assignment {
  std::string attribute_id;
  std::optional<std::string> category;
  std::optional<std::string> issuer;
  std::string data_type;
  std::string value;
  bool operator==(const Assignment &o) const {
    return attribute_id == o.attribute_id && category == o.category && issuer == o.issuer &&
           data_type == o.data_type && value == o.value;
  }
};

struct Obligation {
  std::string id;
  std::vector<Assignment> assignments;
};

struct Response {
  Decision decision = Decision::Indeterminate;
  std::vector<Obligation> obligations;
  std::vector<Obligation> advice;
  std::string status_code;
};

struct CompileError {
  std::string policy_id;
  std::string message;
  std::string Display() const { return "policy " + policy_id + ": " + message; }
};

struct Resolver {
  virtual ~Resolver() = default;
  virtual std::optional<std::vector<AttributeValue>> Resolve(const Designator &) const {
    return std::nullopt;
  }
};

struct NoResolver : Resolver {};

class Policies {
 public:
  static Policies Compile(const std::vector<PolicyDocument> &rows, CompileError *error);
  Response Evaluate(const Request &request, int64_t now_seconds, const Resolver &resolver) const;
  std::vector<Designator> Designators(const std::string &category) const;
  size_t len() const { return documents_; }
  bool compiled() const { return compiled_; }
  const Tree &tree() const { return tree_; }

 private:
  Tree tree_;
  size_t documents_ = 0;
  bool compiled_ = false;
};

std::optional<Tree> CompileRows(const std::vector<PolicyDocument> &rows, CompileError *error);
Response EvaluateTree(const Tree &tree, const Request &request, int64_t now, const Resolver &resolver);

}  // namespace iya::pep::engine

namespace std {
template <>
struct hash<iya::pep::engine::Designator> {
  size_t operator()(const iya::pep::engine::Designator &d) const {
    size_t h = std::hash<std::string>{}(d.category);
    h ^= std::hash<std::string>{}(d.attribute_id) + 0x9e3779b9 + (h << 6) + (h >> 2);
    h ^= std::hash<std::string>{}(d.data_type) + 0x9e3779b9 + (h << 6) + (h >> 2);
    h ^= std::hash<std::string>{}(d.issuer.value_or("")) + 0x9e3779b9 + (h << 6) + (h >> 2);
    h ^= std::hash<int>{}(d.issuer ? 1 : 0);
    return h;
  }
};
}  // namespace std

#endif
