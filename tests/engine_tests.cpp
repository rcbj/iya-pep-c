// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The engine tests named in the Rust crate. A failure prints the Rust name.

#include "json.hpp"
#include "xacml.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace iya::pep;
using namespace iya::pep::engine;

namespace {

int g_fails = 0;
std::string g_name;

void Fail(const char *file, int line, const std::string &what) {
  std::cerr << "FAIL " << g_name << " " << file << ":" << line << " " << what << "\n";
  g_fails++;
}

#define CHECK(cond)                                                                 \
  do {                                                                              \
    if (!(cond)) Fail(__FILE__, __LINE__, #cond);                                  \
  } while (0)

#define CHECK_EQ(a, b)                                                              \
  do {                                                                              \
    auto _a = (a);                                                                  \
    auto _b = (b);                                                                  \
    if (!(_a == _b)) {                                                              \
      std::ostringstream _os;                                                       \
      _os << #a << " == " << #b << " (" << _a << " vs " << _b << ")";               \
      Fail(__FILE__, __LINE__, _os.str());                                         \
    }                                                                               \
  } while (0)

std::optional<std::string> RoundTrip(Type ty, const char *text) {
  auto parsed = ParseValue(ty, text);
  if (!parsed) return std::nullopt;
  return WriteValue(ty, *parsed);
}

void canonical_forms() {
  CHECK_EQ(RoundTrip(Type::Double, "1").value_or(""), std::string("1.0"));
  CHECK_EQ(RoundTrip(Type::Double, "-INF").value_or(""), std::string("-INF"));
  CHECK_EQ(RoundTrip(Type::Double, "1.5e-7").value_or(""), std::string("1.5e-7"));
  CHECK_EQ(RoundTrip(Type::DayTimeDuration, "P1DT2H").value_or(""), std::string("P1DT2H0M0S"));
  CHECK_EQ(RoundTrip(Type::YearMonthDuration, "-P14M").value_or(""), std::string("-P1Y2M"));
  CHECK_EQ(RoundTrip(Type::DateTime, "2002-03-22T08:23:47-05:00").value_or(""),
           std::string("2002-03-22T08:23:47-05:00"));
  CHECK_EQ(RoundTrip(Type::Time, "08:23:47.5Z").value_or(""), std::string("08:23:47.5Z"));
  CHECK_EQ(RoundTrip(Type::HexBinary, "0fb7").value_or(""), std::string("0FB7"));
  CHECK_EQ(RoundTrip(Type::Base64Binary, "Zm9v\nYmE=").value_or(""), std::string("Zm9vYmE="));
  CHECK_EQ(RoundTrip(Type::X500Name, "cn=Bob, o=Acme").value_or(""), std::string("CN=Bob,O=Acme"));
  CHECK_EQ(RoundTrip(Type::Rfc822Name, "Bob@EXAMPLE.com").value_or(""), std::string("Bob@example.com"));
}

void rejects_bad_lexical_forms() {
  struct Row { Type ty; const char *text; };
  Row rows[] = {
      {Type::Integer, "1.0"},
      {Type::Double, "1e"},
      {Type::Date, "2002-13-01"},
      {Type::DayTimeDuration, "P1DT"},
      {Type::DayTimeDuration, "PT"},
      {Type::YearMonthDuration, "P"},
      {Type::Boolean, "yes"},
      {Type::Base64Binary, "abc"},
      {Type::HexBinary, "abc"},
      {Type::Rfc822Name, "@x"},
  };
  for (const Row &row : rows) {
    if (ParseValue(row.ty, row.text)) {
      Fail(__FILE__, __LINE__, std::string("accepted ") + row.text);
    }
  }
}

void equality_rules() {
  auto nan = ParseValue(Type::Double, "NaN");
  CHECK(nan && ValuesEqual(*nan, *nan));
  auto a = ParseValue(Type::DateTime, "2002-03-22T08:23:47");
  auto b = ParseValue(Type::DateTime, "2002-03-22T08:23:47Z");
  CHECK(a && b);
  CHECK(!CompareValues(*a, *b));
  CHECK(!ValuesEqual(*a, *b));
  auto x = ParseValue(Type::X500Name, "CN=Bob,O=Acme");
  auto y = ParseValue(Type::X500Name, "cn=bob, o=ACME");
  CHECK(x && y && ValuesEqual(*x, *y));
}

void calendar_round_trip_and_month_clamp() {
  for (int64_t days : {-800000, -1, 0, 1, 19000, 2000000}) {
    int64_t y = 0, m = 0, d = 0;
    CivilFromDays(days, y, m, d);
    if (DaysFromCivil(y, m, d) != days) {
      Fail(__FILE__, __LINE__, "civil round trip " + std::to_string(days));
    }
  }
  auto jan31 = ParseValue(Type::Date, "2024-01-31");
  CHECK(jan31 && jan31->kind == VKind::Temporal);
  auto feb = AddMonths(jan31->temporal, 1);
  CHECK(feb && feb->year == 2024 && feb->month == 2 && feb->day == 29);
}

void js_numbers() {
  CHECK_EQ(JsNumber(1.0), std::string("1"));
  CHECK_EQ(JsNumber(1e21), std::string("1e+21"));
  CHECK_EQ(JsNumber(1e20), std::string("100000000000000000000"));
  CHECK_EQ(JsNumber(0.000001), std::string("0.000001"));
  CHECK_EQ(JsNumber(-0.25), std::string("-0.25"));
}

void anchored_and_translated() {
  auto bc = CompileXsd("bc");
  CHECK(bc && XsdMatch(*bc, "bc") && !XsdMatch(*bc, "abcd"));
  auto alt = CompileXsd("a|b");
  CHECK(alt && !XsdMatch(*alt, "ab"));
  auto name = CompileXsd("\\i\\c*");
  CHECK(name && XsdMatch(*name, "x-1"));
  CHECK(!CompileXsd("[a-z-[aeiou]]"));
}

// RE2 matches in linear time with no recursion that grows with the input, so a
// pattern that makes a backtracking engine explode or overflow the stack
// finishes. std::regex segfaulted here.
void a_pathological_pattern_and_a_long_value_finish() {
  auto started = std::chrono::steady_clock::now();
  std::string as(200000, 'a');
  auto alt = CompileXsd("(a|b)*");
  CHECK(alt && XsdMatch(*alt, as) && !XsdMatch(*alt, as + "c"));
  auto nested = CompileXsd("(a*)*b");
  CHECK(nested && !XsdMatch(*nested, as) && XsdMatch(*nested, as + "b"));
  auto overlap = CompileXsd("(a|aa)*c");
  CHECK(overlap && !XsdMatch(*overlap, as));
  auto many = CompileXsd("(.*a){20}");
  CHECK(many && !XsdMatch(*many, std::string(20000, 'b')));
  // The same through the function, with the pattern compiled once with the policy.
  auto match = LookupFunction("urn:oasis:names:tc:xacml:1.0:function:string-regexp-match");
  auto pattern = ParseValue(Type::String, "(a|b)*c");
  auto subject = ParseValue(Type::String, as);
  CHECK(match && pattern && subject);
  if (match && pattern && subject) {
    auto said = Call(*match, {Bag::One(Type::String, *pattern), Bag::One(Type::String, *subject)});
    CHECK(said.ok);
  }
  auto seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count();
  CHECK(seconds < 20.0);
}

// \d, \w and \s are Unicode, as the Rust PEP's regex crate has them, and what
// that crate refuses (backreferences, lookaround) is refused: an Indeterminate.
void unicode_classes_and_refused_constructs() {
  auto digits = CompileXsd("\\d+");
  CHECK(digits && XsdMatch(*digits, "12\u0663") && !XsdMatch(*digits, "1a"));
  auto word = CompileXsd("\\w+");
  CHECK(word && XsdMatch(*word, "caf\u00e9_1") && !XsdMatch(*word, "a b"));
  auto space = CompileXsd("a\\sb");
  CHECK(space && XsdMatch(*space, "a b") && XsdMatch(*space, "a\u00a0b") && !XsdMatch(*space, "ab"));
  auto upper = CompileXsd("\\p{Lu}\\P{Lu}");
  CHECK(upper && XsdMatch(*upper, "\u00c9a") && !XsdMatch(*upper, "aa"));
  auto in_class = CompileXsd("[\\i\\d-]+");
  CHECK(in_class && XsdMatch(*in_class, "a-1:") && !XsdMatch(*in_class, "a b"));
  auto not_digit = CompileXsd("\\D\\S\\W\\I\\C");
  CHECK(not_digit && XsdMatch(*not_digit, "aa!1 "));
  auto bracket = CompileXsd("[]a]+");
  CHECK(bracket && XsdMatch(*bracket, "]a]"));
  auto negated = CompileXsd("[^\\d]+");
  CHECK(negated && XsdMatch(*negated, "abc") && !XsdMatch(*negated, "a1"));
  CHECK(!CompileXsd("(a)\\1"));
  CHECK(!CompileXsd("a(?=b)"));
  CHECK(!CompileXsd("a(?!b)"));
  CHECK(!CompileXsd("(?<=a)b"));
  CHECK(!CompileXsd("[\\W]"));
  CHECK(!CompileXsd("(a"));
  auto translated = TranslateXsd("a|b");
  CHECK(translated && *translated == "^(?:a|b)$");
}

const char *NS = "xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\"";
const char *F = "urn:oasis:names:tc:xacml:1.0:function:";
const char *INTEGER = "http://www.w3.org/2001/XMLSchema#integer";

PolicyDocument Row(const std::string &id, bool is_root, std::string document) {
  PolicyDocument row;
  row.policy_id = id;
  auto trimmed = document;
  size_t i = 0;
  while (i < trimmed.size() && (trimmed[i] == ' ' || trimmed[i] == '\n' || trimmed[i] == '\t')) i++;
  row.kind = trimmed.compare(i, 10, "<PolicySet") == 0 ? "PolicySet" : "Policy";
  row.version = "1.0";
  row.is_root = is_root;
  row.document = std::move(document);
  return row;
}

std::string DesignatorXml(const char *category, const char *id, const char *data_type, bool must) {
  std::ostringstream os;
  os << "<AttributeDesignator Category=\"" << category << "\" AttributeId=\"" << id
     << "\" DataType=\"" << data_type << "\" MustBePresent=\"" << (must ? "true" : "false") << "\"/>";
  return os.str();
}

std::string PermitFor(const std::string &id, const std::string &who) {
  std::ostringstream os;
  os << "<Policy " << NS << " PolicyId=\"" << id
     << "\" RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides\">"
     << "<Target><AnyOf><AllOf><Match MatchId=\"" << F << "string-equal\">"
     << "<AttributeValue DataType=\"" << STRING << "\">" << who << "</AttributeValue>"
     << DesignatorXml(ACCESS_SUBJECT, "subject-id", STRING, false)
     << "</Match></AllOf></AnyOf></Target><Rule RuleId=\"r\" Effect=\"Permit\"/></Policy>";
  return os.str();
}

Request Subject(const std::string &id) {
  Request request;
  Category category;
  category.category = ACCESS_SUBJECT;
  Attribute attribute;
  attribute.attribute_id = "subject-id";
  attribute.values.push_back(AttributeValue::String(id));
  category.attributes.push_back(std::move(attribute));
  request.categories.push_back(std::move(category));
  return request;
}

std::string SetOf(const std::string &id, const std::string &alg, const std::string &children) {
  std::ostringstream os;
  os << "<PolicySet " << NS << " PolicySetId=\"" << id << "\" PolicyCombiningAlgId=\"urn:oasis:names:tc:xacml:"
     << alg << "\"><Target/>" << children << "</PolicySet>";
  return os.str();
}

Policies MustCompile(const std::vector<PolicyDocument> &rows) {
  CompileError error;
  Policies policies = Policies::Compile(rows, &error);
  if (!policies.compiled()) {
    Fail(__FILE__, __LINE__, error.Display());
  }
  return policies;
}

void designators_cover_referenced_policies_conditions_variables_and_obligations() {
  std::ostringstream referenced;
  referenced << "<Policy " << NS
             << " PolicyId=\"p\" RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable\">"
             << "<VariableDefinition VariableId=\"age\"><Apply FunctionId=\"" << F << "integer-one-and-only\">"
             << DesignatorXml(ACCESS_SUBJECT, "age", INTEGER, true)
             << "</Apply></VariableDefinition><Rule RuleId=\"r\" Effect=\"Permit\"><Condition><Apply FunctionId=\""
             << F << "integer-greater-than\"><VariableReference VariableId=\"age\"/>"
             << "<AttributeValue DataType=\"" << INTEGER << "\">17</AttributeValue></Apply></Condition>"
             << "<ObligationExpressions><ObligationExpression ObligationId=\"o\" FulfillOn=\"Permit\">"
             << "<AttributeAssignmentExpression AttributeId=\"mail\">"
             << DesignatorXml(ACCESS_SUBJECT, "mail", STRING, false)
             << "</AttributeAssignmentExpression></ObligationExpression></ObligationExpressions>"
             << "</Rule></Policy>";
  std::string root = SetOf("root", "3.0:policy-combining-algorithm:deny-overrides",
                           "<PolicyIdReference>p</PolicyIdReference>" + PermitFor("inline", "alice"));
  Policies policies = MustCompile({Row("root", true, root), Row("p", false, referenced.str())});
  CHECK_EQ(policies.len(), static_cast<size_t>(2));
  auto ids = policies.Designators(ACCESS_SUBJECT);
  CHECK(ids.size() == 3);
  if (ids.size() == 3) {
    CHECK_EQ(ids[0].attribute_id, std::string("age"));
    CHECK_EQ(ids[1].attribute_id, std::string("mail"));
    CHECK_EQ(ids[2].attribute_id, std::string("subject-id"));
  }
  CHECK(policies.Designators(RESOURCE).empty());
  Request request = Subject("bob");
  Attribute age;
  age.attribute_id = "age";
  age.values.push_back(AttributeValue{INTEGER, "42"});
  request.categories[0].attributes.push_back(std::move(age));
  Response response = policies.Evaluate(request, 0, NoResolver{});
  CHECK(response.decision == Decision::Permit);
  CHECK_EQ(response.obligations.size(), static_cast<size_t>(1));
  if (!response.obligations.empty()) CHECK(response.obligations[0].assignments.empty());
  CHECK_EQ(response.status_code, std::string(STATUS_OK));
}

void a_compile_error_names_its_policy() {
  std::string bad = PermitFor("broken", "x");
  auto at = bad.find("string-equal");
  CHECK(at != std::string::npos);
  bad.replace(at, std::strlen("string-equal"), "string-equal-ish");
  std::string root = SetOf("root", "3.0:policy-combining-algorithm:deny-overrides",
                           "<PolicyIdReference>broken</PolicyIdReference>");
  CompileError error;
  Policies policies = Policies::Compile({Row("root", true, root), Row("broken", false, bad)}, &error);
  CHECK(!policies.compiled());
  CHECK_EQ(error.policy_id, std::string("broken"));
  CHECK(error.message.find("string-equal-ish") != std::string::npos);

  policies = Policies::Compile({Row("root", true, root)}, &error);
  CHECK(!policies.compiled());
  CHECK_EQ(error.policy_id, std::string("root"));
  CHECK(error.message.find("broken") != std::string::npos);

  std::string looped = SetOf("a", "3.0:policy-combining-algorithm:deny-overrides",
                             "<PolicySetIdReference>a</PolicySetIdReference>");
  policies = Policies::Compile({Row("a", true, looped)}, &error);
  CHECK(!policies.compiled());
  CHECK_EQ(error.policy_id, std::string("a"));

  policies = Policies::Compile({Row("x", true, "<Policy")}, &error);
  CHECK(!policies.compiled());
  CHECK_EQ(error.policy_id, std::string("x"));

  std::ostringstream cyclic;
  cyclic << "<Policy " << NS
         << " PolicyId=\"v\" RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides\">"
         << "<VariableDefinition VariableId=\"a\"><VariableReference VariableId=\"b\"/></VariableDefinition>"
         << "<VariableDefinition VariableId=\"b\"><Apply FunctionId=\"" << F
         << "not\"><VariableReference VariableId=\"a\"/></Apply></VariableDefinition></Policy>";
  policies = Policies::Compile({Row("v", true, cyclic.str())}, &error);
  CHECK(!policies.compiled());
  CHECK(error.message.find("VariableDefinition") != std::string::npos);
}

struct Owner : Resolver {
  std::optional<std::vector<AttributeValue>> Resolve(const Designator &d) const override {
    if (d.attribute_id == "owner") return std::vector<AttributeValue>{AttributeValue::String("a")};
    return std::nullopt;
  }
};

void a_missing_must_be_present_attribute_is_missing_attribute() {
  std::ostringstream policy;
  policy << "<Policy " << NS
         << " PolicyId=\"p\" RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides\">"
         << "<Rule RuleId=\"r\" Effect=\"Permit\"><Condition><Apply FunctionId=\"" << F << "string-is-in\">"
         << "<AttributeValue DataType=\"" << STRING << "\">a</AttributeValue>"
         << DesignatorXml(RESOURCE, "owner", STRING, true)
         << "</Apply></Condition></Rule></Policy>";
  Policies policies = MustCompile({Row("p", true, policy.str())});
  Response response = policies.Evaluate(Subject("alice"), 0, NoResolver{});
  CHECK(response.decision == Decision::Indeterminate);
  CHECK_EQ(response.status_code, std::string("urn:oasis:names:tc:xacml:1.0:status:missing-attribute"));
  response = policies.Evaluate(Subject("alice"), 0, Owner{});
  CHECK(response.decision == Decision::Permit);
}

void the_target_index_skips_only_what_cannot_match() {
  std::string children;
  for (int i = 0; i < 20; i++) {
    children += PermitFor("p" + std::to_string(i), "user" + std::to_string(i));
  }
  std::string catcher = PermitFor("catch", "user7");
  auto at = catcher.find("Effect=\"Permit\"");
  CHECK(at != std::string::npos);
  catcher.replace(at, std::strlen("Effect=\"Permit\""), "Effect=\"Deny\"");
  children += catcher;
  std::string root = SetOf("root", "1.0:policy-combining-algorithm:first-applicable", children);
  Policies policies = MustCompile({Row("root", true, root)});
  CHECK(policies.tree().nodes[policies.tree().root].indexed);
  auto decide = [&](const char *who) {
    return policies.Evaluate(Subject(who), 0, NoResolver{}).decision;
  };
  CHECK(decide("user3") == Decision::Permit);
  CHECK(decide("user19") == Decision::Permit);
  CHECK(decide("nobody") == Decision::NotApplicable);

  std::string integer_policy = PermitFor("q", "1");
  for (;;) {
    auto s = integer_policy.find(STRING);
    if (s == std::string::npos) break;
    integer_policy.replace(s, std::strlen(STRING), INTEGER);
  }
  at = integer_policy.find("string-equal");
  CHECK(at != std::string::npos);
  integer_policy.replace(at, std::strlen("string-equal"), "integer-equal");
  std::string second = integer_policy;
  at = second.find("PolicyId=\"q\"");
  CHECK(at != std::string::npos);
  second.replace(at, std::strlen("PolicyId=\"q\""), "PolicyId=\"r\"");
  std::string integer_set = SetOf("root", "3.0:policy-combining-algorithm:deny-overrides", integer_policy + second);
  policies = MustCompile({Row("root", true, integer_set)});
  Request request = Subject("x");
  request.categories[0].attributes[0].values = {AttributeValue{INTEGER, "one"}};
  Response response = policies.Evaluate(request, 0, NoResolver{});
  CHECK(response.decision == Decision::Indeterminate);
  CHECK_EQ(response.status_code, std::string("urn:oasis:names:tc:xacml:1.0:status:syntax-error"));
}

void garbage_does_not_panic() {
  std::vector<std::string> documents = {
      "",
      "not xml",
      "<Policy/>",
      "<PolicySet PolicySetId='x' PolicyCombiningAlgId='nope'/>",
      "<!DOCTYPE x [<!ENTITY a 'b'>]><Policy/>",
      std::string(100000, ' ').replace(0, 0, ""),
  };
  documents[5] = std::string("<Apply>").append(std::string(7, ' '));
  {
    std::string deep;
    deep.reserve(100000 * 7);
    for (int i = 0; i < 100000; i++) deep += "<Apply>";
    documents[5] = std::move(deep);
  }
  {
    std::string nested = "<Policy>";
    for (int i = 0; i < 300; i++) nested += "<a>";
    for (int i = 0; i < 300; i++) nested += "</a>";
    nested += "</Policy>";
    documents.push_back(std::move(nested));
  }
  for (const std::string &document : documents) {
    CompileError error;
    Policies policies = Policies::Compile({Row("x", true, document)}, &error);
    if (policies.compiled()) Fail(__FILE__, __LINE__, "compiled garbage");
  }

  std::string nots;
  std::string closes;
  for (int i = 0; i < 150; i++) {
    nots += std::string("<Apply FunctionId=\"") + F + "not\">";
    closes += "</Apply>";
  }
  std::ostringstream deep;
  deep << "<Policy " << NS
       << " PolicyId=\"p\" RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides\">"
       << "<Rule RuleId=\"r\" Effect=\"Permit\"><Condition>" << nots
       << "<AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#boolean\">true</AttributeValue>"
       << closes << "</Condition></Rule></Policy>";
  Policies policies = MustCompile({Row("p", true, deep.str())});
  CHECK(policies.Evaluate(Subject("x"), 0, NoResolver{}).decision == Decision::Permit);
  CompileError error;
  policies = Policies::Compile({}, &error);
  CHECK(!policies.compiled());

  struct Odd { const char *ty; const char *value; };
  Odd odd[] = {
      {"integer", "170141183460469231731687303715884105727"},
      {"integer", "-170141183460469231731687303715884105728"},
      {"double", "NaN"},
      {"double", "-INF"},
      {"string", "\xF0\x9F\x98\x80"},
      {"dateTime", "999999999-12-31T24:59:60.999Z"},
      {"dateTime", "-999999999-01-01T00:00:00+99:99"},
      {"date", "0000-02-29"},
      {"dayTimeDuration", "P99999999999DT1S"},
      {"yearMonthDuration", "-P9999999999Y"},
      {"hexBinary", ""},
      {"base64Binary", "===="},
      {"anyURI", ""},
  };
  struct Fn { const char *version; const char *name; };
  Fn functions[] = {
      {"1.0", "integer-add"}, {"1.0", "integer-multiply"}, {"1.0", "integer-subtract"},
      {"1.0", "integer-divide"}, {"1.0", "integer-mod"}, {"1.0", "integer-abs"},
      {"1.0", "double-divide"}, {"1.0", "double-to-integer"}, {"1.0", "round"},
      {"1.0", "string-regexp-match"}, {"1.0", "n-of"}, {"1.0", "x500Name-match"},
      {"1.0", "dateTime-less-than"}, {"3.0", "string-substring"},
      {"3.0", "dateTime-add-dayTimeDuration"}, {"3.0", "dateTime-subtract-yearMonthDuration"},
      {"3.0", "date-add-yearMonthDuration"}, {"3.0", "any-of"}, {"3.0", "map"},
      {"3.0", "string-concatenate"},
  };
  std::string body;
  std::string designator = DesignatorXml(ACCESS_SUBJECT, "subject-id", STRING, false);
  for (const Fn &fn : functions) {
    for (const Odd &left : odd) {
      for (int k = 0; k < 4; k++) {
        const Odd &right = odd[k];
        std::ostringstream rule;
        rule << "<Rule RuleId=\"" << body.size() << "\" Effect=\"Permit\"><Condition><Apply FunctionId=\"urn:oasis:names:tc:xacml:"
             << fn.version << ":function:" << fn.name << "\">"
             << "<AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#" << left.ty << "\">" << left.value
             << "</AttributeValue>"
             << "<AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#" << right.ty << "\">" << right.value
             << "</AttributeValue>" << designator << "</Apply></Condition></Rule>";
        body += rule.str();
      }
    }
  }
  std::ostringstream policy;
  policy << "<Policy " << NS
         << " PolicyId=\"p\" RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:permit-unless-deny\">"
         << body << "</Policy>";
  policies = MustCompile({Row("p", true, policy.str())});
  int64_t whens[] = {0, static_cast<int64_t>(std::time(nullptr)), -(1LL << 40)};
  for (int64_t when : whens) {
    Request request = Subject("x");
    for (const Odd &item : odd) {
      request.categories[0].attributes[0].values.push_back(
          AttributeValue{std::string("http://www.w3.org/2001/XMLSchema#") + item.ty, item.value});
    }
    Response response = policies.Evaluate(request, when, NoResolver{});
    if (response.decision != Decision::Permit) {
      Fail(__FILE__, __LINE__, std::string("decision ") + DecisionName(response.decision));
    }
  }
}

void identifiers_resolve_with_their_versions() {
  auto equal = LookupFunction("urn:oasis:names:tc:xacml:1.0:function:string-equal");
  CHECK(equal && equal->kind == FuncKind::Equal && equal->ty == Type::String);
  auto duration = LookupFunction("urn:oasis:names:tc:xacml:3.0:function:dayTimeDuration-equal");
  CHECK(duration && duration->kind == FuncKind::Equal);
  CHECK(!LookupFunction("urn:oasis:names:tc:xacml:1.0:function:dayTimeDuration-equal"));
  CHECK(!LookupFunction("urn:oasis:names:tc:xacml:1.0:function:boolean-greater-than"));
  auto from = LookupFunction("urn:oasis:names:tc:xacml:3.0:function:string-from-dateTime");
  CHECK(from && from->kind == FuncKind::StringFrom && from->ty == Type::DateTime);
  auto back = LookupFunction("urn:oasis:names:tc:xacml:3.0:function:dateTime-from-string");
  CHECK(back && back->kind == FuncKind::FromString && back->ty == Type::DateTime);
  auto ip = LookupFunction("urn:oasis:names:tc:xacml:2.0:function:ipAddress-regexp-match");
  CHECK(ip && ip->kind == FuncKind::RegexpMatch);
  CHECK(!LookupFunction("urn:oasis:names:tc:xacml:1.0:function:no-such-thing"));
}

Value IntOf(const char *text) {
  auto parsed = ParseValue(Type::Integer, text);
  if (!parsed) {
    Fail(__FILE__, __LINE__, text);
    return Value{};
  }
  return *parsed;
}

void primitives_insist_on_one_value() {
  Bag two = Bag::From(Type::Integer, {IntOf("1"), IntOf("2")});
  Bag one = Bag::One(Type::Integer, IntOf("1"));
  auto equal = LookupFunction("urn:oasis:names:tc:xacml:1.0:function:integer-equal");
  CHECK(equal && !Call(*equal, {one, two}).ok);
  auto div = LookupFunction("urn:oasis:names:tc:xacml:1.0:function:integer-divide");
  CHECK(div && !Call(*div, {one, Bag::One(Type::Integer, IntOf("0"))}).ok);
  Bag max = Bag::One(Type::Integer, IntOf("170141183460469231731687303715884105727"));
  auto add = LookupFunction("urn:oasis:names:tc:xacml:1.0:function:integer-add");
  CHECK(add && !Call(*add, {max, one}).ok);
}

std::string ReadFile(const fs::path &path) {
  std::ifstream in(path);
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

const J *Field(const J &v, const char *key) { return v.find(key); }

std::string JString(const J &v, const char *key) {
  const J *f = Field(v, key);
  if (!f || f->type != JType::String) return {};
  return f->s;
}

std::optional<std::string> JOptional(const J &v, const char *key) {
  const J *f = Field(v, key);
  if (!f || f->type != JType::String) return std::nullopt;
  return f->s;
}

const std::vector<J> &JArray(const J &v, const char *key) {
  static const std::vector<J> empty;
  const J *f = Field(v, key);
  if (!f || f->type != JType::Array) return empty;
  return f->a;
}

int64_t Instant(const std::string &text) {
  auto number = [&](size_t from, size_t to) {
    return std::stoll(text.substr(from, to - from));
  };
  if (text.size() != 20 || text.back() != 'Z') return 0;
  int64_t year = number(0, 4), month = number(5, 7), day = number(8, 10);
  int64_t y = month <= 2 ? year - 1 : year;
  int64_t era = y >= 0 ? y / 400 : (y - 399) / 400;
  int64_t yoe = y - era * 400;
  int64_t doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
  int64_t days = era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
  return days * 86400 + number(11, 13) * 3600 + number(14, 16) * 60 + number(17, 19);
}

std::vector<PolicyDocument> CasePolicies(const J &cs) {
  std::vector<PolicyDocument> rows;
  for (const J &p : JArray(cs, "policies")) {
    PolicyDocument row;
    row.policy_id = JString(p, "policyId");
    row.kind = JString(p, "kind");
    row.version = JString(p, "version");
    const J *root = Field(p, "isRoot");
    row.is_root = root && root->type == JType::Bool && root->b;
    row.document = JString(p, "document");
    rows.push_back(std::move(row));
  }
  return rows;
}

Request CaseRequest(const J &cs) {
  const J *r = Field(cs, "request");
  Request request;
  if (!r) return request;
  const J *ret = Field(*r, "returnPolicyIdList");
  const J *combined = Field(*r, "combinedDecision");
  request.return_policy_id_list = ret && ret->type == JType::Bool && ret->b;
  request.combined_decision = combined && combined->type == JType::Bool && combined->b;
  for (const J &c : JArray(*r, "categories")) {
    Category category;
    category.category = JString(c, "category");
    const J *content = Field(c, "hasContent");
    category.has_content = content && content->type == JType::Bool && content->b;
    for (const J &a : JArray(c, "attributes")) {
      Attribute attribute;
      attribute.attribute_id = JString(a, "attributeId");
      attribute.issuer = JOptional(a, "issuer");
      const J *inc = Field(a, "includeInResult");
      attribute.include_in_result = inc && inc->type == JType::Bool && inc->b;
      for (const J &value : JArray(a, "values")) {
        attribute.values.push_back(AttributeValue{JString(value, "dataType"), JString(value, "value")});
      }
      category.attributes.push_back(std::move(attribute));
    }
    request.categories.push_back(std::move(category));
  }
  return request;
}

std::vector<Obligation> CaseObligations(const J &expected, const char *key) {
  std::vector<Obligation> list;
  for (const J &o : JArray(expected, key)) {
    Obligation obligation;
    obligation.id = JString(o, "id");
    for (const J &a : JArray(o, "assignments")) {
      Assignment assignment;
      assignment.attribute_id = JString(a, "attributeId");
      assignment.category = JOptional(a, "category");
      assignment.issuer = JOptional(a, "issuer");
      assignment.data_type = JString(a, "dataType");
      assignment.value = JString(a, "value");
      obligation.assignments.push_back(std::move(assignment));
    }
    list.push_back(std::move(obligation));
  }
  return list;
}

bool SameMultiset(const std::vector<Assignment> &expected, const std::vector<Assignment> &got) {
  if (expected.size() != got.size()) return false;
  std::vector<char> used(got.size(), 0);
  for (const Assignment &e : expected) {
    bool found = false;
    for (size_t i = 0; i < got.size(); i++) {
      if (!used[i] && e == got[i]) {
        used[i] = 1;
        found = true;
        break;
      }
    }
    if (!found) return false;
  }
  return true;
}

bool SameObligation(const Obligation &a, const Obligation &b) {
  return a.id == b.id && SameMultiset(a.assignments, b.assignments);
}

bool SameObligations(const std::vector<Obligation> &expected, const std::vector<Obligation> &got) {
  if (expected.size() != got.size()) return false;
  std::vector<char> used(got.size(), 0);
  for (const Obligation &e : expected) {
    bool found = false;
    for (size_t i = 0; i < got.size(); i++) {
      if (!used[i] && SameObligation(e, got[i])) {
        used[i] = 1;
        found = true;
        break;
      }
    }
    if (!found) return false;
  }
  return true;
}

Decision DecisionOf(const std::string &text) {
  if (text == "Permit") return Decision::Permit;
  if (text == "Deny") return Decision::Deny;
  if (text == "NotApplicable") return Decision::NotApplicable;
  return Decision::Indeterminate;
}

std::string ObligationText(const std::vector<Obligation> &list) {
  std::ostringstream os;
  for (const Obligation &o : list) {
    os << o.id << "[";
    for (const Assignment &a : o.assignments) {
      os << a.attribute_id << "=" << a.value << " ";
    }
    os << "] ";
  }
  return os.str();
}

fs::path CorpusDir() {
#ifdef IYA_PEP_CORPUS_DIR
  return fs::path(IYA_PEP_CORPUS_DIR);
#else
  return fs::path("src/test/resources/corpus");
#endif
}

void the_manifest_is_the_pinned_corpus() {
  J manifest = Parse(ReadFile(CorpusDir() / "MANIFEST.json"));
  const J *version = Field(manifest, "version");
  CHECK(version && version->type == JType::Int && version->i == 1);
  CHECK_EQ(JString(manifest, "sha256"),
           std::string("d28672aefda0f4c4d6135afce21ac32030b66f4502043d5ebc6f17351d31cc91"));
}

void every_case_file_is_present() {
  J manifest = Parse(ReadFile(CorpusDir() / "MANIFEST.json"));
  const J *cases = Field(manifest, "cases");
  const J *oasis = cases ? Field(*cases, "oasis") : nullptr;
  CHECK(oasis && oasis->type == JType::Int);
  size_t count = 0;
  for (const auto &entry : fs::directory_iterator(CorpusDir() / "oasis")) {
    if (entry.path().extension() == ".json") count++;
  }
  if (oasis) CHECK_EQ(count, static_cast<size_t>(oasis->i));
}

void every_oasis_case_gets_the_reference_answer() {
  J manifest = Parse(ReadFile(CorpusDir() / "MANIFEST.json"));
  int64_t now = Instant(JString(manifest, "now"));
  std::vector<fs::path> files;
  for (const auto &entry : fs::directory_iterator(CorpusDir() / "oasis")) {
    if (entry.path().extension() == ".json") files.push_back(entry.path());
  }
  std::sort(files.begin(), files.end());
  std::vector<std::string> mismatches;
  for (const fs::path &path : files) {
    J cs;
    try {
      cs = Parse(ReadFile(path));
    } catch (const std::exception &ex) {
      mismatches.push_back(path.filename().string() + ": " + ex.what());
      continue;
    }
    std::string name = JString(cs, "name");
    CompileError error;
    Policies policies = Policies::Compile(CasePolicies(cs), &error);
    if (!policies.compiled()) {
      mismatches.push_back(name + ": does not compile: " + error.Display());
      continue;
    }
    Response response = policies.Evaluate(CaseRequest(cs), now, NoResolver{});
    const J *expected = Field(cs, "expected");
    if (!expected) {
      mismatches.push_back(name + ": no expected");
      continue;
    }
    Decision want = DecisionOf(JString(*expected, "decision"));
    if (response.decision != want) {
      mismatches.push_back(name + ": decision " + DecisionName(want) + ", got " + DecisionName(response.decision) +
                           " status " + response.status_code);
    }
    for (const char *key : {"obligations", "advice"}) {
      auto want_list = CaseObligations(*expected, key);
      const auto &got = key[0] == 'o' ? response.obligations : response.advice;
      if (!SameObligations(want_list, got)) {
        mismatches.push_back(name + ": " + key + " want " + ObligationText(want_list) + " got " + ObligationText(got));
      }
    }
  }
  if (!mismatches.empty()) {
    std::ostringstream os;
    os << mismatches.size() << " of " << files.size() << " cases differ\n";
    size_t shown = std::min<size_t>(mismatches.size(), 40);
    for (size_t i = 0; i < shown; i++) os << mismatches[i] << "\n";
    Fail(__FILE__, __LINE__, os.str());
  } else {
    std::cout << files.size() << " of " << files.size() << " corpus cases pass\n";
  }
}

struct Named {
  const char *name;
  void (*fn)();
};

const Named kTests[] = {
    {"canonical_forms", canonical_forms},
    {"rejects_bad_lexical_forms", rejects_bad_lexical_forms},
    {"equality_rules", equality_rules},
    {"calendar_round_trip_and_month_clamp", calendar_round_trip_and_month_clamp},
    {"js_numbers", js_numbers},
    {"anchored_and_translated", anchored_and_translated},
    {"a_pathological_pattern_and_a_long_value_finish", a_pathological_pattern_and_a_long_value_finish},
    {"unicode_classes_and_refused_constructs", unicode_classes_and_refused_constructs},
    {"identifiers_resolve_with_their_versions", identifiers_resolve_with_their_versions},
    {"primitives_insist_on_one_value", primitives_insist_on_one_value},
    {"designators_cover_referenced_policies_conditions_variables_and_obligations",
     designators_cover_referenced_policies_conditions_variables_and_obligations},
    {"a_compile_error_names_its_policy", a_compile_error_names_its_policy},
    {"a_missing_must_be_present_attribute_is_missing_attribute",
     a_missing_must_be_present_attribute_is_missing_attribute},
    {"the_target_index_skips_only_what_cannot_match", the_target_index_skips_only_what_cannot_match},
    {"garbage_does_not_panic", garbage_does_not_panic},
    {"the_manifest_is_the_pinned_corpus", the_manifest_is_the_pinned_corpus},
    {"every_case_file_is_present", every_case_file_is_present},
    {"every_oasis_case_gets_the_reference_answer", every_oasis_case_gets_the_reference_answer},
};

}  // namespace

int main(int argc, char **argv) {
  std::string only = argc > 1 ? argv[1] : "";
  int ran = 0;
  for (const Named &test : kTests) {
    if (!only.empty() && only != test.name) continue;
    g_name = test.name;
    g_fails = 0;
    int before = g_fails;
    test.fn();
    ran++;
    if (g_fails != before) {
      std::cerr << g_name << " failed\n";
      return 1;
    }
    if (!only.empty()) {
      std::cout << g_name << " ok\n";
    }
  }
  if (ran == 0) {
    std::cerr << "no such test " << only << "\n";
    return 2;
  }
  if (only.empty()) std::cout << ran << " engine tests ok\n";
  return 0;
}
