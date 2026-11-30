// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "xacml.hpp"

#include <cmath>

namespace iya::pep::engine {
namespace {

const char *PREFIX = "urn:oasis:names:tc:xacml:";

const Type FAMILY[] = {
    Type::String, Type::Boolean, Type::Integer, Type::Double, Type::Time, Type::Date, Type::DateTime,
    Type::DayTimeDuration, Type::YearMonthDuration, Type::AnyUri, Type::HexBinary, Type::Base64Binary,
    Type::Rfc822Name, Type::X500Name, Type::DnsName, Type::IpAddress};

R<Value> Single(const Bag &bag) {
  if (bag.values.size() != 1) {
    return R<Value>::Failure(Indet::Processing("a single-value argument was given a bag of zero or several"));
  }
  return R<Value>::Success(bag.values[0]);
}

R<bool> AsBoolean(const Bag &bag) {
  if (bag.ty == Type::Boolean && bag.values.size() == 1 && bag.values[0].kind == VKind::Boolean) {
    return R<bool>::Success(bag.values[0].b);
  }
  return R<bool>::Failure(Indet::Processing("expected exactly one boolean"));
}

R<bool> Arity(const std::vector<Bag> &args, size_t n) {
  if (args.size() == n) return R<bool>::Success(true);
  return R<bool>::Failure(Indet::Processing("a function was given the wrong number of arguments"));
}

R<__int128> IntegerOf(const Value &v) {
  if (v.kind != VKind::Integer) return R<__int128>::Failure(Indet::Processing("expected an integer"));
  return R<__int128>::Success(v.i);
}

R<double> DoubleOf(const Value &v) {
  if (v.kind != VKind::Double) return R<double>::Failure(Indet::Processing("expected a double"));
  return R<double>::Success(v.d);
}

R<std::string> TextOf(const Value &v) {
  if (const std::string *t = v.Text()) return R<std::string>::Success(*t);
  return R<std::string>::Failure(Indet::Processing("expected a string"));
}

Indet Overflow() { return Indet::Processing("integer arithmetic overflowed 128 bits"); }

bool Contains(const std::vector<Value> &values, const Value &candidate) {
  for (const Value &v : values) {
    if (ValuesEqual(v, candidate)) return true;
  }
  return false;
}

bool Subset(const std::vector<Value> &left, const std::vector<Value> &right) {
  for (const Value &v : left) {
    if (!Contains(right, v)) return false;
  }
  return true;
}

Bag StringBag(std::string s) {
  Value v;
  v.kind = VKind::String;
  v.s = std::move(s);
  return Bag::One(Type::String, std::move(v));
}

Value IntValue(__int128 i) {
  Value v;
  v.kind = VKind::Integer;
  v.i = i;
  return v;
}

Value DoubleValue(double d) {
  Value v;
  v.kind = VKind::Double;
  v.d = d;
  return v;
}

bool CheckedAdd(__int128 a, __int128 b, __int128 &out) { return !__builtin_add_overflow(a, b, &out); }
bool CheckedSub(__int128 a, __int128 b, __int128 &out) { return !__builtin_sub_overflow(a, b, &out); }
bool CheckedMul(__int128 a, __int128 b, __int128 &out) { return !__builtin_mul_overflow(a, b, &out); }

__int128 IntMin() { return static_cast<__int128>(static_cast<unsigned __int128>(1) << 127); }

bool CheckedDiv(__int128 a, __int128 b, __int128 &out) {
  if (b == 0 || (a == IntMin() && b == -1)) return false;
  out = a / b;
  return true;
}

bool CheckedRem(__int128 a, __int128 b, __int128 &out) {
  if (b == 0 || (a == IntMin() && b == -1)) return false;
  out = a % b;
  return true;
}

bool CheckedAbs(__int128 a, __int128 &out) {
  if (a == IntMin()) return false;
  out = a < 0 ? -a : a;
  return true;
}

std::vector<uint16_t> Utf16(const std::string &s) {
  std::vector<uint16_t> out;
  for (size_t i = 0; i < s.size();) {
    unsigned char c = static_cast<unsigned char>(s[i]);
    uint32_t cp = c;
    if (c < 0x80) i++;
    else if ((c & 0xE0) == 0xC0 && i + 1 < s.size()) {
      cp = ((c & 0x1F) << 6) | (static_cast<unsigned char>(s[i + 1]) & 0x3F);
      i += 2;
    } else if ((c & 0xF0) == 0xE0 && i + 2 < s.size()) {
      cp = ((c & 0x0F) << 12) | ((static_cast<unsigned char>(s[i + 1]) & 0x3F) << 6) |
           (static_cast<unsigned char>(s[i + 2]) & 0x3F);
      i += 3;
    } else if ((c & 0xF8) == 0xF0 && i + 3 < s.size()) {
      cp = ((c & 0x07) << 18) | ((static_cast<unsigned char>(s[i + 1]) & 0x3F) << 12) |
           ((static_cast<unsigned char>(s[i + 2]) & 0x3F) << 6) |
           (static_cast<unsigned char>(s[i + 3]) & 0x3F);
      i += 4;
    } else {
      i++;
    }
    if (cp <= 0xFFFF) out.push_back(static_cast<uint16_t>(cp));
    else {
      cp -= 0x10000;
      out.push_back(static_cast<uint16_t>(0xD800 + (cp >> 10)));
      out.push_back(static_cast<uint16_t>(0xDC00 + (cp & 0x3FF)));
    }
  }
  return out;
}

std::string FromUtf16(const std::vector<uint16_t> &units, size_t from, size_t to) {
  std::string out;
  for (size_t i = from; i < to; i++) {
    uint16_t u = units[i];
    uint32_t cp = u;
    if (u >= 0xD800 && u <= 0xDBFF && i + 1 < to) {
      uint16_t v = units[i + 1];
      if (v >= 0xDC00 && v <= 0xDFFF) {
        cp = 0x10000 + ((static_cast<uint32_t>(u - 0xD800) << 10) | (v - 0xDC00));
        i++;
      }
    }
    if (cp <= 0x7F) out.push_back(static_cast<char>(cp));
    else if (cp <= 0x7FF) {
      out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
      out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
      out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
  }
  return out;
}

R<std::string> Substring(const std::string &subject, __int128 from, __int128 to) {
  auto units = Utf16(subject);
  __int128 len = static_cast<__int128>(units.size());
  __int128 end = to == -1 ? len : to;
  if (from < 0 || from > len || end > len || (to != -1 && to < from)) {
    return R<std::string>::Failure(Indet::Processing("substring indices out of range"));
  }
  if (end < from) end = from;
  return R<std::string>::Success(FromUtf16(units, static_cast<size_t>(from), static_cast<size_t>(end)));
}

std::optional<Type> FamilyType(const std::string &name) {
  for (Type ty : FAMILY) {
    if (name == TypeName(ty)) return ty;
  }
  return std::nullopt;
}

struct Named {
  bool found = false;
  Func func;
  const char *version = "1.0";
};

Named Fixed(const std::string &name) {
  Named n;
  auto set = [&](FuncKind kind, const char *version) {
    n.found = true;
    n.func.kind = kind;
    n.version = version;
  };
  if (name == "and") set(FuncKind::And, "1.0");
  else if (name == "or") set(FuncKind::Or, "1.0");
  else if (name == "not") set(FuncKind::Not, "1.0");
  else if (name == "n-of") set(FuncKind::NOf, "1.0");
  else if (name == "integer-add") {
    set(FuncKind::IntegerArith, "1.0");
    n.func.arith = Arith::Add;
  } else if (name == "integer-subtract") {
    set(FuncKind::IntegerArith, "1.0");
    n.func.arith = Arith::Subtract;
  } else if (name == "integer-multiply") {
    set(FuncKind::IntegerArith, "1.0");
    n.func.arith = Arith::Multiply;
  } else if (name == "integer-abs") set(FuncKind::IntegerAbs, "1.0");
  else if (name == "integer-divide") set(FuncKind::IntegerDivide, "1.0");
  else if (name == "integer-mod") set(FuncKind::IntegerMod, "1.0");
  else if (name == "double-add") {
    set(FuncKind::DoubleArith, "1.0");
    n.func.arith = Arith::Add;
  } else if (name == "double-subtract") {
    set(FuncKind::DoubleArith, "1.0");
    n.func.arith = Arith::Subtract;
  } else if (name == "double-multiply") {
    set(FuncKind::DoubleArith, "1.0");
    n.func.arith = Arith::Multiply;
  } else if (name == "double-abs") set(FuncKind::DoubleAbs, "1.0");
  else if (name == "double-divide") set(FuncKind::DoubleDivide, "1.0");
  else if (name == "round") set(FuncKind::Round, "1.0");
  else if (name == "floor") set(FuncKind::Floor, "1.0");
  else if (name == "double-to-integer") set(FuncKind::DoubleToInteger, "1.0");
  else if (name == "integer-to-double") set(FuncKind::IntegerToDouble, "1.0");
  else if (name == "string-contains" || name == "anyURI-contains") {
    set(FuncKind::Text, "3.0");
    n.func.text = TextTest::Contains;
  } else if (name == "string-starts-with" || name == "anyURI-starts-with") {
    set(FuncKind::Text, "3.0");
    n.func.text = TextTest::StartsWith;
  } else if (name == "string-ends-with" || name == "anyURI-ends-with") {
    set(FuncKind::Text, "3.0");
    n.func.text = TextTest::EndsWith;
  } else if (name == "string-substring" || name == "anyURI-substring") set(FuncKind::Substring, "3.0");
  else if (name == "string-normalize-space") set(FuncKind::NormalizeSpace, "1.0");
  else if (name == "string-normalize-to-lower-case") set(FuncKind::NormalizeToLowerCase, "1.0");
  else if (name == "string-concatenate") set(FuncKind::Concatenate, "3.0");
  else if (name == "dateTime-add-dayTimeDuration" || name == "dateTime-add-yearMonthDuration") {
    set(FuncKind::TemporalArith, "3.0");
    n.func.ty = Type::DateTime;
    n.func.sign = 1;
  } else if (name == "dateTime-subtract-dayTimeDuration" || name == "dateTime-subtract-yearMonthDuration") {
    set(FuncKind::TemporalArith, "3.0");
    n.func.ty = Type::DateTime;
    n.func.sign = -1;
  } else if (name == "date-add-yearMonthDuration") {
    set(FuncKind::TemporalArith, "3.0");
    n.func.ty = Type::Date;
    n.func.sign = 1;
  } else if (name == "date-subtract-yearMonthDuration") {
    set(FuncKind::TemporalArith, "3.0");
    n.func.ty = Type::Date;
    n.func.sign = -1;
  } else if (name == "rfc822Name-match") set(FuncKind::Rfc822NameMatch, "1.0");
  else if (name == "x500Name-match") set(FuncKind::X500NameMatch, "1.0");
  else if (name == "any-of") {
    set(FuncKind::HigherOrder, "3.0");
    n.func.higher = HigherOrder::AnyOf;
  } else if (name == "all-of") {
    set(FuncKind::HigherOrder, "3.0");
    n.func.higher = HigherOrder::AllOf;
  } else if (name == "any-of-any") {
    set(FuncKind::HigherOrder, "3.0");
    n.func.higher = HigherOrder::AnyOfAny;
  } else if (name == "all-of-all") {
    set(FuncKind::HigherOrder, "1.0");
    n.func.higher = HigherOrder::AllOfAll;
  } else if (name == "all-of-any") {
    set(FuncKind::HigherOrder, "1.0");
    n.func.higher = HigherOrder::AllOfAny;
  } else if (name == "any-of-all") {
    set(FuncKind::HigherOrder, "1.0");
    n.func.higher = HigherOrder::AnyOfAll;
  } else if (name == "map") set(FuncKind::Map, "3.0");
  else if (name == "xpath-node-count") set(FuncKind::XPathNodeCount, "3.0");
  return n;
}

R<bool> ApplyPair(const Func &func, Type left_ty, const Value &left, Type right_ty, const Value &right) {
  if (func.IsLazy()) return R<bool>::Failure(Indet::Processing("a lazy function cannot be applied to values"));
  std::vector<Bag> args{Bag::One(left_ty, left), Bag::One(right_ty, right)};
  R<Bag> got = Call(func, args);
  if (!got.ok) return R<bool>::Failure(got.error);
  return AsBoolean(got.value);
}

R<bool> Quantify(HigherOrder kind, const Func &func, const Bag &a, const Bag &b) {
  auto pair = [&](const Value &x, const Value &y) { return ApplyPair(func, a.ty, x, b.ty, y); };
  if (kind == HigherOrder::AnyOf || kind == HigherOrder::AllOf) {
    bool value_first = a.len() == 1 && b.len() != 1;
    const Bag &single = value_first ? a : b;
    const Bag &many = value_first ? b : a;
    if (single.values.empty()) {
      return R<bool>::Failure(Indet::Processing("any-of and all-of need one value against a bag"));
    }
    const Value &one = single.values[0];
    bool any = false;
    bool all = true;
    for (const Value &candidate : many.values) {
      R<bool> result = value_first ? ApplyPair(func, single.ty, one, many.ty, candidate)
                                   : ApplyPair(func, many.ty, candidate, single.ty, one);
      if (!result.ok) return result;
      any = any || result.value;
      all = all && result.value;
    }
    return R<bool>::Success(kind == HigherOrder::AnyOf ? any : all);
  }
  auto any_of = [](const std::vector<Value> &items, const std::function<R<bool>(const Value &)> &test) -> R<bool> {
    for (const Value &item : items) {
      R<bool> got = test(item);
      if (!got.ok) return got;
      if (got.value) return R<bool>::Success(true);
    }
    return R<bool>::Success(false);
  };
  auto all_of = [](const std::vector<Value> &items, const std::function<R<bool>(const Value &)> &test) -> R<bool> {
    for (const Value &item : items) {
      R<bool> got = test(item);
      if (!got.ok) return got;
      if (!got.value) return R<bool>::Success(false);
    }
    return R<bool>::Success(true);
  };
  if (kind == HigherOrder::AnyOfAny) {
    return any_of(a.values, [&](const Value &x) { return any_of(b.values, [&](const Value &y) { return pair(x, y); }); });
  }
  if (kind == HigherOrder::AllOfAll) {
    return all_of(a.values, [&](const Value &x) { return all_of(b.values, [&](const Value &y) { return pair(x, y); }); });
  }
  if (kind == HigherOrder::AllOfAny) {
    return all_of(a.values, [&](const Value &x) { return any_of(b.values, [&](const Value &y) { return pair(x, y); }); });
  }
  return all_of(b.values, [&](const Value &y) { return any_of(a.values, [&](const Value &x) { return pair(x, y); }); });
}

}  // namespace

bool Func::IsLazy() const {
  return kind == FuncKind::And || kind == FuncKind::Or || kind == FuncKind::NOf ||
         kind == FuncKind::HigherOrder || kind == FuncKind::Map;
}

std::optional<Type> Func::Returns() const {
  switch (kind) {
    case FuncKind::Equal:
    case FuncKind::Compare:
    case FuncKind::IsIn:
    case FuncKind::AtLeastOneMemberOf:
    case FuncKind::Subset:
    case FuncKind::SetEquals:
    case FuncKind::And:
    case FuncKind::Or:
    case FuncKind::Not:
    case FuncKind::NOf:
    case FuncKind::Text:
    case FuncKind::RegexpMatch:
    case FuncKind::Rfc822NameMatch:
    case FuncKind::X500NameMatch:
    case FuncKind::HigherOrder:
      return Type::Boolean;
    case FuncKind::MakeBag:
    case FuncKind::OneAndOnly:
    case FuncKind::Intersection:
    case FuncKind::Union:
    case FuncKind::FromString:
    case FuncKind::TemporalArith:
      return ty;
    case FuncKind::BagSize:
    case FuncKind::IntegerArith:
    case FuncKind::IntegerAbs:
    case FuncKind::IntegerDivide:
    case FuncKind::IntegerMod:
    case FuncKind::DoubleToInteger:
    case FuncKind::XPathNodeCount:
      return Type::Integer;
    case FuncKind::DoubleArith:
    case FuncKind::DoubleAbs:
    case FuncKind::DoubleDivide:
    case FuncKind::Round:
    case FuncKind::Floor:
    case FuncKind::IntegerToDouble:
      return Type::Double;
    case FuncKind::Substring:
    case FuncKind::NormalizeSpace:
    case FuncKind::NormalizeToLowerCase:
    case FuncKind::Concatenate:
    case FuncKind::StringFrom:
      return Type::String;
    case FuncKind::Map:
      return std::nullopt;
  }
  return std::nullopt;
}

std::optional<Func> LookupFunction(const std::string &uri) {
  if (uri.compare(0, std::char_traits<char>::length(PREFIX), PREFIX) != 0) return std::nullopt;
  std::string rest = uri.substr(std::char_traits<char>::length(PREFIX));
  auto mark = rest.find(":function:");
  if (mark == std::string::npos) return std::nullopt;
  std::string version = rest.substr(0, mark);
  std::string name = rest.substr(mark + std::char_traits<char>::length(":function:"));
  Named fixed = Fixed(name);
  if (fixed.found) {
    if (version != fixed.version) return std::nullopt;
    return fixed.func;
  }
  const std::string from = "string-from-";
  if (name.compare(0, from.size(), from) == 0) {
    auto ty = FamilyType(name.substr(from.size()));
    if (!ty) return std::nullopt;
    if (version != "3.0") return std::nullopt;
    Func func;
    func.kind = FuncKind::StringFrom;
    func.ty = *ty;
    return func;
  }
  for (Type ty : FAMILY) {
    std::string prefix = std::string(TypeName(ty)) + "-";
    if (name.compare(0, prefix.size(), prefix) != 0) continue;
    std::string suffix = name.substr(prefix.size());
    const char *family_version =
        (ty == Type::DayTimeDuration || ty == Type::YearMonthDuration) ? "3.0" : "1.0";
    Func func;
    func.ty = ty;
    if (suffix == "from-string") {
      if (version != "3.0") return std::nullopt;
      func.kind = FuncKind::FromString;
      return func;
    }
    if (suffix == "regexp-match") {
      if (ty == Type::String) {
        if (version != "1.0") return std::nullopt;
        func.kind = FuncKind::RegexpMatch;
        return func;
      }
      if (ty == Type::AnyUri || ty == Type::Rfc822Name || ty == Type::X500Name || ty == Type::DnsName ||
          ty == Type::IpAddress) {
        if (version != "2.0") return std::nullopt;
        func.kind = FuncKind::RegexpMatch;
        return func;
      }
      return std::nullopt;
    }
    const char *wanted = family_version;
    if (suffix == "equal") func.kind = FuncKind::Equal;
    else if (suffix == "greater-than" && TypeOrdered(ty)) {
      func.kind = FuncKind::Compare;
      func.cmp = Cmp::Gt;
    } else if (suffix == "greater-than-or-equal" && TypeOrdered(ty)) {
      func.kind = FuncKind::Compare;
      func.cmp = Cmp::Ge;
    } else if (suffix == "less-than" && TypeOrdered(ty)) {
      func.kind = FuncKind::Compare;
      func.cmp = Cmp::Lt;
    } else if (suffix == "less-than-or-equal" && TypeOrdered(ty)) {
      func.kind = FuncKind::Compare;
      func.cmp = Cmp::Le;
    } else if (suffix == "bag") func.kind = FuncKind::MakeBag;
    else if (suffix == "bag-size") func.kind = FuncKind::BagSize;
    else if (suffix == "one-and-only") func.kind = FuncKind::OneAndOnly;
    else if (suffix == "is-in") func.kind = FuncKind::IsIn;
    else if (suffix == "intersection") func.kind = FuncKind::Intersection;
    else if (suffix == "union") func.kind = FuncKind::Union;
    else if (suffix == "at-least-one-member-of") func.kind = FuncKind::AtLeastOneMemberOf;
    else if (suffix == "subset") func.kind = FuncKind::Subset;
    else if (suffix == "set-equals") func.kind = FuncKind::SetEquals;
    else continue;
    if (version != wanted) return std::nullopt;
    return func;
  }
  return std::nullopt;
}

R<Bag> Call(const Func &func, const std::vector<Bag> &args) {
  switch (func.kind) {
    case FuncKind::Equal: {
      if (!Arity(args, 2).ok) return R<Bag>::Failure(Arity(args, 2).error);
      auto a = Single(args[0]);
      auto b = Single(args[1]);
      if (!a.ok) return R<Bag>::Failure(a.error);
      if (!b.ok) return R<Bag>::Failure(b.error);
      return R<Bag>::Success(Bag::Boolean(ValuesEqual(a.value, b.value)));
    }
    case FuncKind::Compare: {
      if (!Arity(args, 2).ok) return R<Bag>::Failure(Arity(args, 2).error);
      auto a = Single(args[0]);
      auto b = Single(args[1]);
      if (!a.ok) return R<Bag>::Failure(a.error);
      if (!b.ok) return R<Bag>::Failure(b.error);
      auto order = CompareValues(a.value, b.value);
      if (!order) return R<Bag>::Failure(Indet::Processing("the two values are not comparable"));
      bool result = false;
      if (func.cmp == Cmp::Gt) result = *order > 0;
      else if (func.cmp == Cmp::Ge) result = *order >= 0;
      else if (func.cmp == Cmp::Lt) result = *order < 0;
      else result = *order <= 0;
      return R<Bag>::Success(Bag::Boolean(result));
    }
    case FuncKind::MakeBag: {
      std::vector<Value> values;
      for (const Bag &arg : args) {
        auto one = Single(arg);
        if (!one.ok) return R<Bag>::Failure(one.error);
        values.push_back(one.value);
      }
      return R<Bag>::Success(Bag::From(func.ty, std::move(values)));
    }
    case FuncKind::BagSize: {
      if (!Arity(args, 1).ok) return R<Bag>::Failure(Arity(args, 1).error);
      return R<Bag>::Success(Bag::One(Type::Integer, IntValue(static_cast<__int128>(args[0].len()))));
    }
    case FuncKind::OneAndOnly: {
      if (!Arity(args, 1).ok) return R<Bag>::Failure(Arity(args, 1).error);
      if (args[0].len() == 0) return R<Bag>::Failure(Indet::Missing("one-and-only was given an empty bag"));
      auto one = Single(args[0]);
      if (!one.ok) return R<Bag>::Failure(one.error);
      return R<Bag>::Success(Bag::One(func.ty, one.value));
    }
    case FuncKind::IsIn: {
      if (!Arity(args, 2).ok) return R<Bag>::Failure(Arity(args, 2).error);
      auto candidate = Single(args[0]);
      if (!candidate.ok) return R<Bag>::Failure(candidate.error);
      return R<Bag>::Success(Bag::Boolean(Contains(args[1].values, candidate.value)));
    }
    case FuncKind::Intersection: {
      if (!Arity(args, 2).ok) return R<Bag>::Failure(Arity(args, 2).error);
      std::vector<Value> out;
      for (const Value &v : args[0].values) {
        if (Contains(args[1].values, v) && !Contains(out, v)) out.push_back(v);
      }
      return R<Bag>::Success(Bag::From(func.ty, std::move(out)));
    }
    case FuncKind::Union: {
      if (!Arity(args, 2).ok) return R<Bag>::Failure(Arity(args, 2).error);
      std::vector<Value> out;
      for (const Bag &arg : args) {
        for (const Value &v : arg.values) {
          if (!Contains(out, v)) out.push_back(v);
        }
      }
      return R<Bag>::Success(Bag::From(func.ty, std::move(out)));
    }
    case FuncKind::AtLeastOneMemberOf: {
      if (!Arity(args, 2).ok) return R<Bag>::Failure(Arity(args, 2).error);
      bool any = false;
      for (const Value &v : args[0].values) {
        if (Contains(args[1].values, v)) any = true;
      }
      return R<Bag>::Success(Bag::Boolean(any));
    }
    case FuncKind::Subset: {
      if (!Arity(args, 2).ok) return R<Bag>::Failure(Arity(args, 2).error);
      return R<Bag>::Success(Bag::Boolean(Subset(args[0].values, args[1].values)));
    }
    case FuncKind::SetEquals: {
      if (!Arity(args, 2).ok) return R<Bag>::Failure(Arity(args, 2).error);
      return R<Bag>::Success(Bag::Boolean(Subset(args[0].values, args[1].values) && Subset(args[1].values, args[0].values)));
    }
    case FuncKind::Not: {
      if (!Arity(args, 1).ok) return R<Bag>::Failure(Arity(args, 1).error);
      auto one = Single(args[0]);
      if (!one.ok) return R<Bag>::Failure(one.error);
      if (one.value.kind != VKind::Boolean) return R<Bag>::Failure(Indet::Processing("not expects a boolean"));
      return R<Bag>::Success(Bag::Boolean(!one.value.b));
    }
    case FuncKind::IntegerArith: {
      if (!Arity(args, 2).ok) return R<Bag>::Failure(Arity(args, 2).error);
      auto a = Single(args[0]);
      auto b = Single(args[1]);
      if (!a.ok) return R<Bag>::Failure(a.error);
      if (!b.ok) return R<Bag>::Failure(b.error);
      auto ia = IntegerOf(a.value);
      auto ib = IntegerOf(b.value);
      if (!ia.ok) return R<Bag>::Failure(ia.error);
      if (!ib.ok) return R<Bag>::Failure(ib.error);
      __int128 result = 0;
      bool ok = false;
      if (func.arith == Arith::Add) ok = CheckedAdd(ia.value, ib.value, result);
      else if (func.arith == Arith::Subtract) ok = CheckedSub(ia.value, ib.value, result);
      else ok = CheckedMul(ia.value, ib.value, result);
      if (!ok) return R<Bag>::Failure(Overflow());
      return R<Bag>::Success(Bag::One(Type::Integer, IntValue(result)));
    }
    case FuncKind::IntegerAbs: {
      if (!Arity(args, 1).ok) return R<Bag>::Failure(Arity(args, 1).error);
      auto a = Single(args[0]);
      if (!a.ok) return R<Bag>::Failure(a.error);
      auto ia = IntegerOf(a.value);
      if (!ia.ok) return R<Bag>::Failure(ia.error);
      __int128 result = 0;
      if (!CheckedAbs(ia.value, result)) return R<Bag>::Failure(Overflow());
      return R<Bag>::Success(Bag::One(Type::Integer, IntValue(result)));
    }
    case FuncKind::IntegerDivide:
    case FuncKind::IntegerMod: {
      if (!Arity(args, 2).ok) return R<Bag>::Failure(Arity(args, 2).error);
      auto a = Single(args[0]);
      auto b = Single(args[1]);
      if (!a.ok) return R<Bag>::Failure(a.error);
      if (!b.ok) return R<Bag>::Failure(b.error);
      auto ia = IntegerOf(a.value);
      auto ib = IntegerOf(b.value);
      if (!ia.ok) return R<Bag>::Failure(ia.error);
      if (!ib.ok) return R<Bag>::Failure(ib.error);
      if (ib.value == 0) return R<Bag>::Failure(Indet::Processing("division by zero"));
      __int128 result = 0;
      bool ok = func.kind == FuncKind::IntegerDivide ? CheckedDiv(ia.value, ib.value, result)
                                                    : CheckedRem(ia.value, ib.value, result);
      if (!ok) return R<Bag>::Failure(Overflow());
      return R<Bag>::Success(Bag::One(Type::Integer, IntValue(result)));
    }
    case FuncKind::DoubleArith: {
      if (!Arity(args, 2).ok) return R<Bag>::Failure(Arity(args, 2).error);
      auto a = Single(args[0]);
      auto b = Single(args[1]);
      if (!a.ok) return R<Bag>::Failure(a.error);
      if (!b.ok) return R<Bag>::Failure(b.error);
      auto da = DoubleOf(a.value);
      auto db = DoubleOf(b.value);
      if (!da.ok) return R<Bag>::Failure(da.error);
      if (!db.ok) return R<Bag>::Failure(db.error);
      double result = da.value;
      if (func.arith == Arith::Add) result = da.value + db.value;
      else if (func.arith == Arith::Subtract) result = da.value - db.value;
      else result = da.value * db.value;
      return R<Bag>::Success(Bag::One(Type::Double, DoubleValue(result)));
    }
    case FuncKind::DoubleAbs:
    case FuncKind::Round:
    case FuncKind::Floor: {
      if (!Arity(args, 1).ok) return R<Bag>::Failure(Arity(args, 1).error);
      auto a = Single(args[0]);
      if (!a.ok) return R<Bag>::Failure(a.error);
      auto da = DoubleOf(a.value);
      if (!da.ok) return R<Bag>::Failure(da.error);
      double result = da.value;
      if (func.kind == FuncKind::DoubleAbs) result = std::fabs(da.value);
      else if (func.kind == FuncKind::Floor) result = std::floor(da.value);
      else if (!std::isfinite(da.value)) result = da.value;
      else {
        double floor = std::floor(da.value);
        double difference = da.value - floor;
        if (difference > 0.5 || (difference == 0.5 && std::fmod(floor, 2.0) != 0.0)) result = floor + 1.0;
        else result = floor;
      }
      return R<Bag>::Success(Bag::One(Type::Double, DoubleValue(result)));
    }
    case FuncKind::DoubleDivide: {
      if (!Arity(args, 2).ok) return R<Bag>::Failure(Arity(args, 2).error);
      auto a = Single(args[0]);
      auto b = Single(args[1]);
      if (!a.ok) return R<Bag>::Failure(a.error);
      if (!b.ok) return R<Bag>::Failure(b.error);
      auto da = DoubleOf(a.value);
      auto db = DoubleOf(b.value);
      if (!da.ok) return R<Bag>::Failure(da.error);
      if (!db.ok) return R<Bag>::Failure(db.error);
      if (db.value == 0.0) return R<Bag>::Failure(Indet::Processing("division by zero"));
      return R<Bag>::Success(Bag::One(Type::Double, DoubleValue(da.value / db.value)));
    }
    case FuncKind::DoubleToInteger: {
      if (!Arity(args, 1).ok) return R<Bag>::Failure(Arity(args, 1).error);
      auto a = Single(args[0]);
      if (!a.ok) return R<Bag>::Failure(a.error);
      auto da = DoubleOf(a.value);
      if (!da.ok) return R<Bag>::Failure(da.error);
      double t = std::trunc(da.value);
      if (!std::isfinite(t) || std::fabs(t) >= 1.7e38) {
        return R<Bag>::Failure(Indet::Processing("double-to-integer cannot convert this value"));
      }
      return R<Bag>::Success(Bag::One(Type::Integer, IntValue(static_cast<__int128>(t))));
    }
    case FuncKind::IntegerToDouble: {
      if (!Arity(args, 1).ok) return R<Bag>::Failure(Arity(args, 1).error);
      auto a = Single(args[0]);
      if (!a.ok) return R<Bag>::Failure(a.error);
      auto ia = IntegerOf(a.value);
      if (!ia.ok) return R<Bag>::Failure(ia.error);
      return R<Bag>::Success(Bag::One(Type::Double, DoubleValue(static_cast<double>(ia.value))));
    }
    case FuncKind::Text: {
      if (!Arity(args, 2).ok) return R<Bag>::Failure(Arity(args, 2).error);
      auto needle = Single(args[0]);
      auto hay = Single(args[1]);
      if (!needle.ok) return R<Bag>::Failure(needle.error);
      if (!hay.ok) return R<Bag>::Failure(hay.error);
      auto n = TextOf(needle.value);
      auto h = TextOf(hay.value);
      if (!n.ok) return R<Bag>::Failure(n.error);
      if (!h.ok) return R<Bag>::Failure(h.error);
      bool result = false;
      if (func.text == TextTest::Contains) result = h.value.find(n.value) != std::string::npos;
      else if (func.text == TextTest::StartsWith) result = h.value.rfind(n.value, 0) == 0;
      else result = h.value.size() >= n.value.size() && h.value.compare(h.value.size() - n.value.size(), n.value.size(), n.value) == 0;
      return R<Bag>::Success(Bag::Boolean(result));
    }
    case FuncKind::Substring: {
      if (!Arity(args, 3).ok) return R<Bag>::Failure(Arity(args, 3).error);
      auto subject = Single(args[0]);
      auto from = Single(args[1]);
      auto to = Single(args[2]);
      if (!subject.ok) return R<Bag>::Failure(subject.error);
      if (!from.ok) return R<Bag>::Failure(from.error);
      if (!to.ok) return R<Bag>::Failure(to.error);
      auto text = TextOf(subject.value);
      auto a = IntegerOf(from.value);
      auto b = IntegerOf(to.value);
      if (!text.ok) return R<Bag>::Failure(text.error);
      if (!a.ok) return R<Bag>::Failure(a.error);
      if (!b.ok) return R<Bag>::Failure(b.error);
      auto slice = Substring(text.value, a.value, b.value);
      if (!slice.ok) return R<Bag>::Failure(slice.error);
      return R<Bag>::Success(StringBag(slice.value));
    }
    case FuncKind::NormalizeSpace:
    case FuncKind::NormalizeToLowerCase: {
      if (!Arity(args, 1).ok) return R<Bag>::Failure(Arity(args, 1).error);
      auto one = Single(args[0]);
      if (!one.ok) return R<Bag>::Failure(one.error);
      auto text = TextOf(one.value);
      if (!text.ok) return R<Bag>::Failure(text.error);
      if (func.kind == FuncKind::NormalizeSpace) return R<Bag>::Success(StringBag(TrimText(text.value)));
      return R<Bag>::Success(StringBag(ToLowerText(text.value)));
    }
    case FuncKind::Concatenate: {
      std::string out;
      for (const Bag &arg : args) {
        auto one = Single(arg);
        if (!one.ok) return R<Bag>::Failure(one.error);
        auto text = TextOf(one.value);
        if (!text.ok) return R<Bag>::Failure(text.error);
        out += text.value;
      }
      return R<Bag>::Success(StringBag(std::move(out)));
    }
    case FuncKind::StringFrom: {
      if (!Arity(args, 1).ok) return R<Bag>::Failure(Arity(args, 1).error);
      auto one = Single(args[0]);
      if (!one.ok) return R<Bag>::Failure(one.error);
      auto written = WriteValue(func.ty, one.value);
      if (!written) return R<Bag>::Failure(Indet::Processing("the value is not of the type"));
      return R<Bag>::Success(StringBag(*written));
    }
    case FuncKind::FromString: {
      if (!Arity(args, 1).ok) return R<Bag>::Failure(Arity(args, 1).error);
      auto one = Single(args[0]);
      if (!one.ok) return R<Bag>::Failure(one.error);
      auto text = TextOf(one.value);
      if (!text.ok) return R<Bag>::Failure(text.error);
      auto parsed = ParseValue(func.ty, text.value);
      if (!parsed) return R<Bag>::Failure(Indet::Syntax("not a valid lexical form"));
      return R<Bag>::Success(Bag::One(func.ty, *parsed));
    }
    case FuncKind::TemporalArith: {
      if (!Arity(args, 2).ok) return R<Bag>::Failure(Arity(args, 2).error);
      auto a = Single(args[0]);
      auto b = Single(args[1]);
      if (!a.ok) return R<Bag>::Failure(a.error);
      if (!b.ok) return R<Bag>::Failure(b.error);
      if (a.value.kind != VKind::Temporal) return R<Bag>::Failure(Indet::Processing("expected a date or dateTime"));
      std::optional<Temporal> result;
      if (b.value.kind == VKind::YearMonth) {
        __int128 scaled = static_cast<__int128>(b.value.months) * func.sign;
        if (scaled > INT64_MAX || scaled < INT64_MIN) {
          return R<Bag>::Failure(Indet::Processing("the date is out of range"));
        }
        result = AddMonths(a.value.temporal, static_cast<int64_t>(scaled));
      } else if (b.value.kind == VKind::DayTime) {
        result = AddSeconds(a.value.temporal, static_cast<double>(func.sign) * b.value.d);
      } else {
        return R<Bag>::Failure(Indet::Processing("expected a duration"));
      }
      if (!result) return R<Bag>::Failure(Indet::Processing("the date is out of range"));
      Value v;
      v.kind = VKind::Temporal;
      v.temporal = *result;
      return R<Bag>::Success(Bag::One(func.ty, std::move(v)));
    }
    case FuncKind::RegexpMatch: {
      if (!Arity(args, 2).ok) return R<Bag>::Failure(Arity(args, 2).error);
      auto source = Single(args[0]);
      auto subject = Single(args[1]);
      if (!source.ok) return R<Bag>::Failure(source.error);
      if (!subject.ok) return R<Bag>::Failure(subject.error);
      auto pattern_text = TextOf(source.value);
      if (!pattern_text.ok) return R<Bag>::Failure(pattern_text.error);
      auto written = WriteValue(func.ty, subject.value);
      if (!written) return R<Bag>::Failure(Indet::Processing("the value is not of the type"));
      if (func.pattern.kind == PatternKind::Invalid) {
        return R<Bag>::Failure(Indet::Processing("the regular expression is refused or invalid"));
      }
      std::string translated;
      if (func.pattern.kind == PatternKind::Ready && func.pattern.ready) translated = *func.pattern.ready;
      else {
        auto compiled = CompileXsd(pattern_text.value);
        if (!compiled) return R<Bag>::Failure(Indet::Processing("the regular expression is refused or invalid"));
        translated = *compiled;
      }
      return R<Bag>::Success(Bag::Boolean(XsdMatch(translated, *written)));
    }
    case FuncKind::Rfc822NameMatch: {
      if (!Arity(args, 2).ok) return R<Bag>::Failure(Arity(args, 2).error);
      auto pattern = Single(args[0]);
      auto name = Single(args[1]);
      if (!pattern.ok) return R<Bag>::Failure(pattern.error);
      if (!name.ok) return R<Bag>::Failure(name.error);
      auto text = TextOf(pattern.value);
      if (!text.ok) return R<Bag>::Failure(text.error);
      if (name.value.kind != VKind::Rfc822) return R<Bag>::Failure(Indet::Processing("expected an rfc822Name"));
      const std::string &local = name.value.s;
      const std::string &domain = name.value.s2;
      bool matched = false;
      auto at = text.value.rfind('@');
      if (at != std::string::npos) {
        matched = text.value.substr(0, at) == local && ToLowerText(text.value.substr(at + 1)) == domain;
      } else if (!text.value.empty() && text.value[0] == '.') {
        std::string folded = ToLowerText(text.value);
        matched = domain.size() >= folded.size() && domain.compare(domain.size() - folded.size(), folded.size(), folded) == 0;
      } else {
        matched = domain == ToLowerText(text.value);
      }
      return R<Bag>::Success(Bag::Boolean(matched));
    }
    case FuncKind::X500NameMatch: {
      if (!Arity(args, 2).ok) return R<Bag>::Failure(Arity(args, 2).error);
      auto pattern = Single(args[0]);
      auto subject = Single(args[1]);
      if (!pattern.ok) return R<Bag>::Failure(pattern.error);
      if (!subject.ok) return R<Bag>::Failure(subject.error);
      if (pattern.value.kind != VKind::X500 || subject.value.kind != VKind::X500) {
        return R<Bag>::Failure(Indet::Processing("expected two x500Names"));
      }
      const auto &p = pattern.value.rdns;
      const auto &s = subject.value.rdns;
      bool matched = p.size() <= s.size() && X500Equal(p, std::vector<Rdn>(s.end() - static_cast<long>(p.size()), s.end()));
      return R<Bag>::Success(Bag::Boolean(matched));
    }
    case FuncKind::XPathNodeCount:
      return R<Bag>::Failure(Indet::Processing("XPath is not evaluated by this engine"));
    case FuncKind::And:
    case FuncKind::Or:
    case FuncKind::NOf:
    case FuncKind::HigherOrder:
    case FuncKind::Map:
      return R<Bag>::Failure(Indet::Processing("a lazy function cannot be applied to values"));
  }
  return R<Bag>::Failure(Indet::Processing("a function was given the wrong number of arguments"));
}

R<Bag> CallLazy(const Func &func, const std::vector<Expr> &args, const std::function<R<Bag>(const Expr &)> &eval) {
  if (func.kind == FuncKind::And) {
    for (const Expr &arg : args) {
      R<Bag> got = eval(arg);
      if (!got.ok) return got;
      R<bool> flag = AsBoolean(got.value);
      if (!flag.ok) return R<Bag>::Failure(flag.error);
      if (!flag.value) return R<Bag>::Success(Bag::Boolean(false));
    }
    return R<Bag>::Success(Bag::Boolean(true));
  }
  if (func.kind == FuncKind::Or) {
    for (const Expr &arg : args) {
      R<Bag> got = eval(arg);
      if (!got.ok) return got;
      R<bool> flag = AsBoolean(got.value);
      if (!flag.ok) return R<Bag>::Failure(flag.error);
      if (flag.value) return R<Bag>::Success(Bag::Boolean(true));
    }
    return R<Bag>::Success(Bag::Boolean(false));
  }
  if (func.kind == FuncKind::NOf) {
    if (args.empty()) return R<Bag>::Failure(Indet::Processing("n-of needs its count"));
    R<Bag> count = eval(args[0]);
    if (!count.ok) return count;
    if (!(count.value.ty == Type::Integer && count.value.values.size() == 1 &&
          count.value.values[0].kind == VKind::Integer)) {
      return R<Bag>::Failure(Indet::Processing("n-of's count must be one integer"));
    }
    __int128 needed = count.value.values[0].i;
    __int128 rest = static_cast<__int128>(args.size() - 1);
    if (needed < 0 || needed > rest) return R<Bag>::Failure(Indet::Processing("n-of's count cannot be satisfied"));
    __int128 found = 0;
    for (size_t i = 1; i < args.size(); i++) {
      if (found >= needed) break;
      R<Bag> got = eval(args[i]);
      if (!got.ok) return got;
      R<bool> flag = AsBoolean(got.value);
      if (!flag.ok) return R<Bag>::Failure(flag.error);
      if (flag.value) found++;
    }
    return R<Bag>::Success(Bag::Boolean(found >= needed));
  }
  if (func.kind == FuncKind::HigherOrder) {
    if (args.empty() || args[0].kind != ExprKind::Function) {
      return R<Bag>::Failure(Indet::Processing("a higher-order function needs a <Function> first"));
    }
    if (args.size() != 3) {
      return R<Bag>::Failure(Indet::Processing("a higher-order function takes a function and two arguments"));
    }
    R<Bag> a = eval(args[1]);
    if (!a.ok) return a;
    R<Bag> b = eval(args[2]);
    if (!b.ok) return b;
    R<bool> got = Quantify(func.higher, args[0].func, a.value, b.value);
    if (!got.ok) return R<Bag>::Failure(got.error);
    return R<Bag>::Success(Bag::Boolean(got.value));
  }
  if (func.kind == FuncKind::Map) {
    if (args.empty() || args[0].kind != ExprKind::Function) {
      return R<Bag>::Failure(Indet::Processing("a higher-order function needs a <Function> first"));
    }
    std::vector<Bag> bags;
    for (size_t i = 1; i < args.size(); i++) {
      R<Bag> got = eval(args[i]);
      if (!got.ok) return got;
      bags.push_back(std::move(got.value));
    }
    if (bags.empty()) return R<Bag>::Failure(Indet::Processing("map takes a function and a bag"));
    Bag target = std::move(bags.back());
    bags.pop_back();
    std::optional<Type> result_type;
    std::vector<Value> values;
    for (const Value &candidate : target.values) {
      bags.push_back(Bag::One(target.ty, candidate));
      R<Bag> produced = Call(args[0].func, bags);
      bags.pop_back();
      if (!produced.ok) return produced;
      if (produced.value.values.size() != 1) {
        return R<Bag>::Failure(Indet::Processing("a single-value argument was given a bag of zero or several"));
      }
      values.push_back(produced.value.values[0]);
      result_type = produced.value.ty;
    }
    Type ty = result_type ? *result_type : args[0].func.Returns().value_or(target.ty);
    return R<Bag>::Success(Bag::From(ty, std::move(values)));
  }
  return R<Bag>::Failure(Indet::Processing("not a lazy function"));
}

std::optional<Effect> ParseEffect(const std::string &text) {
  if (text == "Permit") return Effect::Permit;
  if (text == "Deny") return Effect::Deny;
  return std::nullopt;
}

}  // namespace iya::pep::engine
