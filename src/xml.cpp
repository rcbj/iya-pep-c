// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "xml.hpp"

namespace iya::pep::engine {
namespace {

std::string NormalizeLines(const std::string &in) {
  std::string out;
  out.reserve(in.size());
  for (size_t i = 0; i < in.size(); i++) {
    if (in[i] == '\r') {
      out.push_back('\n');
      if (i + 1 < in.size() && in[i + 1] == '\n') i++;
    } else {
      out.push_back(in[i]);
    }
  }
  return out;
}

void AppendUtf8(std::string &out, uint32_t cp) {
  if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return;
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

bool DecodeEntity(const std::string &in, size_t &i, std::string &out, std::string &error) {
  if (i >= in.size() || in[i] != '&') return false;
  size_t semi = in.find(';', i);
  if (semi == std::string::npos) {
    error = "the document is not well-formed XML: bad entity";
    return false;
  }
  std::string body = in.substr(i + 1, semi - i - 1);
  i = semi + 1;
  if (body == "lt") out.push_back('<');
  else if (body == "gt") out.push_back('>');
  else if (body == "amp") out.push_back('&');
  else if (body == "quot") out.push_back('"');
  else if (body == "apos") out.push_back('\'');
  else if (!body.empty() && body[0] == '#') {
    uint32_t cp = 0;
    try {
      if (body.size() > 1 && (body[1] == 'x' || body[1] == 'X')) cp = static_cast<uint32_t>(std::stoul(body.substr(2), nullptr, 16));
      else cp = static_cast<uint32_t>(std::stoul(body.substr(1), nullptr, 10));
    } catch (...) {
      error = "the document is not well-formed XML: bad entity";
      return false;
    }
    if (cp == 0 || cp > 0x10FFFF) {
      error = "the document is not well-formed XML: bad entity";
      return false;
    }
    AppendUtf8(out, cp);
  } else {
    error = "the document is not well-formed XML: bad entity";
    return false;
  }
  return true;
}

std::string LocalName(const std::string &name) {
  auto colon = name.find(':');
  if (colon == std::string::npos) return name;
  return name.substr(colon + 1);
}

bool NameChar(unsigned char c, bool first) {
  if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' || c == ':') return true;
  if (!first && ((c >= '0' && c <= '9') || c == '-' || c == '.')) return true;
  return c >= 0x80;
}

class Parser {
 public:
  explicit Parser(std::string in) : in_(std::move(in)) {}

  bool SkipMisc() {
    for (;;) {
      SkipSpace();
      if (Starts("<!--")) {
        i_ += 4;
        if (!SkipUntil("-->")) return false;
        continue;
      }
      if (Starts("<?")) {
        i_ += 2;
        if (!SkipUntil("?>")) return false;
        continue;
      }
      if (Starts("<!")) {
        Fail("the document is not well-formed XML");
        return false;
      }
      return true;
    }
  }

  bool Parse(XmlDocument &out, std::string &error) {
    error_.clear();
    if (!SkipMisc()) {
      error = error_.empty() ? "the document is not well-formed XML" : error_;
      return false;
    }
    if (!Element(out.root, 0)) {
      error = error_.empty() ? "the document is not well-formed XML" : error_;
      return false;
    }
    if (!SkipMisc()) {
      error = error_.empty() ? "the document is not well-formed XML" : error_;
      return false;
    }
    if (i_ != in_.size()) {
      error = "the document is not well-formed XML";
      return false;
    }
    return true;
  }

 private:
  std::string in_;
  size_t i_ = 0;
  std::string error_;

  void Fail(const std::string &m) {
    if (error_.empty()) error_ = m;
  }

  void SkipSpace() {
    while (i_ < in_.size() && (in_[i_] == ' ' || in_[i_] == '\t' || in_[i_] == '\n')) i_++;
  }

  bool Starts(const char *lit) const {
    for (size_t k = 0; lit[k]; k++) {
      if (i_ + k >= in_.size() || in_[i_ + k] != lit[k]) return false;
    }
    return true;
  }

  bool SkipUntil(const char *end) {
    size_t n = 0;
    while (end[n]) n++;
    for (size_t j = i_; j + n <= in_.size(); j++) {
      bool match = true;
      for (size_t k = 0; k < n; k++) {
        if (in_[j + k] != end[k]) {
          match = false;
          break;
        }
      }
      if (match) {
        i_ = j + n;
        return true;
      }
    }
    Fail("the document is not well-formed XML");
    return false;
  }

  bool ReadName(std::string &name) {
    if (i_ >= in_.size() || !NameChar(static_cast<unsigned char>(in_[i_]), true)) return false;
    size_t start = i_++;
    while (i_ < in_.size() && NameChar(static_cast<unsigned char>(in_[i_]), false)) i_++;
    name = LocalName(in_.substr(start, i_ - start));
    return !name.empty();
  }

  bool ReadQuoted(std::string &out) {
    if (i_ >= in_.size() || (in_[i_] != '"' && in_[i_] != '\'')) return false;
    char q = in_[i_++];
    while (i_ < in_.size() && in_[i_] != q) {
      if (in_[i_] == '&') {
        if (!DecodeEntity(in_, i_, out, error_)) return false;
        continue;
      }
      if (in_[i_] == '<') return false;
      out.push_back(in_[i_++]);
    }
    if (i_ >= in_.size() || in_[i_] != q) return false;
    i_++;
    return true;
  }

  bool Element(XmlNode &node, int depth) {
    if (depth > 300) {
      Fail("the document is not well-formed XML");
      return false;
    }
    if (!Starts("<")) return false;
    if (Starts("</") || Starts("<?") || Starts("<!--") || Starts("<!")) {
      Fail("the document is not well-formed XML");
      return false;
    }
    i_++;
    if (!ReadName(node.name)) {
      Fail("the document is not well-formed XML");
      return false;
    }
    for (;;) {
      SkipSpace();
      if (i_ >= in_.size()) {
        Fail("the document is not well-formed XML");
        return false;
      }
      if (in_[i_] == '/' || in_[i_] == '>') break;
      std::string attr;
      if (!ReadName(attr)) {
        Fail("the document is not well-formed XML");
        return false;
      }
      SkipSpace();
      if (i_ >= in_.size() || in_[i_] != '=') {
        Fail("the document is not well-formed XML");
        return false;
      }
      i_++;
      SkipSpace();
      std::string value;
      if (!ReadQuoted(value)) {
        Fail("the document is not well-formed XML");
        return false;
      }
      node.attrs.emplace_back(std::move(attr), std::move(value));
    }
    if (Starts("/>")) {
      i_ += 2;
      return true;
    }
    if (in_[i_] != '>') {
      Fail("the document is not well-formed XML");
      return false;
    }
    i_++;
    while (i_ < in_.size()) {
      if (Starts("</")) {
        i_ += 2;
        std::string end;
        if (!ReadName(end) || end != node.name) {
          Fail("the document is not well-formed XML");
          return false;
        }
        SkipSpace();
        if (i_ >= in_.size() || in_[i_] != '>') {
          Fail("the document is not well-formed XML");
          return false;
        }
        i_++;
        return true;
      }
      if (Starts("<!--")) {
        i_ += 4;
        if (!SkipUntil("-->")) return false;
        continue;
      }
      if (Starts("<![CDATA[")) {
        i_ += 9;
        size_t start = i_;
        if (!SkipUntil("]]>")) return false;
        XmlNode::Kid kid;
        kid.text = in_.substr(start, i_ - start - 3);
        node.kids.push_back(std::move(kid));
        continue;
      }
      if (Starts("<?")) {
        i_ += 2;
        if (!SkipUntil("?>")) return false;
        continue;
      }
      if (Starts("<!")) {
        Fail("the document is not well-formed XML");
        return false;
      }
      if (Starts("<")) {
        XmlNode::Kid kid;
        kid.element = true;
        kid.node = std::make_unique<XmlNode>();
        if (!Element(*kid.node, depth + 1)) return false;
        node.kids.push_back(std::move(kid));
        continue;
      }
      XmlNode::Kid kid;
      while (i_ < in_.size() && in_[i_] != '<') {
        if (in_[i_] == '&') {
          if (!DecodeEntity(in_, i_, kid.text, error_)) {
            Fail(error_.empty() ? "the document is not well-formed XML: bad entity" : error_);
            return false;
          }
          continue;
        }
        kid.text.push_back(in_[i_++]);
      }
      node.kids.push_back(std::move(kid));
    }
    Fail("the document is not well-formed XML");
    return false;
  }
};

void CollectText(const XmlNode &node, std::string &out) {
  for (const auto &kid : node.kids) {
    if (kid.element && kid.node) CollectText(*kid.node, out);
    else out += kid.text;
  }
}

}  // namespace

bool ParseXml(const std::string &xml, XmlDocument &out, std::string &error) {
  std::string text = NormalizeLines(xml);
  if (text.size() >= 3 && static_cast<unsigned char>(text[0]) == 0xEF) {
    text = text.substr(3);
  }
  Parser parser(std::move(text));
  return parser.Parse(out, error);
}

std::string XmlText(const XmlNode &node) {
  std::string out;
  CollectText(node, out);
  return out;
}

std::optional<std::string> XmlAttr(const XmlNode &node, const std::string &name) {
  for (const auto &attr : node.attrs) {
    if (attr.first == name && !attr.second.empty()) return attr.second;
  }
  return std::nullopt;
}

std::vector<const XmlNode *> XmlElements(const XmlNode &node) {
  std::vector<const XmlNode *> out;
  for (const auto &kid : node.kids) {
    if (kid.element && kid.node) out.push_back(kid.node.get());
  }
  return out;
}

std::vector<const XmlNode *> XmlNamed(const XmlNode &node, const std::string &name) {
  std::vector<const XmlNode *> out;
  for (const XmlNode *child : XmlElements(node)) {
    if (child->name == name) out.push_back(child);
  }
  return out;
}

const XmlNode *XmlFirst(const XmlNode &node, const std::string &name) {
  auto named = XmlNamed(node, name);
  return named.empty() ? nullptr : named[0];
}

}  // namespace iya::pep::engine
