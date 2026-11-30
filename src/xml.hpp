// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#ifndef IYA_PEP_XML_HPP
#define IYA_PEP_XML_HPP

#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace iya::pep::engine {

struct XmlNode {
  struct Kid {
    bool element = false;
    std::string text;
    std::unique_ptr<XmlNode> node;
  };
  std::string name;
  std::vector<std::pair<std::string, std::string>> attrs;
  std::vector<Kid> kids;
};

struct XmlDocument {
  XmlNode root;
};

bool ParseXml(const std::string &xml, XmlDocument &out, std::string &error);
std::string XmlText(const XmlNode &node);
std::optional<std::string> XmlAttr(const XmlNode &node, const std::string &name);
std::vector<const XmlNode *> XmlElements(const XmlNode &node);
std::vector<const XmlNode *> XmlNamed(const XmlNode &node, const std::string &name);
const XmlNode *XmlFirst(const XmlNode &node, const std::string &name);

}  // namespace iya::pep::engine

#endif
