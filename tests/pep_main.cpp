// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "harness.hpp"

int main(int argc, char **argv) {
  return iya::pep::testing::Run(argc > 1 ? argv[1] : "");
}
