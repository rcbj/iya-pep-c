# iya-pep-c

The iya-sts remote Policy Enforcement Point, embedded in a C or C++ application. One library, `iya_pep` (`iya::pep`). `include/iya/pep.hpp` is the C++ API. `include/iya_pep.h` is the C ABI; those functions call the C++ classes. Do not implement the protocol a second time behind the C header.

`local` mode (the default) evaluates the bound application's cached XACML policies in process. `central` mode asks iya-sts for every decision. Only a Permit is HTTP 200. A Deny, an Unavailable, a missing policy, an unreachable PDP, a bad answer, an engine fault, and an exception while deciding are HTTP 403.

Cryptography is OpenSSL (`find_package(OpenSSL)`): EC P-256, RSA, SHA-256, and the TLS trust anchor. HTTP/1.1, JSON, and the XACML engine are in this repository. XML Schema regexes run on RE2 (2023-03-01, the last release without Abseil), fetched by URL and SHA-256 at configure time and compiled into `iya_pep` with its symbols hidden: linear time, no backreferences or lookaround, as the Rust PEP's regex crate. Never `std::regex` on a request value: it backtracks and recurses per character. No Conan.

The license is the MIT License in `LICENSE`. `find_package(iya_pep)` gives `iya::pep`. Static by default; shared with `BUILD_SHARED_LIBS`. `IYA_PEP_BUILD_TESTS` defaults on only at the top level.

## Layout

| Path | What it is |
|---|---|
| `include/iya/pep.hpp` | C++ classes. `Pep::Create`, `Start`, `Decide`. |
| `include/iya_pep.h` | The C ABI: create, start, stop, decide and `decide_json`, the thumbprints, the key reload, the policy event and stream state, a pull, the status, and `iya_pep_string_free`. |
| `src` | The only implementation. |
| `src/test/resources` | The OASIS corpus and the AuthZEN table. Do not edit them. |
| `tests` | `ctest`. One invocation per Rust test name. A stub PDP. No live iya-sts. |

## Policy revisions

`local` mode follows iya-sts's policy revisions (`revision` in the pull, `Policy-Revision` on the 200 and the 304, `policyRevision` on the heartbeat). `src/local.cpp` parses them and `JudgeRevision` is the one rule (only a strictly lower revision is refused; an equal one installs and adopts the token); `Pep::Impl::Install` (`src/pep.cpp`) applies it again under `held_mu` as it installs, so the compare and the install are one step. Never install outside `Install`. `Install` also counts the answers that say the service went back (a restore, a memory store restarted); the `kRegressionAgreements`-th (3, `src/local.hpp`) makes `PullResult` pull again with no token, and a full pull is installed whatever its revision. A 503 from the pull is a deferral (`retry_pull_at`), not a failure. A service without revisions is followed by its sync token alone. The README's *Policy revisions* section is the contract.

## Tests

```bash
docker build --target test .
```

The `test` stage runs `ctest` in Debian bookworm, then the same suite built with ThreadSanitizer through `tests/tsan.sh`. TSan cannot start on a kernel with `vm.mmap_rnd_bits` = 32, and `setarch -R` is refused inside `docker build`, so a local build prints "TSan SKIPPED"; run the TSan half locally with `docker run --security-opt seccomp=unconfined` on the test image (`sh tests/tsan.sh /tmp/build-tsan`). GitHub Actions lowers the sysctl to 28 and builds with `--build-arg TSAN=required`, so CI never skips it. Concurrency tests are named `concurrency_*` (`tests/concurrency_tests.cpp`); a race is fixed, never added to `tests/tsan.supp`.

## Notes another agent kept about this repository

On rcbj's workstation the Grok agent records what it learns about this repository outside the repository: topic files under `~/.grok/memory-v2/` (the iya-sts and id-proto-debugger workspaces hold most of the library and iya-pep notes) and the full text of its sessions in `~/.grok/sessions/session_search.sqlite` (table `session_docs`). Before deciding something was never recorded, search them: `grep -ril TERM ~/.grok/memory-v2/workspaces/*/topics ~/.grok/memory-v2/global/topics`. They may be out of date; check what they say against this repository.
