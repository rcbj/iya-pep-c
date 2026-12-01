# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

cmake_minimum_required(VERSION 3.16)

file(READ "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" IYA_PEP_VERSION)
string(STRIP "${IYA_PEP_VERSION}" IYA_PEP_VERSION)
project(iya-pep VERSION ${IYA_PEP_VERSION} LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
  set(IYA_PEP_TOP_LEVEL ON)
else()
  set(IYA_PEP_TOP_LEVEL OFF)
endif()
option(IYA_PEP_BUILD_TESTS "Build the tests" ${IYA_PEP_TOP_LEVEL})

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

# RE2 matches an XML Schema regex in linear time and refuses backreferences and
# lookaround, as the Rust PEP's regex crate does. std::regex backtracks and
# recurses, so a long value against `(a|b)*` overflows the stack. The release is
# pinned by hash, and 2023-03-01 is the last one that needs no Abseil. Its
# sources are compiled into iya_pep, so a static or a shared iya_pep carries it
# and the installed package names no dependency. Its symbols stay hidden.
include(FetchContent)
if(POLICY CMP0135)
  cmake_policy(SET CMP0135 NEW)
endif()
FetchContent_Declare(iya_pep_re2
  URL https://github.com/google/re2/archive/refs/tags/2023-03-01.tar.gz
  URL_HASH SHA256=7a9a4824958586980926a300b4717202485c4b4115ac031822e29aa4ef207e48
  SOURCE_SUBDIR iya-pep-sources-only)
FetchContent_MakeAvailable(iya_pep_re2)
set(IYA_PEP_RE2_DIR ${iya_pep_re2_SOURCE_DIR})
set(IYA_PEP_RE2_SOURCES
  re2/bitmap256.cc re2/bitstate.cc re2/compile.cc re2/dfa.cc re2/filtered_re2.cc
  re2/mimics_pcre.cc re2/nfa.cc re2/onepass.cc re2/parse.cc re2/perl_groups.cc
  re2/prefilter.cc re2/prefilter_tree.cc re2/prog.cc re2/re2.cc re2/regexp.cc
  re2/set.cc re2/simplify.cc re2/stringpiece.cc re2/tostring.cc
  re2/unicode_casefold.cc re2/unicode_groups.cc util/rune.cc util/strutil.cc)
list(TRANSFORM IYA_PEP_RE2_SOURCES PREPEND ${IYA_PEP_RE2_DIR}/)
set_source_files_properties(${IYA_PEP_RE2_SOURCES} PROPERTIES
  COMPILE_OPTIONS "-fvisibility=hidden;-fvisibility-inlines-hidden;-w")

add_library(iya_pep
  src/authzen.cpp
  src/b64.cpp
  src/bodies.cpp
  src/c_api.cpp
  src/compile.cpp
  src/config.cpp
  src/credential.cpp
  src/eval.cpp
  src/function.cpp
  src/http.cpp
  src/json.cpp
  src/key.cpp
  src/local.cpp
  src/pep.cpp
  src/records.cpp
  src/value.cpp
  src/xml.cpp
  src/xsd_regex.cpp
  ${IYA_PEP_RE2_SOURCES})
add_library(iya::pep ALIAS iya_pep)
target_include_directories(iya_pep
  PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
         $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
  PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src ${IYA_PEP_RE2_DIR})
target_link_libraries(iya_pep PUBLIC OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
target_compile_features(iya_pep PUBLIC cxx_std_17)
target_compile_options(iya_pep PRIVATE -Wno-deprecated-declarations)
set_target_properties(iya_pep PROPERTIES
  EXPORT_NAME pep
  POSITION_INDEPENDENT_CODE ON
  VERSION ${PROJECT_VERSION}
  SOVERSION ${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR})

install(TARGETS iya_pep EXPORT iya_pepTargets
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
  INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(EXPORT iya_pepTargets NAMESPACE iya:: DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/iya_pep)
configure_package_config_file(cmake/iya_pepConfig.cmake.in
  ${CMAKE_CURRENT_BINARY_DIR}/iya_pepConfig.cmake
  INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/iya_pep)
write_basic_package_version_file(${CMAKE_CURRENT_BINARY_DIR}/iya_pepConfigVersion.cmake
  COMPATIBILITY SameMinorVersion)
install(FILES
  ${CMAKE_CURRENT_BINARY_DIR}/iya_pepConfig.cmake
  ${CMAKE_CURRENT_BINARY_DIR}/iya_pepConfigVersion.cmake
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/iya_pep)

if(IYA_PEP_BUILD_TESTS)
  enable_testing()
  add_executable(engine_tests tests/engine_tests.cpp)
  target_include_directories(engine_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_link_libraries(engine_tests PRIVATE iya_pep)
  target_compile_definitions(engine_tests PRIVATE
    "IYA_PEP_CORPUS_DIR=\"${CMAKE_SOURCE_DIR}/src/test/resources/corpus\"")

  add_executable(pep_tests
    tests/pep_main.cpp
    tests/unit_tests.cpp
    tests/live_tests.cpp
    tests/concurrency_tests.cpp
    tests/stub.cpp)
  target_include_directories(pep_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/tests)
  target_link_libraries(pep_tests PRIVATE iya_pep)
  target_compile_definitions(pep_tests PRIVATE
    "IYA_PEP_SOURCE_DIR=\"${CMAKE_SOURCE_DIR}\""
    "IYA_PEP_CORPUS_DIR=\"${CMAKE_SOURCE_DIR}/src/test/resources/corpus\"")
  target_compile_options(pep_tests PRIVATE -Wno-deprecated-declarations)

  add_executable(c_api_test tests/c_api_test.c tests/c_stub.cpp tests/stub.cpp)
  target_include_directories(c_api_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/tests)
  target_link_libraries(c_api_test PRIVATE iya_pep)
  set_target_properties(c_api_test PROPERTIES LINKER_LANGUAGE CXX)

  function(iya_pep_test binary name timeout)
    add_test(NAME ${name} COMMAND ${binary} ${name})
    set_tests_properties(${name} PROPERTIES
      WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
      TIMEOUT ${timeout}
      RUN_SERIAL TRUE)
  endfunction()

  set(IYA_ENGINE_TESTS
    canonical_forms
    rejects_bad_lexical_forms
    equality_rules
    calendar_round_trip_and_month_clamp
    js_numbers
    anchored_and_translated
    a_pathological_pattern_and_a_long_value_finish
    unicode_classes_and_refused_constructs
    identifiers_resolve_with_their_versions
    primitives_insist_on_one_value
    designators_cover_referenced_policies_conditions_variables_and_obligations
    a_compile_error_names_its_policy
    a_missing_must_be_present_attribute_is_missing_attribute
    the_target_index_skips_only_what_cannot_match
    garbage_does_not_panic
    the_manifest_is_the_pinned_corpus
    every_case_file_is_present)
  foreach(name ${IYA_ENGINE_TESTS})
    iya_pep_test(engine_tests ${name} 120)
  endforeach()
  iya_pep_test(engine_tests every_oasis_case_gets_the_reference_answer 300)

  set(IYA_UNIT_TESTS
    an_ec_key_signs_es256_with_a_64_byte_signature
    a_pem_thumbprint_is_the_keys
    a_small_rsa_key_and_garbage_are_refused
    an_rsa_key_signs_rs256_and_has_a_stable_thumbprint
    numbers_read_as_javascript_writes_them
    keys_follow_object_keys_order
    lexical_forms_parse_by_the_engines_rules
    agrees_with_the_shared_authzen_table
    hands_a_step_up_in_the_services_shape
    builds_the_request_the_container_builds
    reads_a_pulled_catalogue
    an_fga_application_gets_the_services_two_facts
    every_row_of_the_table_is_enforced_deny_biased
    only_a_processing_or_syntax_error_is_a_fault
    a_section_reads_with_defaults_and_refuses_unknown_members
    bad_values_are_refused
    a_permit_is_200_and_everything_else_403
    the_body_carries_the_bound_application_and_no_empty_properties
    the_pip_query_escapes_and_names_each_designator
    a_pip_answer_is_read_by_designator_and_garbage_is_nothing
    days_become_dates
    a_full_queue_drops_the_oldest
    a_panic_while_deciding_is_unavailable_and_noted
    a_throw_that_is_not_an_exception_is_unavailable
    the_worker_contains_whatever_a_step_throws
    no_randomness_is_no_identifier
    an_encrypted_key_is_refused_without_a_prompt
    a_real_trust_anchor_is_taken_and_two_are_too
    what_is_not_a_certificate_is_refused_before_anything_is_dialled)
  foreach(name ${IYA_UNIT_TESTS})
    iya_pep_test(pep_tests ${name} 60)
  endforeach()

  set(IYA_LIVE_TESTS
    the_grant_is_a_dpop_bound_self_assertion_per_audience_with_one_nonce_retry
    the_evaluation_carries_the_bound_application_and_the_subjects_claims
    permit_deny_obligations_and_failing_closed
    a_refused_token_is_replaced_once_and_only_once
    a_resource_nonce_demand_is_answered_once
    a_refused_grant_is_unavailable_and_not_asked_again_at_once
    the_permit_cache_is_short_and_cleared_by_the_event
    start_registers_as_embedded_and_the_heartbeat_reports
    a_registration_the_service_refuses_is_retried_and_on_the_status
    a_changed_key_file_drops_the_tokens_and_a_bad_one_is_refused_at_start
    a_configuration_from_json_runs
    advice_in_the_answers_context_is_handed_as_local_hands_it
    local_is_the_default_mode
    a_failing_service_drops_the_cached_permits
    nothing_is_permitted_before_the_first_pull
    a_permit_and_a_deny_are_decided_in_process_and_recorded
    a_claim_reaches_the_policy_through_the_catalogue
    the_pip_is_asked_once_for_what_the_request_does_not_carry
    a_second_pull_sends_the_tokens_and_keeps_the_set_on_304
    the_event_makes_the_pep_pull_with_its_own_token
    without_a_signal_stream_the_pep_polls
    with_a_stream_it_waits_for_the_event_or_a_heartbeat_saying_it_is_stale
    a_set_that_does_not_compile_keeps_the_one_held
    the_heartbeat_reports_what_is_held_and_the_stream
    the_status_reports_times_counters_and_what_is_held
    the_caller_fact_is_the_dn_the_registration_named
    a_stream_that_is_down_or_not_yet_reported_means_polling
    an_older_revision_after_a_newer_one_is_refused_and_an_equal_one_installed
    a_304_raises_the_held_revision_and_a_lower_one_does_not_lower_it
    each_document_keeps_its_highest_revision
    a_revision_that_is_not_a_non_negative_integer_is_refused
    the_heartbeat_reports_the_policy_revision_held
    a_service_without_revisions_works_by_its_sync_token_alone
    a_503_with_retry_after_keeps_the_held_set_and_pulls_again_soon
    a_restored_lower_revision_is_adopted_after_three_agreeing_answers
    a_single_stale_answer_between_newer_ones_is_still_refused
    a_304_with_a_lower_revision_lowers_it_only_after_three_agreeing_answers
    a_document_kept_from_before_gives_way_after_three_agreeing_answers)
  foreach(name ${IYA_LIVE_TESTS})
    iya_pep_test(pep_tests ${name} 180)
  endforeach()

  # The concurrency suite (tests/concurrency_tests.cpp); tests/tsan.sh runs it,
  # with everything else, under ThreadSanitizer.
  set(IYA_CONCURRENCY_TESTS
    concurrency_permit_cache_is_an_lru_with_expiry
    concurrency_permit_cache_refuses_a_permit_from_before_a_clear
    concurrency_permit_cache_holds_its_cap_under_concurrent_inserts
    concurrency_permit_cache_max_entries_is_validated
    concurrency_the_pep_keeps_at_most_max_entries_permits
    concurrency_a_policy_event_during_a_decision_leaves_no_stale_permit
    concurrency_parallel_central_decides_get_their_own_subjects_answer
    concurrency_parallel_local_decides_get_their_own_subjects_answer
    concurrency_concurrent_pulls_never_install_an_older_policy
    concurrency_parallel_pulls_of_revisions_n_and_n_minus_1_end_on_n
    concurrency_lowercasing_leaves_the_host_locale_alone
    concurrency_start_does_not_hold_its_lock_across_the_network
    concurrency_start_and_stop_from_many_threads)
  foreach(name ${IYA_CONCURRENCY_TESTS})
    iya_pep_test(pep_tests ${name} 120)
  endforeach()

  foreach(name c_api_a_permit_is_200 c_api_decide_json_carries_the_request_and_the_answer
               c_api_keys_events_pull_and_status)
    iya_pep_test(c_api_test ${name} 60)
  endforeach()
endif()
