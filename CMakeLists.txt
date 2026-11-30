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
  src/xsd_regex.cpp)
add_library(iya::pep ALIAS iya_pep)
target_include_directories(iya_pep
  PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
         $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
  PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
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

  add_executable(c_api_test tests/c_api_test.c)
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
    a_stream_that_is_down_or_not_yet_reported_means_polling)
  foreach(name ${IYA_LIVE_TESTS})
    iya_pep_test(pep_tests ${name} 180)
  endforeach()

  iya_pep_test(c_api_test c_api_a_permit_is_200 60)
endif()
