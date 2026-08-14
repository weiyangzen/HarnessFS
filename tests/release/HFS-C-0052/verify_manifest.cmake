foreach(required HFS_EVIDENCE_MANIFEST HFS_SOURCE_ROOT)
  if(NOT DEFINED ${required} OR "${${required}}" STREQUAL "")
    message(FATAL_ERROR "${required} is required")
  endif()
endforeach()
if(NOT EXISTS "${HFS_EVIDENCE_MANIFEST}")
  message(FATAL_ERROR "evidence manifest is missing: ${HFS_EVIDENCE_MANIFEST}")
endif()
file(READ "${HFS_EVIDENCE_MANIFEST}" evidence)

function(require_json expected)
  string(JSON actual ERROR_VARIABLE json_error GET "${evidence}" ${ARGN})
  if(json_error OR NOT "${actual}" STREQUAL "${expected}")
    list(JOIN ARGN "." field)
    message(FATAL_ERROR
      "evidence field ${field} was '${actual}', expected '${expected}': ${json_error}")
  endif()
endfunction()

require_json("1" schema_version)
require_json("HFS-C-0052" item_id)
require_json("accepted-proof-specification" decision)
require_json(
  "every watermark fills and drains cleanly and foreground writes never consume repair reserve"
  acceptance)
require_json("community" authority active_phase)
require_json("hfs-community-75239429-a70d-41a7-b15d-65748cde63ef"
             authority authority_epoch)
require_json("10" authority blueprint_generation)
require_json("282a9511f5ccf39d2e5ab577d6d9ec7bdd254f09b21519eeb831b248bc6c518c"
             authority blueprint_digest)
require_json("e9e50b6cc1aba2329c3af4ed56cc25b1b1921124f6be80efd32dc5d40e5042af"
             authority canonical_source_snapshot_digest)
require_json("63a13b1f698e82f4fe2ebf04f4340d757b1050fa771075595fe27a6f44457799"
             authority claim_card_sha256)
require_json("community-20260809T143156Z-74099410a6" authority release_run_id)
require_json("8919fd1859fdd3f5fe60e3a536f21abd4affba2f08129c16137e478578135c98"
             authority spec_digest)
require_json("b76828b623a8d5e93355334a243dbb8933bc5622d2310f74fde4098f9403f6d5"
             authority validation_registry_digest)
set(expected_dependencies
    "sha256:fca9d2141dd768f5723d47f9bcd664d0e2ffad18b38273eae42b3e8f7ea7672f@Artifacts/evidence/HFS-C-0038/acceptance.yaml"
    "sha256:443fafd8fe263a2caec8a78508253fa5f703ba2428bef5c9a4c7c82811db7123@Artifacts/evidence/HFS-C-0040/acceptance.yaml"
    "sha256:37a3dd288be5230c32ef1e9561774cdcf9826d1103d05cab1cccdcca959823a8@Artifacts/evidence/HFS-C-0084/acceptance.yaml")
string(JSON dependency_count ERROR_VARIABLE json_error LENGTH "${evidence}"
       dependency_evidence)
if(json_error OR NOT dependency_count EQUAL 3)
  message(FATAL_ERROR "dependency_evidence has the wrong length: ${json_error}")
endif()
foreach(index RANGE 0 2)
  list(GET expected_dependencies ${index} expected_dependency)
  require_json("${expected_dependency}" dependency_evidence ${index})
endforeach()
set(materialized_dependency
    "${HFS_SOURCE_ROOT}/Artifacts/evidence/HFS-C-0040/acceptance.yaml")
if(NOT EXISTS "${materialized_dependency}")
  message(FATAL_ERROR "materialized HFS-C-0040 dependency evidence is missing")
endif()
file(SHA256 "${materialized_dependency}" materialized_dependency_sha256)
if(NOT materialized_dependency_sha256 STREQUAL
   "443fafd8fe263a2caec8a78508253fa5f703ba2428bef5c9a4c7c82811db7123")
  message(FATAL_ERROR
    "materialized HFS-C-0040 dependency evidence digest drifted")
endif()
require_json("70" watermarks rebalance_percent)
require_json("80" watermarks soft_pressure_percent)
require_json("85" watermarks high_percent)
require_json("90" watermarks critical_percent)
require_json("ON" invariants foreground_uses_minimum_ceiling)
require_json("ON" invariants foreground_never_consumes_repair_reserve)
require_json("ON" invariants urgent_repair_may_cross_foreground_ceiling)
require_json("ON" invariants cluster_reserve_violation_freezes_all_foreground)
require_json("ON" invariants foreground_resumes_only_after_invariant_restored)

set(expected_ctests
    cpp.quota_reserve_contract
    cpp.quota_admission_contract)
string(JSON ctest_count ERROR_VARIABLE json_error LENGTH "${evidence}" required_cpp_ctests)
list(LENGTH expected_ctests expected_ctest_count)
if(json_error OR NOT ctest_count EQUAL expected_ctest_count)
  message(FATAL_ERROR "required_cpp_ctests has the wrong length: ${json_error}")
endif()
math(EXPR ctest_last "${ctest_count} - 1")
foreach(index RANGE 0 ${ctest_last})
  list(GET expected_ctests ${index} expected)
  require_json("${expected}" required_cpp_ctests ${index})
endforeach()

set(expected_bindings
    "include/harnessfs/quota/reserve/reserve.hpp|ae9d820f63e3af3043ed88d1eed087a3c1813757719505938fd4bcdf4695c3b0|capacity-ledger contract"
    "src/quota/reserve/reserve.cc|a528b36ef96f9520119b07b991282dddbf3651373f346d0cb972fa875cd2d1e3|production watermark and reserve enforcement"
    "tests/cpp/quota/reserve/reserve_contract_test.cc|a4999e0974558466135c312837ca3f53394974626ed0cb710f1ed2b05bb9b205|exact-boundary production contract"
    "src/quota/admission/admission.cc|0b75b2ffc38e8820a27b6740095fbe261ba0f406949f2640acdcbc702c483758|foreground pre-staging integration"
    "tests/cpp/quota/admission/admission_contract_test.cc|ddb78c48cde1791c500cb2354a7e227e1fc485804771e7fe558506063acaf77d|integrated reserve refusal and retry contract")
string(JSON binding_count ERROR_VARIABLE json_error LENGTH "${evidence}" source_bindings)
list(LENGTH expected_bindings expected_binding_count)
if(json_error OR NOT binding_count EQUAL expected_binding_count)
  message(FATAL_ERROR "source_bindings has the wrong length: ${json_error}")
endif()
math(EXPR binding_last "${binding_count} - 1")
foreach(index RANGE 0 ${binding_last})
  list(GET expected_bindings ${index} expected_binding)
  string(REPLACE "|" ";" fields "${expected_binding}")
  list(GET fields 0 expected_path)
  list(GET fields 1 expected_sha256)
  list(GET fields 2 expected_role)
  require_json("${expected_path}" source_bindings ${index} path)
  require_json("${expected_sha256}" source_bindings ${index} sha256)
  require_json("${expected_role}" source_bindings ${index} role)
  set(bound_path "${HFS_SOURCE_ROOT}/${expected_path}")
  if(NOT EXISTS "${bound_path}")
    message(FATAL_ERROR "bound source is missing: ${expected_path}")
  endif()
  file(SHA256 "${bound_path}" actual_sha256)
  if(NOT actual_sha256 STREQUAL expected_sha256)
    message(FATAL_ERROR
      "bound source digest drifted for ${expected_path}: ${actual_sha256}")
  endif()
endforeach()

require_json("1000" watermark_round_trip total_bytes)
require_json("699" watermark_round_trip initial_used_bytes)
require_json("0" watermark_round_trip urgent_repair_reserve_bytes)

set(expected_transitions
    "start|699|below-rebalance"
    "foreground+1|700|rebalance"
    "foreground+100|800|soft-pressure"
    "foreground+50a|850|high"
    "foreground+50b|900|critical"
    "foreground+1-rejected|900|critical"
    "repair-hold+100|1000|full"
    "repair-release-100|900|critical"
    "reclaim-1|899|high"
    "reclaim-50a|849|soft-pressure"
    "reclaim-50b|799|rebalance"
    "reclaim-100|699|below-rebalance")
string(JSON transition_count ERROR_VARIABLE json_error LENGTH "${evidence}" watermark_round_trip trace)
list(LENGTH expected_transitions expected_transition_count)
if(json_error OR NOT transition_count EQUAL expected_transition_count)
  message(FATAL_ERROR "watermark trace has the wrong length: ${json_error}")
endif()
math(EXPR transition_last "${transition_count} - 1")
foreach(index RANGE 0 ${transition_last})
  list(GET expected_transitions ${index} expected_transition)
  string(REPLACE "|" ";" fields "${expected_transition}")
  list(GET fields 0 expected_operation)
  list(GET fields 1 expected_used)
  list(GET fields 2 expected_watermark)
  require_json("${expected_operation}" watermark_round_trip trace ${index} operation)
  require_json("${expected_used}" watermark_round_trip trace ${index} used_bytes)
  require_json("${expected_watermark}" watermark_round_trip trace ${index} watermark)
endforeach()

set(expected_devices
    "a|1000|700|200"
    "b|1000|100|200")
string(JSON device_count ERROR_VARIABLE json_error LENGTH "${evidence}"
       repair_reserve_round_trip devices)
if(json_error OR NOT device_count EQUAL 2)
  message(FATAL_ERROR "repair-reserve devices has the wrong length: ${json_error}")
endif()
foreach(index RANGE 0 1)
  list(GET expected_devices ${index} expected_device)
  string(REPLACE "|" ";" fields "${expected_device}")
  list(GET fields 0 expected_id)
  list(GET fields 1 expected_total)
  list(GET fields 2 expected_used)
  list(GET fields 3 expected_reserve)
  require_json("${expected_id}" repair_reserve_round_trip devices ${index} id)
  require_json("${expected_total}" repair_reserve_round_trip devices ${index} total_bytes)
  require_json("${expected_used}" repair_reserve_round_trip devices ${index} initial_used_bytes)
  require_json("${expected_reserve}" repair_reserve_round_trip devices ${index} urgent_repair_reserve_bytes)
endforeach()

set(expected_reserve_events
    "foreground-a+100|accepted|800|100|ON"
    "foreground-a+1|repair-reserve|800|100|ON"
    "repair-a+150|accepted|950|100|OFF"
    "foreground-b+1-frozen|cluster-reserve-frozen|950|100|OFF"
    "reclaim-a-150|accepted|800|100|ON"
    "foreground-b+1-resumed|accepted|800|101|ON"
    "foreground-b-release-1|accepted|800|100|ON")
string(JSON reserve_count ERROR_VARIABLE json_error LENGTH "${evidence}" repair_reserve_round_trip events)
list(LENGTH expected_reserve_events expected_reserve_count)
if(json_error OR NOT reserve_count EQUAL expected_reserve_count)
  message(FATAL_ERROR "repair-reserve trace has the wrong length: ${json_error}")
endif()
math(EXPR reserve_last "${reserve_count} - 1")
foreach(index RANGE 0 ${reserve_last})
  list(GET expected_reserve_events ${index} expected_event)
  string(REPLACE "|" ";" fields "${expected_event}")
  list(GET fields 0 expected_operation)
  list(GET fields 1 expected_result)
  list(GET fields 2 expected_a)
  list(GET fields 3 expected_b)
  list(GET fields 4 expected_invariant)
  require_json("${expected_operation}" repair_reserve_round_trip events ${index} operation)
  require_json("${expected_result}" repair_reserve_round_trip events ${index} result)
  require_json("${expected_a}" repair_reserve_round_trip events ${index} a_used_bytes)
  require_json("${expected_b}" repair_reserve_round_trip events ${index} b_used_bytes)
  require_json("${expected_invariant}" repair_reserve_round_trip events ${index} reserve_invariant)
endforeach()

message(STATUS
  "HFS-C-0052 manifest passed: ${binding_count} source bindings, ${transition_count} watermark transitions, ${reserve_count} reserve events")
