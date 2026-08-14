foreach(required
    HFS_CTEST_COMMAND
    HFS_EVIDENCE_MANIFEST
    HFS_SOURCE_ROOT
    HFS_TEST_DIRECTORY)
  if(NOT DEFINED ${required} OR "${${required}}" STREQUAL "")
    message(FATAL_ERROR "${required} is required")
  endif()
endforeach()

include("${CMAKE_CURRENT_LIST_DIR}/verify_manifest.cmake")

execute_process(
  COMMAND "${HFS_CTEST_COMMAND}" --test-dir "${HFS_TEST_DIRECTORY}"
          --output-on-failure
          -R "^cpp\\.(quota_reserve_contract|quota_admission_contract)$"
  RESULT_VARIABLE contract_status
  OUTPUT_VARIABLE contract_output
  ERROR_VARIABLE contract_error
  TIMEOUT 45
)
if(NOT contract_status EQUAL 0)
  message(FATAL_ERROR
    "watermark/repair-reserve production contracts failed:\n${contract_output}${contract_error}")
endif()
foreach(required_test cpp.quota_reserve_contract cpp.quota_admission_contract)
  string(FIND "${contract_output}" "${required_test}" found)
  if(found EQUAL -1)
    message(FATAL_ERROR "release evidence did not execute ${required_test}")
  endif()
endforeach()
if(NOT contract_output MATCHES "100% tests passed, 0 tests failed out of 2")
  message(FATAL_ERROR
    "release evidence did not pass exactly two production contracts:\n${contract_output}")
endif()

message(STATUS
  "HFS-C-0052 release proof passed both production contracts and the bound manifest")
