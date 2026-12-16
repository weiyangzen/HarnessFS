foreach(required HFS_CLI HFS_TEST_ROOT HFS_CMAKE_COMMAND)
  if(NOT DEFINED ${required} OR "${${required}}" STREQUAL "")
    message(FATAL_ERROR "${required} is required")
  endif()
endforeach()

file(REMOVE_RECURSE "${HFS_TEST_ROOT}")
file(MAKE_DIRECTORY "${HFS_TEST_ROOT}")
set(device "${HFS_TEST_ROOT}/explicit-device")
set(state "${HFS_TEST_ROOT}/state")
file(WRITE "${device}" "existing-signature-and-capacity")
find_program(HFS_TRUNCATE_EXECUTABLE NAMES truncate REQUIRED)
execute_process(
  COMMAND "${HFS_TRUNCATE_EXECUTABLE}" -s 1T "${device}"
  RESULT_VARIABLE truncate_status
)
if(NOT truncate_status EQUAL 0)
  message(FATAL_ERROR "unable to create sparse one-TiB test device")
endif()

function(run_cli expected output_variable error_variable)
  execute_process(
    COMMAND "${HFS_CMAKE_COMMAND}" -E env
            HFS_ALLOW_FILE_DEVICE=1 HFS_STATE_DIRECTORY=${state}
            "${HFS_CLI}" ${ARGN}
    RESULT_VARIABLE status
    OUTPUT_VARIABLE output
    ERROR_VARIABLE error
  )
  if(NOT status EQUAL expected)
    message(FATAL_ERROR
      "hfs ${ARGN} exited ${status}, expected ${expected}\nstdout=${output}\nstderr=${error}")
  endif()
  set("${output_variable}" "${output}" PARENT_SCOPE)
  set("${error_variable}" "${error}" PARENT_SCOPE)
endfunction()

run_cli(0 plan plan_error init --name harness --advertise 10.42.0.11
        --disk "${device}" --allow-existing-signature)
foreach(required_text
    "action=init destructive=yes"
    "INTENT seal PENDING bootstrap identity"
    "signatures=\"nonzero-leading-4KiB\""
    "NO_CHANGES_APPLIED")
  string(FIND "${plan}" "${required_text}" found)
  if(found EQUAL -1)
    message(FATAL_ERROR "init plan omitted: ${required_text}\n${plan}")
  endif()
endforeach()
string(REGEX MATCH "PLAN_HASH (sha256:[0-9a-f]+)" ignored "${plan}")
set(init_hash "${CMAKE_MATCH_1}")
if(init_hash STREQUAL "")
  message(FATAL_ERROR "init plan omitted its content hash")
endif()

run_cli(0 applied applied_error init --name harness --advertise 10.42.0.11
        --disk "${device}" --allow-existing-signature --apply "${init_hash}")
if(NOT applied MATCHES "changed=yes.*phase=PENDING")
  message(FATAL_ERROR "initial 1-node apply did not seal PENDING state: ${applied}")
endif()
run_cli(0 retried retry_error init --name harness --advertise 10.42.0.11
        --disk "${device}" --allow-existing-signature --apply "${init_hash}")
if(NOT retried MATCHES "changed=no.*already initialized")
  message(FATAL_ERROR "identical init retry was not idempotent: ${retried}")
endif()

run_cli(0 status status_error status)
foreach(required_text "HEALTH PENDING" "EDITION Community  VALIDATED 2-4"
                      "WRITE no")
  string(FIND "${status}" "${required_text}" found)
  if(found EQUAL -1)
    message(FATAL_ERROR "status omitted: ${required_text}\n${status}")
  endif()
endforeach()
run_cli(0 status_json status_json_err status --json)
if(NOT status_json MATCHES "\"schema_version\":\"hfs\\.cli\\.v2\"" OR
   NOT status_json MATCHES "\"phase\":\"pending\"")
  message(FATAL_ERROR "status --json did not emit hfs.cli.v2 pending envelope: ${status_json}")
endif()
run_cli(0 jt_json jt_json_err join-token --ttl 300 --json)
if(NOT jt_json MATCHES "\"schema_version\":\"hfs\\.cli\\.v2\"" OR
   NOT jt_json MATCHES "\"command\":\"join-token\"")
  message(FATAL_ERROR "join-token --json failed on PENDING node: ${jt_json}")
endif()
run_cli(0 fsck_output fsck_error fsck)
if(NOT fsck_output MATCHES "FSCK CLEAN.*changed=no")
  message(FATAL_ERROR "read-only fsck failed: ${fsck_output}")
endif()

run_cli(0 scrub_plan scrub_plan_error scrub)
string(REGEX MATCH "PLAN_HASH (sha256:[0-9a-f]+)" ignored "${scrub_plan}")
set(scrub_hash "${CMAKE_MATCH_1}")
run_cli(0 scrub_applied scrub_apply_error scrub --apply "${scrub_hash}")
run_cli(0 scrub_retried scrub_retry_error scrub --apply "${scrub_hash}")
if(NOT scrub_applied MATCHES "changed=yes" OR
   NOT scrub_retried MATCHES "changed=no")
  message(FATAL_ERROR "scrub apply/retry is not idempotent")
endif()

run_cli(0 repair_plan repair_plan_error fsck --repair)
foreach(required_text "action=fsck-repair destructive=yes"
                      "stable_id=" "NO_CHANGES_APPLIED")
  string(FIND "${repair_plan}" "${required_text}" found)
  if(found EQUAL -1)
    message(FATAL_ERROR "repair plan omitted: ${required_text}")
  endif()
endforeach()
string(REGEX MATCH "PLAN_HASH (sha256:[0-9a-f]+)" ignored "${repair_plan}")
set(repair_hash "${CMAKE_MATCH_1}")
run_cli(0 repair_applied repair_apply_error fsck --repair --apply "${repair_hash}")
if(NOT repair_applied MATCHES "changed=yes")
  message(FATAL_ERROR "repair plan did not apply: ${repair_applied}")
endif()

run_cli(3 stale_output stale_error scrub --apply
        sha256:0000000000000000000000000000000000000000000000000000000000000000)
if(NOT stale_error MATCHES "stale_plan.*current=sha256:")
  message(FATAL_ERROR "stale hash was not rejected with current identity")
endif()
