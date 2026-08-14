if(NOT EXISTS "${HFS_CLI}")
  message(FATAL_ERROR "hfs CLI is missing: ${HFS_CLI}")
endif()

execute_process(
  COMMAND "${HFS_CLI}" upgrade ./harnessfs-community.deb --canary node-3
  RESULT_VARIABLE result
  OUTPUT_VARIABLE output
  ERROR_VARIABLE error
)
if(NOT result EQUAL 0)
  message(FATAL_ERROR "upgrade plan failed (${result}): ${error}")
endif()
foreach(required
    "UPGRADE_PLAN Community"
    "SOURCE 1.0"
    "TARGET 1.1"
    "WIRE_DURING_SKEW 1.0"
    "FORMAT_GATE automatic=no all-nodes-required=yes"
    "ROLLBACK_WINDOW open"
    "PLAN_ONLY yes"
    "NO_CHANGES_APPLIED")
  string(FIND "${output}" "${required}" found)
  if(found EQUAL -1)
    message(FATAL_ERROR "upgrade output omitted '${required}': ${output}")
  endif()
endforeach()

execute_process(
  COMMAND "${HFS_CLI}" upgrade ./harnessfs-community.deb node-3
  RESULT_VARIABLE invalid_result
  OUTPUT_VARIABLE invalid_output
  ERROR_VARIABLE invalid_error
)
if(NOT invalid_result EQUAL 2 OR NOT invalid_error MATCHES "usage: hfs upgrade")
  message(FATAL_ERROR
          "malformed upgrade request did not fail closed: ${invalid_result} ${invalid_output} ${invalid_error}")
endif()
