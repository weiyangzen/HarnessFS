if(NOT DEFINED HFS_PG_COMPILE OR NOT EXISTS "${HFS_PG_COMPILE}")
  message(FATAL_ERROR "HFS_PG_COMPILE must name the built compiler")
endif()

function(run_success output_variable)
  execute_process(
    COMMAND "${HFS_PG_COMPILE}" ${ARGN}
    RESULT_VARIABLE status
    OUTPUT_VARIABLE output
    ERROR_VARIABLE error
  )
  if(NOT status EQUAL 0)
    message(FATAL_ERROR "pg compiler failed (${status}): ${error}\n${output}")
  endif()
  set("${output_variable}" "${output}" PARENT_SCOPE)
endfunction()

run_success(
  community_a
  --policy raid5
  --device node-b:disk-b:100
  --device node-a:disk-a1:30
  --device node-a:disk-a0:70
)
run_success(
  community_b
  --device node-a:disk-a0:70
  --policy raid5
  --device node-a:disk-a1:30
  --device node-b:disk-b:100
)
if(NOT community_a STREQUAL community_b)
  message(FATAL_ERROR "equivalent reordered topologies were not deterministic")
endif()
foreach(required
    "\"format\": \"REP2\""
    "\"calculation_only\": false"
    "\"community_membership_registry\": true"
    "\"community_runtime_certified\": true")
  string(FIND "${community_a}" "${required}" found)
  if(found EQUAL -1)
    message(FATAL_ERROR "Community output omitted ${required}")
  endif()
endforeach()

run_success(
  planning
  --policy raid6
  --nodes 9
  --per-node-bytes 1000
)
foreach(required
    "\"format\": \"4+2\""
    "\"calculation_only\": true"
    "\"community_membership_registry\": false"
    "\"community_runtime_certified\": false"
    "\"community_release_certified\": false"
    "\"service_certified\": false"
    "\"ha_certified\": false"
    "\"repair_certified\": false")
  string(FIND "${planning}" "${required}" found)
  if(found EQUAL -1)
    message(FATAL_ERROR "plan-only output omitted ${required}")
  endif()
endforeach()

execute_process(
  COMMAND "${HFS_PG_COMPILE}" --policy raid6 --node-capacities 10,10
  RESULT_VARIABLE rejected_status
  OUTPUT_VARIABLE rejected
  ERROR_VARIABLE rejected_error
)
if(NOT rejected_status EQUAL 2)
  message(FATAL_ERROR "unavailable two-node raid6 was not rejected")
endif()
foreach(required
    "\"status\": \"rejected\""
    "\"reason\": \"policy_unavailable\""
    "\"community_runtime_certified\": false"
    "\"service_certified\": false"
    "\"ha_certified\": false"
    "\"repair_certified\": false")
  string(FIND "${rejected}" "${required}" found)
  if(found EQUAL -1)
    message(FATAL_ERROR "rejected output omitted ${required}")
  endif()
endforeach()
