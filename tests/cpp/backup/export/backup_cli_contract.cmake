if(NOT DEFINED HFS_CLI)
  message(FATAL_ERROR "HFS_CLI is required")
endif()
execute_process(
  COMMAND "${HFS_CLI}" backup create ssh://backup/harnessfs --sequence 42
          --incremental --plan
  RESULT_VARIABLE status
  OUTPUT_VARIABLE output
  ERROR_VARIABLE error
)
if(NOT status EQUAL 0)
  message(FATAL_ERROR "backup plan failed: ${status}\n${output}\n${error}")
endif()
foreach(required
    "NAMESPACE_SEQUENCE 42"
    "RECOVERY_BOUNDARY checkpoint-or-checkpoint-plus-exact-raft-tail"
    "INVENTORY complete-reachable-logical-graph-once"
    "SOURCE checksum-verified-replica-or-reconstructed-shards"
    "LIVE_CLUSTER_MUTATIONS none"
    "NO_CHANGES_APPLIED")
  string(FIND "${output}" "${required}" found)
  if(found EQUAL -1)
    message(FATAL_ERROR "backup plan omitted '${required}':\n${output}")
  endif()
endforeach()
