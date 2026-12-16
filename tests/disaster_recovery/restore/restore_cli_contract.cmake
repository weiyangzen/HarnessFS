foreach(required HFS_CLI HFS_RUNNER)
  if(NOT DEFINED ${required} OR "${${required}}" STREQUAL "")
    message(FATAL_ERROR "${required} is required")
  endif()
endforeach()

execute_process(
  COMMAND "${HFS_CLI}" restore verify ssh://backup/harnessfs --plan
  RESULT_VARIABLE verify_status
  OUTPUT_VARIABLE verify_output
  ERROR_VARIABLE verify_error
)
if(NOT verify_status EQUAL 0)
  message(FATAL_ERROR "restore verify plan failed: ${verify_error}")
endif()
foreach(required "newest-unique-valid-signed-full-plus-incrementals"
                 "checkpoint,exact-raft-tail,namespace,manifest,content"
                 "identities,format-features,policy-catalog"
                 "FAILURE_MODE fail-closed" "NO_CHANGES_APPLIED")
  string(FIND "${verify_output}" "${required}" found)
  if(found EQUAL -1)
    message(FATAL_ERROR "restore verify plan omitted '${required}'")
  endif()
endforeach()

execute_process(
  COMMAND "${HFS_CLI}" restore bootstrap s3://backup/harnessfs --topology 4
          --force-new-cluster --plan
  RESULT_VARIABLE bootstrap_status
  OUTPUT_VARIABLE bootstrap_output
  ERROR_VARIABLE bootstrap_error
)
if(NOT bootstrap_status EQUAL 0)
  message(FATAL_ERROR "restore bootstrap plan failed: ${bootstrap_error}")
endif()
foreach(required "TARGET empty-cluster-required"
                 "fence-source,rotate-uuid-epoch-keys"
                 "STALE_AUTHORITY reject-old-epoch-credentials-and-delayed-requests"
                 "maximum-measured-schedule-gap<=86400s"
                 "RPO_RTO publish-measured-seconds")
  string(FIND "${bootstrap_output}" "${required}" found)
  if(found EQUAL -1)
    message(FATAL_ERROR "restore bootstrap plan omitted '${required}'")
  endif()
endforeach()

execute_process(
  COMMAND "${HFS_RUNNER}" --backup-completed 1000 --disaster-declared 4600
          --restore-started 4700 --serving 5000 --maximum-schedule-gap 86400
  RESULT_VARIABLE runner_status
  OUTPUT_VARIABLE runner_output
  ERROR_VARIABLE runner_error
)
if(NOT runner_status EQUAL 0)
  message(FATAL_ERROR "disaster recovery runner failed: ${runner_error}")
endif()
foreach(required "RPO_SECONDS 3600" "RPO_TARGET_SECONDS 86400"
                 "MAXIMUM_SCHEDULE_GAP_SECONDS 86400" "RTO_SECONDS 300"
                 "RPO_TARGET_MET yes" "PUBLISHED yes")
  string(FIND "${runner_output}" "${required}" found)
  if(found EQUAL -1)
    message(FATAL_ERROR "runner omitted '${required}'")
  endif()
endforeach()

execute_process(
  COMMAND "${HFS_RUNNER}" --backup-completed 1000 --disaster-declared 87401
          --restore-started 87500 --serving 88000 --maximum-schedule-gap 86401
  RESULT_VARIABLE missed_status
  OUTPUT_VARIABLE missed_output
)
if(NOT missed_status EQUAL 1 OR NOT missed_output MATCHES "RPO_TARGET_MET no")
  message(FATAL_ERROR "runner did not fail a missed 24-hour RPO gate")
endif()

execute_process(
  COMMAND "${HFS_RUNNER}" --backup-completed 1000 --disaster-declared 87401
          --restore-started 87500 --serving 88000 --maximum-schedule-gap 86401
          --acknowledge-rpo-breach
  RESULT_VARIABLE ack_status
  OUTPUT_VARIABLE ack_output
)
if(NOT ack_status EQUAL 0 OR NOT ack_output MATCHES "RPO_TARGET_MET no")
  message(FATAL_ERROR "runner did not allow acknowledged RPO breach telemetry")
endif()
