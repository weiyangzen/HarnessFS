foreach(required HFS_CLI)
  if(NOT DEFINED ${required} OR "${${required}}" STREQUAL "")
    message(FATAL_ERROR "${required} is required")
  endif()
endforeach()

function(run_join role count expected)
  execute_process(
    COMMAND "${HFS_CLI}" join 10.42.0.12 --token redacted-token
            --disk /dev/nvme1n1 --identity test-${role}-${count}
            --role ${role} --current-storage ${count} --plan
    RESULT_VARIABLE status OUTPUT_VARIABLE output ERROR_VARIABLE error
  )
  if(NOT status EQUAL 0 OR
     NOT output MATCHES "EDITION_DECISION ${expected}" OR
     NOT output MATCHES "PLAN_ONLY yes" OR
     NOT output MATCHES "NO_CHANGES_APPLIED" OR
     output MATCHES "redacted-token")
    message(FATAL_ERROR
      "join CLI contract failed: status=${status} stdout=${output} stderr=${error}")
  endif()
endfunction()

run_join(storage 1 admitted)
run_join(storage 2 admitted)
run_join(storage 3 admitted)
run_join(storage 4 enterprise_required)
run_join(client 4 admitted)
run_join(witness 4 admitted)

execute_process(
  COMMAND "${HFS_CLI}" join 10.42.0.15 --token ignored --disk /dev/nvme4n1
          --identity storage-5 --role storage --current-storage 4
          --apply edition-plan-v1:stale
  RESULT_VARIABLE denied_apply OUTPUT_VARIABLE denied_output
  ERROR_VARIABLE denied_error
)
if(NOT denied_apply EQUAL 0 OR
   NOT denied_output MATCHES "EDITION_DECISION enterprise_required" OR
   NOT denied_output MATCHES "NO_CHANGES_APPLIED")
  message(FATAL_ERROR "fifth-node apply did not remain plan-only")
endif()
