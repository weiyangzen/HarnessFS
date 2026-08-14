foreach(required HFS_CLI HFS_CMAKE_COMMAND)
  if(NOT DEFINED ${required} OR "${${required}}" STREQUAL "")
    message(FATAL_ERROR "${required} is required")
  endif()
endforeach()

function(run_cli expected output_variable error_variable)
  execute_process(
    COMMAND "${HFS_CLI}" ${ARGN}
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

run_cli(0 fifth fifth_error admit-node --operation join --identity storage-5
        --role storage --current-storage 4 --topology-epoch 19)
foreach(required_text "EDITION_DECISION enterprise_required"
                      "STORAGE current=4 proposed=5"
                      "EXTENSION absent" "PLAN_ONLY yes"
                      "NO_CHANGES_APPLIED")
  string(FIND "${fifth}" "${required_text}" found)
  if(found EQUAL -1)
    message(FATAL_ERROR "fifth-node CLI plan omitted ${required_text}:\n${fifth}")
  endif()
endforeach()

run_cli(0 client client_error admit-node --operation join --identity client-9
        --role client --current-storage 4)
if(NOT client MATCHES "EDITION_DECISION admitted.*STORAGE current=4 proposed=4")
  message(FATAL_ERROR "client incorrectly consumed the storage limit: ${client}")
endif()

run_cli(0 conversion conversion_error admit-node --operation convert
        --identity client-9 --role storage --current-storage 4)
if(NOT conversion MATCHES "EDITION_DECISION enterprise_required.*proposed=5")
  message(FATAL_ERROR "storage-role conversion bypassed the limit: ${conversion}")
endif()

run_cli(0 later later_error admit-node --operation join --identity storage-6
        --role storage --current-storage 5)
if(NOT later MATCHES "EDITION_DECISION enterprise_required.*proposed=6")
  message(FATAL_ERROR "later net expansion bypassed the CLI gate: ${later}")
endif()

run_cli(0 replacement replacement_error admit-node --operation replace
        --identity storage-new --role storage --current-storage 4
        --replace storage-2 --fenced)
if(NOT replacement MATCHES "EDITION_DECISION admitted.*proposed=4")
  message(FATAL_ERROR "one-for-one replacement was not admitted: ${replacement}")
endif()
