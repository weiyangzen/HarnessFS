cmake_minimum_required(VERSION 3.20)

foreach(required GENERATOR CARGO MANIFEST TARGET_DIR WORK_DIR)
  if(NOT DEFINED ${required} OR "${${required}}" STREQUAL "")
    message(FATAL_ERROR "${required} is required")
  endif()
endforeach()

file(REMOVE_RECURSE "${WORK_DIR}")
file(MAKE_DIRECTORY "${WORK_DIR}")

execute_process(
  COMMAND "${GENERATOR}" --output-dir "${WORK_DIR}"
  RESULT_VARIABLE generator_result
  OUTPUT_VARIABLE generator_output
  ERROR_VARIABLE generator_error
)
if(NOT generator_result EQUAL 0)
  message(FATAL_ERROR
    "failover history generator failed (${generator_result})\n${generator_output}${generator_error}")
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env
          CARGO_NET_OFFLINE=true LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=0
          "${CARGO}" run --manifest-path "${MANIFEST}" --locked --offline
          --target-dir "${TARGET_DIR}" -- "${WORK_DIR}"
  RESULT_VARIABLE checker_result
  OUTPUT_VARIABLE checker_output
  ERROR_VARIABLE checker_error
)
if(NOT checker_result EQUAL 0)
  message(FATAL_ERROR
    "linearizability checker failed (${checker_result})\n${checker_output}${checker_error}")
endif()

if(NOT checker_output MATCHES
   "validated 8 Community failover histories: 32 linearized mutations, 8 lost-reply retries, 30 refused mutations, 8 denied cached writes")
  message(FATAL_ERROR "unexpected checker summary: ${checker_output}")
endif()

message(STATUS "${generator_output}${checker_output}")
