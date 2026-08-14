if(NOT DEFINED HFS_C_COMPILER OR NOT DEFINED HFS_SOURCE_ROOT OR
   NOT DEFINED HFS_TEST_SOURCE OR NOT DEFINED HFS_TEST_BINARY)
  message(FATAL_ERROR "C11 ABI test is missing an input")
endif()

execute_process(
  COMMAND "${HFS_C_COMPILER}" -std=c11 -Wall -Wextra -Werror -pedantic-errors
          -I "${HFS_SOURCE_ROOT}/include" "${HFS_TEST_SOURCE}"
          -o "${HFS_TEST_BINARY}"
  RESULT_VARIABLE compile_result
  OUTPUT_VARIABLE compile_output
  ERROR_VARIABLE compile_error
)
if(NOT compile_result EQUAL 0)
  message(FATAL_ERROR "C11 ABI compile failed:\n${compile_output}${compile_error}")
endif()

execute_process(COMMAND "${HFS_TEST_BINARY}" RESULT_VARIABLE run_result)
if(NOT run_result EQUAL 0)
  message(FATAL_ERROR "C11 ABI executable failed: ${run_result}")
endif()
