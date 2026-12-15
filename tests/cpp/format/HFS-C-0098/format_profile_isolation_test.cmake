cmake_minimum_required(VERSION 3.20)

foreach(required HFS_SOURCE_ROOT HFS_CMAKE_COMMAND HFS_TEST_ROOT)
  if(NOT DEFINED ${required} OR "${${required}}" STREQUAL "")
    message(FATAL_ERROR "${required} is required")
  endif()
endforeach()

file(REMOVE_RECURSE "${HFS_TEST_ROOT}")

set(fixture_source "${HFS_SOURCE_ROOT}/tests/cpp/format/HFS-C-0098/fixture")
foreach(profile cpp-disabled cpp-enabled)
  if(profile STREQUAL "cpp-enabled")
    set(enable_cpp ON)
  else()
    set(enable_cpp OFF)
  endif()
  set(profile_build "${HFS_TEST_ROOT}/${profile}")
  execute_process(
    COMMAND "${HFS_CMAKE_COMMAND}"
            -S "${fixture_source}"
            -B "${profile_build}"
            "-DHFS_SOURCE_ROOT=${HFS_SOURCE_ROOT}"
            "-DHFS_FIXTURE_ENABLE_CPP=${enable_cpp}"
    RESULT_VARIABLE configure_result
    OUTPUT_VARIABLE configure_output
    ERROR_VARIABLE configure_error
  )
  if(NOT configure_result EQUAL 0)
    message(FATAL_ERROR
      "format ${profile} contract failed to configure:\n"
      "${configure_output}${configure_error}")
  endif()
endforeach()

execute_process(
  COMMAND "${HFS_CMAKE_COMMAND}" --build "${HFS_TEST_ROOT}/cpp-enabled"
          --target hfs_format_contract hfs_format_v2_contract
  RESULT_VARIABLE build_result
  OUTPUT_VARIABLE build_output
  ERROR_VARIABLE build_error
)
if(NOT build_result EQUAL 0)
  message(FATAL_ERROR
    "format C++-enabled contract failed to build:\n${build_output}${build_error}")
endif()
