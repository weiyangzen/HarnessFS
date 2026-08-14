cmake_minimum_required(VERSION 3.20)

foreach(required HFS_SOURCE_ROOT HFS_CMAKE_COMMAND HFS_TEST_ROOT)
  if(NOT DEFINED ${required} OR "${${required}}" STREQUAL "")
    message(FATAL_ERROR "${required} is required")
  endif()
endforeach()

file(REMOVE_RECURSE "${HFS_TEST_ROOT}")
file(MAKE_DIRECTORY "${HFS_TEST_ROOT}/source")
file(COPY "${HFS_SOURCE_ROOT}/tools" DESTINATION "${HFS_TEST_ROOT}/source")
file(COPY "${HFS_SOURCE_ROOT}/src" DESTINATION "${HFS_TEST_ROOT}/source")
file(COPY "${HFS_SOURCE_ROOT}/tests" DESTINATION "${HFS_TEST_ROOT}/source")

set(fixture_source "${HFS_TEST_ROOT}/source")
set(shared_build_file "${fixture_source}/tools/build/CMakeLists.txt")
file(SHA256 "${shared_build_file}" hash_before)
file(MAKE_DIRECTORY "${fixture_source}/src/fixture_probe")
file(WRITE "${fixture_source}/src/fixture_probe/hfs-module.cmake" [=[
hfs_add_cpp_module(
  NAME fixture_probe
  TYPE EXECUTABLE
  SOURCES fixture_probe.cc
)
]=])
file(WRITE "${fixture_source}/src/fixture_probe/fixture_probe.cc" [=[
#include <span>
int main() {
  constexpr int values[] = {1, 2, 3};
  return std::span{values}.size() == 3 ? 0 : 1;
}
]=])

execute_process(
  COMMAND "${HFS_CMAKE_COMMAND}" -S "${fixture_source}/tools/build"
          -B "${HFS_TEST_ROOT}/build" -DHFS_ENABLE_CPP=ON
          -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=OFF
  RESULT_VARIABLE configure_result
)
if(NOT configure_result EQUAL 0)
  message(FATAL_ERROR "item-local self-registration fixture did not configure")
endif()
execute_process(
  COMMAND "${HFS_CMAKE_COMMAND}" --build "${HFS_TEST_ROOT}/build"
          --target hfs_fixture_probe
  RESULT_VARIABLE build_result
)
if(NOT build_result EQUAL 0)
  message(FATAL_ERROR "self-registered fixture target did not build")
endif()
execute_process(
  COMMAND "${HFS_TEST_ROOT}/build/hfs_fixture_probe"
  RESULT_VARIABLE run_result
)
if(NOT run_result EQUAL 0)
  message(FATAL_ERROR "self-registered fixture target did not run")
endif()
file(SHA256 "${shared_build_file}" hash_after)
if(NOT hash_before STREQUAL hash_after)
  message(FATAL_ERROR "self-registration modified a shared build file")
endif()
