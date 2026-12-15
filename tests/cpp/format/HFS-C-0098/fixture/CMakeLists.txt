cmake_minimum_required(VERSION 3.20)

project(HfsFormatProfileFixture LANGUAGES NONE)

if(NOT DEFINED HFS_SOURCE_ROOT OR HFS_SOURCE_ROOT STREQUAL "")
  message(FATAL_ERROR "HFS_SOURCE_ROOT is required")
endif()
if(NOT DEFINED HFS_FIXTURE_ENABLE_CPP)
  message(FATAL_ERROR "HFS_FIXTURE_ENABLE_CPP is required")
endif()

file(REAL_PATH "${HFS_SOURCE_ROOT}" HFS_REPOSITORY_ROOT)
set(HFS_ENABLE_CPP "${HFS_FIXTURE_ENABLE_CPP}")
set(HFS_ENABLE_RUST OFF)
set(HFS_BUILD_TESTING ON)

if(HFS_ENABLE_CPP)
  enable_language(CXX)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS OFF)
endif()
enable_testing()

include("${HFS_REPOSITORY_ROOT}/tools/build/cmake/HfsModule.cmake")
hfs_initialize_module_targets()

if(HFS_ENABLE_CPP)
  include("${HFS_REPOSITORY_ROOT}/tools/build/cmake/HfsDependencies.cmake")
  hfs_load_dependency_lock("${HFS_REPOSITORY_ROOT}/tools/build/dependencies.v1.json")
  set(HFS_ACTIVE_MODULE_DIRECTORY "${HFS_REPOSITORY_ROOT}/src/platform/crypto")
  include("${HFS_ACTIVE_MODULE_DIRECTORY}/hfs-module.cmake")
endif()

get_property(targets_before DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
set(HFS_ACTIVE_MODULE_DIRECTORY "${HFS_REPOSITORY_ROOT}/tests/cpp/format")
include("${HFS_ACTIVE_MODULE_DIRECTORY}/hfs-module.cmake")
get_property(targets_after DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)

if(NOT HFS_ENABLE_CPP)
  if(TARGET hfs_format OR TARGET hfs_format_contract OR TARGET hfs_format_v2_contract)
    message(FATAL_ERROR "format manifest created a target with C++ disabled")
  endif()
  if(NOT "${targets_after}" STREQUAL "${targets_before}")
    message(FATAL_ERROR
      "format manifest changed the target set with C++ disabled: "
      "before='${targets_before}', after='${targets_after}'")
  endif()
  get_property(registered_targets GLOBAL PROPERTY HFS_CPP_MODULE_TARGETS)
  if(registered_targets)
    message(FATAL_ERROR
      "format manifest registered C++ targets with C++ disabled: ${registered_targets}")
  endif()
  return()
endif()

hfs_finalize_modules()

function(assert_target_property target property expected)
  get_target_property(actual "${target}" "${property}")
  if(NOT "${actual}" STREQUAL "${expected}")
    message(FATAL_ERROR
      "${target} ${property}: expected '${expected}', got '${actual}'")
  endif()
endfunction()

if(NOT TARGET hfs_format OR NOT TARGET hfs_format_contract OR NOT TARGET hfs_format_v2_contract)
  message(FATAL_ERROR "format manifest omitted a C++-enabled contract target")
endif()

assert_target_property(hfs_format TYPE INTERFACE_LIBRARY)
assert_target_property(
  hfs_format INTERFACE_INCLUDE_DIRECTORIES "${HFS_REPOSITORY_ROOT}/include")
assert_target_property(hfs_format INTERFACE_COMPILE_FEATURES cxx_std_20)
assert_target_property(hfs_format HFS_MODULE_DEPENDENCIES crypto)
assert_target_property(hfs_format INTERFACE_LINK_LIBRARIES hfs_crypto)

assert_target_property(hfs_format_contract TYPE EXECUTABLE)
assert_target_property(
  hfs_format_contract SOURCES
  "${HFS_REPOSITORY_ROOT}/tests/cpp/format/format_contract_test.cc")
assert_target_property(hfs_format_contract HFS_MODULE_DEPENDENCIES format)
assert_target_property(hfs_format_contract LINK_LIBRARIES hfs_format)
assert_target_property(hfs_format_contract COMPILE_FEATURES cxx_std_20)

assert_target_property(hfs_format_v2_contract TYPE EXECUTABLE)
assert_target_property(
  hfs_format_v2_contract SOURCES
  "${HFS_REPOSITORY_ROOT}/tests/cpp/format/format_v2_contract_test.cc")
assert_target_property(hfs_format_v2_contract HFS_MODULE_DEPENDENCIES format)
assert_target_property(hfs_format_v2_contract LINK_LIBRARIES hfs_format)
assert_target_property(hfs_format_v2_contract COMPILE_FEATURES cxx_std_20)

get_property(registered_targets GLOBAL PROPERTY HFS_CPP_MODULE_TARGETS)
if(NOT "${registered_targets}" STREQUAL
   "hfs_crypto;hfs_format;hfs_format_contract;hfs_format_v2_contract")
  message(FATAL_ERROR
    "format manifest registration changed: ${registered_targets}")
endif()

get_target_property(build_dependencies hfs_cpp_build MANUALLY_ADDED_DEPENDENCIES)
if(NOT "${build_dependencies}" STREQUAL "hfs_crypto;hfs_format")
  message(FATAL_ERROR
    "format build aggregation changed: ${build_dependencies}")
endif()
get_target_property(test_dependencies hfs_cpp_tests MANUALLY_ADDED_DEPENDENCIES)
if(NOT "${test_dependencies}" STREQUAL "hfs_format_contract;hfs_format_v2_contract")
  message(FATAL_ERROR
    "format test aggregation changed: ${test_dependencies}")
endif()
