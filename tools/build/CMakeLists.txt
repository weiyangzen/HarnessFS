cmake_minimum_required(VERSION 3.20)

project(HarnessFS VERSION 0.1.0 LANGUAGES NONE)

option(HFS_ENABLE_CPP "Configure registered C++20 modules" ON)
option(HFS_ENABLE_RUST "Configure registered independent Rust tools" OFF)
option(HFS_BUILD_TESTING "Configure registered unit tests" ON)

if(NOT HFS_ENABLE_CPP AND NOT HFS_ENABLE_RUST)
  message(FATAL_ERROR "at least one of HFS_ENABLE_CPP or HFS_ENABLE_RUST must be ON")
endif()

get_filename_component(HFS_REPOSITORY_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
set(HFS_REPOSITORY_ROOT "${HFS_REPOSITORY_ROOT}" CACHE INTERNAL
    "HarnessFS repository root")

if(HFS_ENABLE_CPP)
  enable_language(CXX)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS OFF)
endif()

if(HFS_BUILD_TESTING)
  enable_testing()
endif()

include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/HfsDependencies.cmake")
include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/HfsModule.cmake")

hfs_load_dependency_lock("${CMAKE_CURRENT_SOURCE_DIR}/dependencies.v1.json")
hfs_initialize_module_targets()
hfs_discover_modules()
hfs_finalize_modules()

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  add_test(
    NAME build.registry_contract
    COMMAND "${CMAKE_COMMAND}"
            "-DHFS_SOURCE_ROOT=${HFS_REPOSITORY_ROOT}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/registry_contract_test.cmake"
  )
  set_tests_properties(build.registry_contract PROPERTIES LABELS "cpp;build-contract")

  add_test(
    NAME build.module_self_registration
    COMMAND "${CMAKE_COMMAND}"
            "-DHFS_SOURCE_ROOT=${HFS_REPOSITORY_ROOT}"
            "-DHFS_CMAKE_COMMAND=${CMAKE_COMMAND}"
            "-DHFS_TEST_ROOT=${CMAKE_CURRENT_BINARY_DIR}/self-registration"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/self_registration_test.cmake"
  )
  set_tests_properties(build.module_self_registration
                       PROPERTIES LABELS "cpp;build-contract" TIMEOUT 120)
endif()

if(HFS_ENABLE_RUST AND HFS_BUILD_TESTING)
  add_test(
    NAME build.rust_tool_self_registration
    COMMAND "${CMAKE_COMMAND}"
            "-DHFS_SOURCE_ROOT=${HFS_REPOSITORY_ROOT}"
            "-DHFS_CMAKE_COMMAND=${CMAKE_COMMAND}"
            "-DHFS_TEST_ROOT=${CMAKE_CURRENT_BINARY_DIR}/rust-self-registration"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/rust_self_registration_test.cmake"
  )
  set_tests_properties(build.rust_tool_self_registration
                       PROPERTIES LABELS "rust;build-contract" TIMEOUT 120)
endif()
