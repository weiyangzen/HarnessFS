include_guard(GLOBAL)

if(NOT DEFINED HFS_REPOSITORY_ROOT OR HFS_REPOSITORY_ROOT STREQUAL "")
  message(FATAL_ERROR "HFS_REPOSITORY_ROOT must be set before including HfsBuildEntry.cmake")
endif()
if(NOT DEFINED HFS_BUILD_TOOLS_DIR OR HFS_BUILD_TOOLS_DIR STREQUAL "")
  set(HFS_BUILD_TOOLS_DIR "${HFS_REPOSITORY_ROOT}/tools/build")
endif()

option(HFS_ENABLE_CPP "Configure registered C++20 modules" ON)
option(HFS_ENABLE_RUST "Configure registered independent Rust tools" OFF)
option(HFS_BUILD_TESTING "Configure registered unit tests" ON)

if(NOT HFS_ENABLE_CPP AND NOT HFS_ENABLE_RUST)
  message(FATAL_ERROR "at least one of HFS_ENABLE_CPP or HFS_ENABLE_RUST must be ON")
endif()

if(HFS_ENABLE_CPP)
  enable_language(CXX)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS OFF)
endif()

if(HFS_BUILD_TESTING)
  enable_testing()
endif()

include("${HFS_BUILD_TOOLS_DIR}/cmake/HfsDependencies.cmake")
include("${HFS_BUILD_TOOLS_DIR}/cmake/HfsModule.cmake")

hfs_load_dependency_lock("${HFS_BUILD_TOOLS_DIR}/dependencies.v1.json")
hfs_initialize_module_targets()
hfs_discover_modules()
hfs_finalize_modules()

if(HFS_BUILD_TESTING)
  find_program(HFS_PYTHON3_EXECUTABLE NAMES python3 REQUIRED)
  add_test(
    NAME build.module_boundaries
    COMMAND "${HFS_PYTHON3_EXECUTABLE}"
            "${HFS_BUILD_TOOLS_DIR}/verify_module_boundaries.py"
            --repo-root "${HFS_REPOSITORY_ROOT}"
            --milestone L0
            --json
  )
  set_tests_properties(build.module_boundaries
                       PROPERTIES LABELS "build-contract" TIMEOUT 120)
endif()

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  add_test(
    NAME build.registry_contract
    COMMAND "${CMAKE_COMMAND}"
            "-DHFS_SOURCE_ROOT=${HFS_REPOSITORY_ROOT}"
            -P "${HFS_BUILD_TOOLS_DIR}/tests/registry_contract_test.cmake"
  )
  set_tests_properties(build.registry_contract PROPERTIES LABELS "cpp;build-contract")

  add_test(
    NAME build.module_self_registration
    COMMAND "${CMAKE_COMMAND}"
            "-DHFS_SOURCE_ROOT=${HFS_REPOSITORY_ROOT}"
            "-DHFS_CMAKE_COMMAND=${CMAKE_COMMAND}"
            "-DHFS_TEST_ROOT=${CMAKE_CURRENT_BINARY_DIR}/self-registration"
            -P "${HFS_BUILD_TOOLS_DIR}/tests/self_registration_test.cmake"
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
            -P "${HFS_BUILD_TOOLS_DIR}/tests/rust_self_registration_test.cmake"
  )
  set_tests_properties(build.rust_tool_self_registration
                       PROPERTIES LABELS "rust;build-contract" TIMEOUT 120)
endif()
