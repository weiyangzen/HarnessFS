if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  add_test(
    NAME acceptance.m4_fast_path
    COMMAND "${CMAKE_COMMAND}"
            "-DHFS_CTEST_COMMAND=${CMAKE_CTEST_COMMAND}"
            "-DHFS_TEST_DIRECTORY=${CMAKE_BINARY_DIR}"
            "-DHFS_SOURCE_ROOT=${HFS_REPOSITORY_ROOT}"
            -P "${HFS_ACTIVE_MODULE_DIRECTORY}/m4_fast_path_contract.cmake"
  )
  set_tests_properties(
    acceptance.m4_fast_path
    PROPERTIES LABELS "cpp;integration;community-production;fast-path"
               TIMEOUT 120
  )
endif()
