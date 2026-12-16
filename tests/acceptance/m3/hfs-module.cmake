if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  add_test(
    NAME acceptance.community_production
    COMMAND "${CMAKE_COMMAND}"
            "-DHFS_CTEST_COMMAND=${CMAKE_CTEST_COMMAND}"
            "-DHFS_TEST_DIRECTORY=${CMAKE_BINARY_DIR}"
            "-DHFS_SOURCE_ROOT=${HFS_REPOSITORY_ROOT}"
            "-DHFS_TEST_ROOT=${CMAKE_BINARY_DIR}/community-production"
            -P "${HFS_ACTIVE_MODULE_DIRECTORY}/community_production_contract.cmake"
  )
  set_tests_properties(
    acceptance.community_production
    PROPERTIES LABELS "cpp;integration;community-production" TIMEOUT 600 SKIP_RETURN_CODE 77
  )
endif()
