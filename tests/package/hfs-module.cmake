if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  hfs_add_cpp_module(
    NAME community_bootstrap_contract
    TYPE TEST
    SOURCES bootstrap_contract_test.cc
    MODULE_DEPENDENCIES community_bootstrap edition_membership
  )
  target_include_directories(
    hfs_community_bootstrap_contract
    PRIVATE "${HFS_REPOSITORY_ROOT}"
  )
  set_tests_properties(
    cpp.community_bootstrap_contract
    PROPERTIES LABELS "cpp;unit;package;Raft-fault" TIMEOUT 30
  )

  add_test(
    NAME cli.community_join_contract
    COMMAND "${CMAKE_COMMAND}"
            "-DHFS_CLI=$<TARGET_FILE:hfs_hfs>"
            -P "${HFS_ACTIVE_MODULE_DIRECTORY}/join_cli_contract_test.cmake"
  )
  set_tests_properties(
    cli.community_join_contract
    PROPERTIES LABELS "cpp;cli;package" TIMEOUT 30
  )

  add_test(
    NAME package.community_deb_contract
    COMMAND "${CMAKE_COMMAND}"
            "-DHFS_CLI=$<TARGET_FILE:hfs_hfs>"
            "-DHFS_DAEMON=$<TARGET_FILE:hfs_hfsd>"
            "-DHFS_PACKAGING=${HFS_REPOSITORY_ROOT}/packaging"
            "-DHFS_TEST_ROOT=${CMAKE_CURRENT_BINARY_DIR}/package-contract"
            "-DHFS_CMAKE_COMMAND=${CMAKE_COMMAND}"
            -P "${HFS_ACTIVE_MODULE_DIRECTORY}/package_contract_test.cmake"
  )
  set_tests_properties(
    package.community_deb_contract
    PROPERTIES LABELS "cpp;package;upgrade" TIMEOUT 120
  )
endif()
