if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME control_contract
    TYPE TEST
    SOURCES control_contract_test.cc
    MODULE_DEPENDENCIES control
  )

  if(HFS_BUILD_TESTING)
    target_include_directories(
      hfs_control_contract
      PRIVATE "${HFS_REPOSITORY_ROOT}/include"
    )
  endif()

  hfs_add_cpp_module(
    NAME cli_command_contract
    TYPE TEST
    ROOT_RELATIVE
    SOURCES tests/cpp/cli/command_contract_test.cc src/cli/commands.cc
    MODULE_DEPENDENCIES control
  )

  if(HFS_BUILD_TESTING)
    target_include_directories(
      hfs_cli_command_contract
      PRIVATE "${HFS_REPOSITORY_ROOT}/include"
    )
  endif()
endif()

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  add_test(
    NAME cli.operator_integration
    COMMAND "${CMAKE_COMMAND}"
            "-DHFS_CLI=$<TARGET_FILE:hfs_hfs>"
            "-DHFS_TEST_ROOT=${CMAKE_CURRENT_BINARY_DIR}/cli-integration"
            "-DHFS_CMAKE_COMMAND=${CMAKE_COMMAND}"
            -P "${CMAKE_CURRENT_LIST_DIR}/cli_integration_test.cmake"
  )
  set_tests_properties(cli.operator_integration
                       PROPERTIES LABELS "cpp;cli;integration" TIMEOUT 60)
endif()
