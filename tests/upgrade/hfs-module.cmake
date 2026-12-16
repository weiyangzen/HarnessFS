if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  hfs_add_cpp_module(
    NAME community_upgrade_contract
    TYPE TEST
    SOURCES community_upgrade_contract_test.cc
    MODULE_DEPENDENCIES community_upgrade format
  )
  target_include_directories(
    hfs_community_upgrade_contract
    PRIVATE "${HFS_REPOSITORY_ROOT}"
  )

  hfs_add_cpp_module(
    NAME community_upgrade_fault_matrix
    TYPE TEST
    SOURCES community_upgrade_fault_matrix_test.cc
    MODULE_DEPENDENCIES community_upgrade
  )
  target_include_directories(
    hfs_community_upgrade_fault_matrix
    PRIVATE "${HFS_REPOSITORY_ROOT}"
  )

  hfs_add_cpp_module(
    NAME rolling_upgrade_v2_simulation
    TYPE TEST
    SOURCES rolling_upgrade_v2_simulation_test.cc
    MODULE_DEPENDENCIES upgrade format platform_ports
  )
  target_include_directories(
    hfs_rolling_upgrade_v2_simulation
    PRIVATE
      "${HFS_REPOSITORY_ROOT}"
      "${HFS_REPOSITORY_ROOT}/include"
  )

  set_tests_properties(
    cpp.community_upgrade_contract
    PROPERTIES LABELS "cpp;upgrade;compatibility;rollback" TIMEOUT 30
  )
  set_tests_properties(
    cpp.community_upgrade_fault_matrix
    PROPERTIES
      LABELS "cpp;fault;upgrade;version-skew;rollback;snapshot;gc"
      TIMEOUT 60
  )
  set_tests_properties(
    cpp.rolling_upgrade_v2_simulation
    PROPERTIES
      LABELS "cpp;upgrade;version-skew;rollback;feature-gate"
      TIMEOUT 60
  )
  add_test(
    NAME cpp.community_upgrade_cli_contract
    COMMAND "${CMAKE_COMMAND}"
            "-DHFS_CLI=$<TARGET_FILE:hfs_hfs>"
            -P "${HFS_ACTIVE_MODULE_DIRECTORY}/upgrade_cli_contract_test.cmake"
  )
  set_tests_properties(
    cpp.community_upgrade_cli_contract
    PROPERTIES LABELS "cpp;upgrade;cli" TIMEOUT 30
  )
endif()
