hfs_add_cpp_module(
  NAME disaster_restore_contract
  TYPE TEST
  SOURCES restore_contract_test.cc
  MODULE_DEPENDENCIES restore backup_sink backup_chain backup_export
                      backup_inventory
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  target_include_directories(
    hfs_disaster_restore_contract
    PRIVATE "${HFS_REPOSITORY_ROOT}/include"
  )
  set_tests_properties(
    cpp.disaster_restore_contract
    PROPERTIES LABELS "cpp;unit;restore;disaster-recovery;fencing-fault"
               TIMEOUT 60
  )
  add_test(
    NAME cpp.disaster_restore_cli_contract
    COMMAND "${CMAKE_COMMAND}"
            "-DHFS_CLI=$<TARGET_FILE:hfs_hfs>"
            "-DHFS_RUNNER=$<TARGET_FILE:hfs_disaster_recovery_runner>"
            -P "${HFS_ACTIVE_MODULE_DIRECTORY}/restore_cli_contract.cmake"
  )
  set_tests_properties(
    cpp.disaster_restore_cli_contract
    PROPERTIES LABELS "cpp;unit;restore;cli;disaster-recovery" TIMEOUT 30
  )
endif()
