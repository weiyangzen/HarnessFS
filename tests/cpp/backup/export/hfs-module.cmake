hfs_add_cpp_module(
  NAME backup_export_contract
  TYPE TEST
  SOURCES backup_export_contract_test.cc
  MODULE_DEPENDENCIES backup_repository backup_sink backup_chain backup_export
                      backup_inventory platform_ports wal crypto
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.backup_export_contract
    PROPERTIES LABELS "cpp;unit;backup;export;disaster-recovery" TIMEOUT 30
  )
  add_test(
    NAME cpp.backup_cli_contract
    COMMAND "${CMAKE_COMMAND}"
            "-DHFS_CLI=$<TARGET_FILE:hfs_hfs>"
            -P "${HFS_ACTIVE_MODULE_DIRECTORY}/backup_cli_contract.cmake"
  )
  set_tests_properties(
    cpp.backup_cli_contract
    PROPERTIES LABELS "cpp;unit;backup;cli;plan-first" TIMEOUT 30
  )
endif()
