hfs_add_cpp_module(
  NAME backup_chain_sink_contract
  TYPE TEST
  SOURCES backup_chain_sink_contract_test.cc
  MODULE_DEPENDENCIES backup_sink backup_chain backup_export backup_inventory
                      platform_ports wal crypto
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.backup_chain_sink_contract
    PROPERTIES LABELS "cpp;unit;backup;chain;sink;disaster-recovery" TIMEOUT 30
  )
endif()
