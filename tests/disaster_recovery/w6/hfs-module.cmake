if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  hfs_add_cpp_module(
    NAME disaster_w6_contract
    TYPE TEST
    SOURCES cell_scoped_dr_contract_test.cc
    MODULE_DEPENDENCIES
      restore_w6
      backup_w6
      restore_backup
      store_w6
      locator_w6
      store_target
      store_recovery
      store_index
      store_segment
      locator_journal
      platform_ports
      cluster
      format
      wal
      crypto
  )
  target_include_directories(
    hfs_disaster_w6_contract
    PRIVATE "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
