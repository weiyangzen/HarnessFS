if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  hfs_add_cpp_module(
    NAME store_w6_contract
    TYPE TEST
    SOURCES product_layout_store_contract_test.cc
    MODULE_DEPENDENCIES
      store_w6
      locator_w6
      store_target
      store_recovery
      store_index
      store_segment
      locator_journal
      platform_ports
      format
      wal
      crypto
  )
  target_include_directories(
    hfs_store_w6_contract
    PRIVATE "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
