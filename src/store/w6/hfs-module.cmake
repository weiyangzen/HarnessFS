if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME store_w6
    TYPE STATIC_LIBRARY
    SOURCES product_layout_store.cc
    MODULE_DEPENDENCIES
      store_target
      store_recovery
      store_index
      store_segment
      locator_w6
      locator_journal
      platform_ports
      format
      wal
      crypto
  )
  target_include_directories(
    hfs_store_w6
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
