if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME store_target
    TYPE STATIC_LIBRARY
    SOURCES storage_target.cc
    MODULE_DEPENDENCIES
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
    hfs_store_target
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
