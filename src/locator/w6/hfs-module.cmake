if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME locator_w6
    TYPE STATIC_LIBRARY
    SOURCES product_locator_journal.cc
    MODULE_DEPENDENCIES
      locator_journal
      platform_ports
      format
      wal
      crypto
  )
  target_include_directories(
    hfs_locator_w6
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
