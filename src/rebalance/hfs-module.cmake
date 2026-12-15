if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME rebalance
    TYPE STATIC_LIBRARY
    SOURCES rebalance.cc
    MODULE_DEPENDENCIES locator_journal format wal crypto platform_ports
  )
  target_include_directories(
    hfs_rebalance
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
