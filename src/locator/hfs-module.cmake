if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME locator_journal
    TYPE STATIC_LIBRARY
    SOURCES journal.cc
    MODULE_DEPENDENCIES format wal crypto platform_ports
  )
  target_include_directories(
    hfs_locator_journal
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
