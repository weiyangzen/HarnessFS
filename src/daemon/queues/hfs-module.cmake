if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME daemon_queues
    TYPE STATIC_LIBRARY
    SOURCES bounded_budget.cc
  )
  target_include_directories(
    hfs_daemon_queues
    PUBLIC "${HFS_ACTIVE_MODULE_DIRECTORY}"
  )
endif()
