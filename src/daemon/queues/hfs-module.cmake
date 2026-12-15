if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)

  hfs_add_cpp_module(
    NAME daemon_queues
    TYPE STATIC_LIBRARY
    SOURCES
      bounded_budget.cc
      bounded_queue_budget.cc
      memory_budget.cc
      buffer_pool.cc
      background_scheduler_budget.cc
    MODULE_DEPENDENCIES
      platform_ports
      cluster
  )
  target_include_directories(
    hfs_daemon_queues
    PUBLIC
      "${HFS_ACTIVE_MODULE_DIRECTORY}"
      "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(hfs_daemon_queues PUBLIC Threads::Threads)
endif()
