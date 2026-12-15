if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)
  hfs_add_cpp_module(
    NAME metrics
    TYPE STATIC_LIBRARY
    SOURCES observability.cc
    MODULE_DEPENDENCIES platform_ports cluster
  )
  target_include_directories(
    hfs_metrics
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(hfs_metrics PUBLIC Threads::Threads)
endif()
