if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)

  hfs_add_cpp_module(
    NAME platform_ports
    TYPE STATIC_LIBRARY
    SOURCES
      port_types.cc
      port_validators.cc
    MODULE_DEPENDENCIES
      cluster
      wal
      crypto
  )
  target_include_directories(
    hfs_platform_ports
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(hfs_platform_ports PUBLIC Threads::Threads)
endif()
