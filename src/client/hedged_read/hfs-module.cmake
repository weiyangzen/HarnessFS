if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)
  hfs_add_cpp_module(
    NAME client_hedged_read
    TYPE STATIC_LIBRARY
    SOURCES hedged_read.cc
    MODULE_DEPENDENCIES platform_ports
  )
  target_include_directories(
    hfs_client_hedged_read
    PUBLIC
      "${HFS_REPOSITORY_ROOT}/src/client/hedged_read"
      "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(hfs_client_hedged_read PUBLIC Threads::Threads)
endif()
