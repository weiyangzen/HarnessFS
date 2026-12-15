if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME session
    TYPE STATIC_LIBRARY
    SOURCES session.cc
    MODULE_DEPENDENCIES crypto wal platform_ports
  )
  target_include_directories(
    hfs_session
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
