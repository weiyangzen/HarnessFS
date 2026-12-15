if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME capability_fencing
    TYPE STATIC_LIBRARY
    SOURCES fencing.cc
    MODULE_DEPENDENCIES capability_token crypto wal platform_ports
  )
  target_include_directories(
    hfs_capability_fencing
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
