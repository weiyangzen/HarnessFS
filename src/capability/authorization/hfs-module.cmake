if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME capability_authorization
    TYPE STATIC_LIBRARY
    SOURCES authorization.cc
    MODULE_DEPENDENCIES capability_token session crypto wal platform_ports security_ca
  )
  target_include_directories(
    hfs_capability_authorization
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
