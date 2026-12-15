if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME capability_token
    TYPE STATIC_LIBRARY
    SOURCES token.cc
    MODULE_DEPENDENCIES security_ca session crypto wal format platform_ports
  )
  target_include_directories(
    hfs_capability_token
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
