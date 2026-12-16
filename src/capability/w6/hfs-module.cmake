if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME capability_w6
    TYPE STATIC_LIBRARY
    SOURCES
      wave6_security.cc
    MODULE_DEPENDENCIES
      session_w6
      capability_token
      capability_authorization
      session
      crypto
      wal
      cluster
      platform_ports
      security_ca
  )
  target_include_directories(
    hfs_capability_w6
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
