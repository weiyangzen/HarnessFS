if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME session_w6
    TYPE STATIC_LIBRARY
    SOURCES
      scoped_session_security.cc
    MODULE_DEPENDENCIES
      session
      crypto
      platform_ports
  )
  target_include_directories(
    hfs_session_w6
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
