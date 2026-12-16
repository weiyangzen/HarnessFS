if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME client_supervisor
    TYPE STATIC_LIBRARY
    SOURCES supervisor.cc
    MODULE_DEPENDENCIES client_core platform_ports
  )
  target_include_directories(
    hfs_client_supervisor
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
