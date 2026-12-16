if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME client_statfs
    TYPE STATIC_LIBRARY
    SOURCES statfs.cc
    MODULE_DEPENDENCIES client_core cluster platform_ports
  )
  target_include_directories(
    hfs_client_statfs
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
