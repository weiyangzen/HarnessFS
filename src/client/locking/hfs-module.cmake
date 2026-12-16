if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME client_locking
    TYPE STATIC_LIBRARY
    SOURCES locking.cc
    MODULE_DEPENDENCIES client_core platform_ports
  )
  target_include_directories(
    hfs_client_locking
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
