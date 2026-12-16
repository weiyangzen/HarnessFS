if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME client_namespace_ops
    TYPE STATIC_LIBRARY
    SOURCES namespace_ops.cc
    MODULE_DEPENDENCIES client_core cluster platform_ports
  )
  target_include_directories(
    hfs_client_namespace_ops
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
