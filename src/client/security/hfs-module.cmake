if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME client_security
    TYPE STATIC_LIBRARY
    SOURCES security.cc
    MODULE_DEPENDENCIES client_core client_namespace_ops
  )
  target_include_directories(
    hfs_client_security
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
