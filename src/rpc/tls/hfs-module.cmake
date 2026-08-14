if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME rpc_tls
    TYPE STATIC_LIBRARY
    SOURCES tls.cc
    MODULE_DEPENDENCIES rpc_frame rpc_service rpc_version
  )
  target_include_directories(
    hfs_rpc_tls
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
