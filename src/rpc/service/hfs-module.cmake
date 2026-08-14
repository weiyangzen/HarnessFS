if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME rpc_service
    TYPE STATIC_LIBRARY
    SOURCES service.cc
    MODULE_DEPENDENCIES rpc_frame rpc_version
  )
  target_include_directories(
    hfs_rpc_service
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
