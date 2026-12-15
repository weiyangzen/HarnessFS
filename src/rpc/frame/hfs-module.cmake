if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME rpc_frame
    TYPE STATIC_LIBRARY
    SOURCES frame.cc
    MODULE_DEPENDENCIES crypto rpc_version
  )
  target_include_directories(
    hfs_rpc_frame
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
