if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME rpc_version
    TYPE STATIC_LIBRARY
    SOURCES version.cc
  )
  target_include_directories(
    hfs_rpc_version
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
