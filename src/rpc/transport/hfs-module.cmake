if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME rpc_transport
    TYPE STATIC_LIBRARY
    SOURCES transport.cc
    MODULE_DEPENDENCIES daemon_queues rpc_frame rpc_version
  )
  target_include_directories(
    hfs_rpc_transport
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
