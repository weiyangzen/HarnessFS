if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME security_ca
    TYPE STATIC_LIBRARY
    SOURCES ca.cc
    MODULE_DEPENDENCIES raft_core rpc_tls
  )
  target_include_directories(
    hfs_security_ca
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
