if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME security_ca
    TYPE STATIC_LIBRARY
    SOURCES ca.cc
    MODULE_DEPENDENCIES platform_ports crypto rpc_tls
    LOCKED_DEPENDENCIES openssl
  )
  target_include_directories(
    hfs_security_ca
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
