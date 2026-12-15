if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)
  hfs_add_cpp_module(
    NAME rpc_tls
    TYPE STATIC_LIBRARY
    SOURCES
      tls.cc
      mtls_socket.cc
    MODULE_DEPENDENCIES
      rpc_frame
      rpc_service
      rpc_version
      crypto
    LOCKED_DEPENDENCIES openssl
  )
  target_include_directories(
    hfs_rpc_tls
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  if(NOT TARGET OpenSSL::SSL)
    message(FATAL_ERROR "locked dependency 'openssl' did not provide OpenSSL::SSL")
  endif()
  target_link_libraries(hfs_rpc_tls PUBLIC OpenSSL::SSL Threads::Threads)
endif()
