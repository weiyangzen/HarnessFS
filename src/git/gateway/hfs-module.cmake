if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)
  find_package(ZLIB REQUIRED)
  hfs_add_cpp_module(
    NAME git_gateway
    TYPE STATIC_LIBRARY
    SOURCES
      sshd_and_stdio_adapter.cc
      smart_http_gateway.cc
    MODULE_DEPENDENCIES
      git_fetch
      git_pack
      git_receive
      git_ingest
      git_policy
      git_review
      git_publication
      git_oid
      git_tree
      platform_ports
      cluster
      crypto
    LOCKED_DEPENDENCIES openssl
  )
  target_include_directories(
    hfs_git_gateway
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  if(NOT TARGET OpenSSL::SSL)
    message(FATAL_ERROR "locked dependency 'openssl' did not provide OpenSSL::SSL")
  endif()
  target_link_libraries(hfs_git_gateway PUBLIC OpenSSL::SSL ZLIB::ZLIB Threads::Threads)
endif()
