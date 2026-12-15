if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)
  hfs_add_cpp_module(
    NAME community_bootstrap
    TYPE STATIC_LIBRARY
    SOURCES
      bootstrap.cc
      bootstrap_endpoint.cc
    MODULE_DEPENDENCIES
      crypto
      cluster
      platform_ports
      edition_community
      daemon_queues
      wal
    LOCKED_DEPENDENCIES openssl
  )
  target_include_directories(
    hfs_community_bootstrap
    PUBLIC "${HFS_REPOSITORY_ROOT}" "${HFS_REPOSITORY_ROOT}/include"
    PRIVATE "${HFS_REPOSITORY_ROOT}/src/daemon/queues"
  )
  if(NOT TARGET OpenSSL::SSL)
    message(FATAL_ERROR "locked dependency 'openssl' did not provide OpenSSL::SSL")
  endif()
  target_link_libraries(
    hfs_community_bootstrap
    PUBLIC OpenSSL::SSL OpenSSL::Crypto Threads::Threads
  )
endif()
