if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  find_package(Threads REQUIRED)

  hfs_add_cpp_module(
    NAME daemon_server_contract
    TYPE TEST
    SOURCES daemon_server_contract_test.cc
    MODULE_DEPENDENCIES
      daemon_core
      daemon_server
      crypto
      wal
      format
      platform_ports
      rpc_frame
      rpc_service
      rpc_tls
      rpc_transport
      raft_group
      store_target
      distributed_hot
      distributed_cold
      topology_device
      community_bootstrap
    LOCKED_DEPENDENCIES openssl
  )
  target_include_directories(
    hfs_daemon_server_contract
    PRIVATE
      "${HFS_REPOSITORY_ROOT}/include"
      "${HFS_REPOSITORY_ROOT}"
      "${HFS_REPOSITORY_ROOT}/src/daemon/core"
      "${HFS_REPOSITORY_ROOT}/src/daemon/queues"
  )
  target_link_libraries(
    hfs_daemon_server_contract
    PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads
  )
endif()
