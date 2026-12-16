if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)

  hfs_add_cpp_module(
    NAME daemon_core
    TYPE STATIC_LIBRARY
    SOURCES daemon.cc
    MODULE_DEPENDENCIES rpc_service rpc_tls rpc_frame
  )
  target_include_directories(
    hfs_daemon_core
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(hfs_daemon_core PUBLIC Threads::Threads)

  hfs_add_cpp_module(
    NAME daemon_server
    TYPE STATIC_LIBRARY
    SOURCES
      bootstrap_adapters.cc
      server_assembly.cc
    MODULE_DEPENDENCIES
      daemon_core
      daemon_queues
      platform_ports
      cluster
      crypto
      wal
      format
      edition_community
      raft_group
      raft_core
      raft_checkpoint
      raft_membership
      store_target
      store_recovery
      store_index
      store_segment
      locator_journal
      distributed_hot
      distributed_cold
      one_host
      gc_cleaner
      rebalance
      repair_flow
      repair_verify
      repair_scrub
      repair_replacement
      repair_reconstruction
      repair_scheduler
      repair_throttle
      codec
      coldifier
      placement
      metrics
      rpc_version
      rpc_frame
      rpc_service
      rpc_tls
      rpc_transport
      security_ca
      security_identity
      capability_token
      capability_fencing
      capability_authorization
      session
      operation_plan
      topology_device
      community_bootstrap
    LOCKED_DEPENDENCIES openssl
  )
  target_include_directories(
    hfs_daemon_server
    PUBLIC
      "${HFS_REPOSITORY_ROOT}/include"
      "${HFS_REPOSITORY_ROOT}"
      "${HFS_REPOSITORY_ROOT}/src/daemon/queues"
  )
  if(NOT TARGET OpenSSL::SSL)
    message(FATAL_ERROR "locked dependency 'openssl' did not provide OpenSSL::SSL")
  endif()
  target_link_libraries(
    hfs_daemon_server
    PUBLIC
      OpenSSL::SSL
      OpenSSL::Crypto
      Threads::Threads
      ${CMAKE_DL_LIBS}
  )

  hfs_add_cpp_module(
    NAME hfsd
    TYPE EXECUTABLE
    SOURCES main.cc
    MODULE_DEPENDENCIES
      daemon_core
      daemon_server
      daemon_w6
      one_host
      client_core
      client_mount
  )
  target_include_directories(
    hfs_hfsd
    PRIVATE
      "${HFS_REPOSITORY_ROOT}/include"
      "${HFS_REPOSITORY_ROOT}"
  )
  set_target_properties(hfs_hfsd PROPERTIES OUTPUT_NAME hfsd)
endif()
