if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)
  hfs_add_cpp_module(
    NAME control
    TYPE STATIC_LIBRARY
    SOURCES
      control.cc
      mtls_control.cc
    MODULE_DEPENDENCIES
      one_host
      crypto
      cluster
      wal
      format
      platform_ports
      metrics
      control_status
      community_upgrade
      restore
      store_target
      manifest
      namespace_core
      namespace_quota_v2
      quota_reserve
      snapshot
      versioning
    LOCKED_DEPENDENCIES openssl
  )
  target_include_directories(
    hfs_control
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
    PRIVATE "${HFS_REPOSITORY_ROOT}"
  )
  if(NOT TARGET OpenSSL::SSL)
    message(FATAL_ERROR "locked dependency 'openssl' did not provide OpenSSL::SSL")
  endif()
  target_link_libraries(hfs_control PUBLIC OpenSSL::SSL Threads::Threads)

  hfs_add_cpp_module(
    NAME edition_membership
    TYPE INTERFACE_LIBRARY
    MODULE_DEPENDENCIES raft_membership
  )

  hfs_add_cpp_module(
    NAME edition_admission_rpc
    TYPE STATIC_LIBRARY
    SOURCES admission_rpc.cc
    MODULE_DEPENDENCIES raft_membership
  )
  target_include_directories(
    hfs_edition_admission_rpc
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )

  hfs_add_cpp_module(
    NAME community_upgrade_control
    TYPE STATIC_LIBRARY
    SOURCES upgrade_contract.cc
    MODULE_DEPENDENCIES community_upgrade
  )
  target_include_directories(
    hfs_community_upgrade_control
    PUBLIC "${HFS_REPOSITORY_ROOT}"
  )

  hfs_add_cpp_module(
    NAME restore_control
    TYPE STATIC_LIBRARY
    SOURCES restore_contract.cc
    MODULE_DEPENDENCIES restore
  )
  target_include_directories(
    hfs_restore_control
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
