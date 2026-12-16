if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)

  hfs_add_cpp_module(
    NAME daemon_mount_assembly
    TYPE STATIC_LIBRARY
    SOURCES
      full_server_assembly.cc
      mount_assembly.cc
    MODULE_DEPENDENCIES
      daemon_core
      daemon_server
      daemon_queues
      platform_ports
      cluster
      crypto
      wal
      format
      edition_community
      extension_control_spi
      extension_io
      extension_loader
      extension_retention
      repair_extension_abi
      namespace_core
      namespace_directory
      namespace_attributes
      namespace_handles
      namespace_topology
      namespace_quota
      namespace_quota_v2
      quota_admission
      quota_reserve
      manifest
      snapshot
      versioning
      gc_proof
      gc_proof_ver_bridge
      client_version_shadow
      client_core
      client_mount
      client_passthrough
      client_io_uring
      client_hedged_read
      client_locking
      client_namespace_ops
      client_statfs
      client_supervisor
      client_security
      file_core
      file_durability
      file_mutation
      backup_chain
      backup_export
      backup_inventory
      backup_sink
      backup_repository
      restore
      restore_backup
      restore_quorum_salvage
      community_upgrade
    LOCKED_DEPENDENCIES openssl
  )
  target_include_directories(
    hfs_daemon_mount_assembly
    PUBLIC
      "${HFS_REPOSITORY_ROOT}/include"
      "${HFS_REPOSITORY_ROOT}"
    PRIVATE
      "${HFS_REPOSITORY_ROOT}/src/daemon/queues"
      "${HFS_REPOSITORY_ROOT}/src/client/passthrough"
      "${HFS_REPOSITORY_ROOT}/src/client/io_uring"
      "${HFS_REPOSITORY_ROOT}/src/client/hedged_read"
  )
  target_link_libraries(
    hfs_daemon_mount_assembly
    PUBLIC
      OpenSSL::SSL
      OpenSSL::Crypto
      Threads::Threads
      ${CMAKE_DL_LIBS}
  )

  if(TARGET hfs_hfsd)
    target_link_libraries(hfs_hfsd PRIVATE hfs_daemon_mount_assembly)
  endif()
endif()
