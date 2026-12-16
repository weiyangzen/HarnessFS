if(HFS_ENABLE_CPP)
  find_package(Threads REQUIRED)
  find_package(ZLIB REQUIRED)

  hfs_add_cpp_module(
    NAME daemon_w6
    TYPE STATIC_LIBRARY
    SOURCES
      w6_daemon_runtime.cc
      w6_cli_dispatch.cc
    MODULE_DEPENDENCIES
      platform_ports
      cluster
      crypto
      wal
      format
      edition_community
      edition_w6
      namespace_core
      namespace_core_w6
      gc_proof
      gc_proof_w6
      versioning
      versioning_w6
      client_version_shadow_w6
      capability_w6
      session_w6
      raft_w6
      store_w6
      locator_w6
      backup_w6
      restore_w6
      quota_w6
      git_oid
      git_tree
      git_ingest
      git_pack
      git_fetch
      git_receive
      git_gateway
      git_merge
      git_policy
      git_review
      git_publication
      git_checks
      git_train
      git_views
      raid_geometry
      raid_codec
      raid_placement
      raid_layout
      raid_repair
      raid_coldify
      raid_federation
      raid_transition
      raid_append_q
      raid_advisor
    LOCKED_DEPENDENCIES openssl
  )
  target_include_directories(
    hfs_daemon_w6
    PUBLIC
      "${HFS_REPOSITORY_ROOT}/include"
      "${HFS_REPOSITORY_ROOT}"
  )
  if(NOT TARGET OpenSSL::SSL)
    message(FATAL_ERROR "locked dependency 'openssl' did not provide OpenSSL::SSL")
  endif()
  target_link_libraries(
    hfs_daemon_w6
    PUBLIC
      OpenSSL::SSL
      OpenSSL::Crypto
      ZLIB::ZLIB
      Threads::Threads
  )
endif()
