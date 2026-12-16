if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME quota_w6
    TYPE STATIC_LIBRARY
    SOURCES
      repo_quota_ledger_v22.cc
    MODULE_DEPENDENCIES
      gc_proof
      quota_reserve
      namespace_core_w6
      namespace_core
      platform_ports
      cluster
      crypto
      wal
      format
  )
  target_include_directories(
    hfs_quota_w6
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
