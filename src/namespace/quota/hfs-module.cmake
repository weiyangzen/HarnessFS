if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME namespace_quota
    TYPE STATIC_LIBRARY
    SOURCES quota.cc
    MODULE_DEPENDENCIES namespace_attributes namespace_core namespace_handles
  )
  target_include_directories(
    hfs_namespace_quota
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )

  hfs_add_cpp_module(
    NAME namespace_quota_v2
    TYPE STATIC_LIBRARY
    SOURCES quota_v2.cc
    MODULE_DEPENDENCIES
      namespace_quota
      quota_admission
      quota_reserve
      versioning
      snapshot
      manifest
      namespace_core
      format
      crypto
      wal
      platform_ports
      cluster
  )
  target_include_directories(
    hfs_namespace_quota_v2
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
