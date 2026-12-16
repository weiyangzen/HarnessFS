if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME quota_admission
    TYPE STATIC_LIBRARY
    SOURCES admission.cc
    MODULE_DEPENDENCIES
      namespace_quota
      namespace_handles
      quota_reserve
      cluster
      wal
      crypto
      platform_ports
  )
  target_include_directories(
    hfs_quota_admission
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
