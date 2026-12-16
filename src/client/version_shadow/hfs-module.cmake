if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME client_version_shadow
    TYPE STATIC_LIBRARY
    SOURCES shadow_hook.cc
    MODULE_DEPENDENCIES
      versioning
      snapshot
      namespace_quota_v2
      namespace_core
      manifest
      format
      crypto
      platform_ports
      cluster
  )
  target_include_directories(
    hfs_client_version_shadow
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
