if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME client_version_shadow_w6
    TYPE STATIC_LIBRARY
    SOURCES
      w6_shadow_views.cc
    MODULE_DEPENDENCIES
      versioning_w6
      namespace_core_w6
      namespace_core
      platform_ports
      cluster
      crypto
      wal
      format
  )
  target_include_directories(
    hfs_client_version_shadow_w6
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
