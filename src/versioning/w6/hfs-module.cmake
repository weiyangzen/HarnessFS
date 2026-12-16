if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME versioning_w6
    TYPE STATIC_LIBRARY
    SOURCES
      hfdt_identity_resolver.cc
      repository_workspace_v2.cc
    MODULE_DEPENDENCIES
      namespace_core_w6
      namespace_core
      platform_ports
      cluster
      crypto
      wal
      format
  )
  target_include_directories(
    hfs_versioning_w6
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
