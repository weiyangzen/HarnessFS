if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME snapshot
    TYPE STATIC_LIBRARY
    SOURCES snapshot.cc snapshot_v2.cc
    MODULE_DEPENDENCIES
      manifest
      crypto
      namespace_core
      format
      cluster
      platform_ports
  )
  target_include_directories(
    hfs_snapshot
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
