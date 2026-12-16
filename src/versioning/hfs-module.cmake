if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME versioning
    TYPE STATIC_LIBRARY
    SOURCES version_catalog.cc
    MODULE_DEPENDENCIES
      snapshot
      namespace_core
      manifest
      format
      crypto
      platform_ports
      cluster
      edition_community
      extension_retention
  )
  target_include_directories(
    hfs_versioning
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
