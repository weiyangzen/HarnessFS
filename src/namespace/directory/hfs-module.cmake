if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME namespace_directory
    TYPE STATIC_LIBRARY
    SOURCES directory.cc
    MODULE_DEPENDENCIES
      namespace_core
      namespace_handles
      cluster
      crypto
      platform_ports
      format
  )
  target_include_directories(
    hfs_namespace_directory
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
