if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME namespace_handles
    TYPE STATIC_LIBRARY
    SOURCES
      handles.cc
      handles_v2.cc
    MODULE_DEPENDENCIES
      namespace_core
      cluster
      crypto
      platform_ports
      format
  )
  target_include_directories(
    hfs_namespace_handles
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
