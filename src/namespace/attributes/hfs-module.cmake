if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME namespace_attributes
    TYPE STATIC_LIBRARY
    SOURCES
      attributes.cc
      attributes_v2.cc
    MODULE_DEPENDENCIES
      namespace_core
      namespace_handles
      cluster
      crypto
      platform_ports
      format
  )
  target_include_directories(
    hfs_namespace_attributes
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
