if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME namespace_topology
    TYPE STATIC_LIBRARY
    SOURCES topology.cc
    MODULE_DEPENDENCIES
      namespace_core
      crypto
      cluster
      platform_ports
  )
  target_include_directories(
    hfs_namespace_topology
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
