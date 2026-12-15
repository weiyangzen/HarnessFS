if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME topology_device
    TYPE STATIC_LIBRARY
    SOURCES
      device.cc
      block_device.cc
    MODULE_DEPENDENCIES platform_ports wal
  )
  target_include_directories(
    hfs_topology_device
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
