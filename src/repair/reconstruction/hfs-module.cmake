if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME repair_reconstruction
    TYPE STATIC_LIBRARY
    SOURCES reconstruction.cc
    MODULE_DEPENDENCIES repair_verify platform_ports wal crypto format
  )
  target_include_directories(
    hfs_repair_reconstruction
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
