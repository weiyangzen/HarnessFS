if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME repair_replacement
    TYPE STATIC_LIBRARY
    SOURCES replacement.cc
    MODULE_DEPENDENCIES repair_reconstruction repair_verify platform_ports wal crypto format
  )
  target_include_directories(
    hfs_repair_replacement
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
