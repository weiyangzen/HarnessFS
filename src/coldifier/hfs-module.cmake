if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME coldifier
    TYPE STATIC_LIBRARY
    SOURCES coldifier.cc
    MODULE_DEPENDENCIES crypto format platform_ports wal
  )
  target_include_directories(
    hfs_coldifier
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
