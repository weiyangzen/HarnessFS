if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME manifest
    TYPE STATIC_LIBRARY
    SOURCES manifest.cc manifest_v2_store.cc
    MODULE_DEPENDENCIES format crypto platform_ports
  )
  target_include_directories(
    hfs_manifest
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
