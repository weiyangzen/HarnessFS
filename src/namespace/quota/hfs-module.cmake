if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME namespace_quota
    TYPE STATIC_LIBRARY
    SOURCES quota.cc
    MODULE_DEPENDENCIES namespace_attributes namespace_core namespace_handles
  )
  target_include_directories(
    hfs_namespace_quota
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
