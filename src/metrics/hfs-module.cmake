if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME metrics
    TYPE STATIC_LIBRARY
    SOURCES observability.cc
    MODULE_DEPENDENCIES client_statfs repair_flow
  )
  target_include_directories(
    hfs_metrics
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
