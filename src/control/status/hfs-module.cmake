if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME control_status
    TYPE STATIC_LIBRARY
    SOURCES status.cc
    MODULE_DEPENDENCIES metrics
  )
  target_include_directories(
    hfs_control_status
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
