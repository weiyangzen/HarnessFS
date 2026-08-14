if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME control
    TYPE STATIC_LIBRARY
    SOURCES control.cc
    MODULE_DEPENDENCIES one_host
  )

  target_include_directories(
    hfs_control
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
