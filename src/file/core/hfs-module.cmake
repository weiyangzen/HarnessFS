if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME file_core
    TYPE STATIC_LIBRARY
    SOURCES core.cc
  )
  target_include_directories(
    hfs_file_core
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
