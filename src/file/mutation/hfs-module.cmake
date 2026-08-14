if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME file_mutation
    TYPE STATIC_LIBRARY
    SOURCES mutation.cc
    MODULE_DEPENDENCIES file_core
  )
  target_include_directories(
    hfs_file_mutation
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
