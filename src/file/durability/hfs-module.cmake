if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME file_durability
    TYPE STATIC_LIBRARY
    SOURCES durability.cc
    MODULE_DEPENDENCIES file_mutation
  )
  target_include_directories(
    hfs_file_durability
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
