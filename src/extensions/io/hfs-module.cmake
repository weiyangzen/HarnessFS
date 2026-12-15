if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME extension_io
    TYPE STATIC_LIBRARY
    SOURCES dispatcher.cc
  )
  target_include_directories(
    hfs_extension_io
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
