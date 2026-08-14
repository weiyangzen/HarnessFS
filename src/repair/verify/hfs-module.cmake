if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME repair_verify
    TYPE STATIC_LIBRARY
    SOURCES verify.cc
    MODULE_DEPENDENCIES codec format manifest
  )
  target_include_directories(
    hfs_repair_verify
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
