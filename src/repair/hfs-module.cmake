if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME repair_flow
    TYPE STATIC_LIBRARY
    SOURCES analyzer.cc
  )
  target_include_directories(
    hfs_repair_flow
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
