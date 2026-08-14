if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME placement
    TYPE STATIC_LIBRARY
    SOURCES planner.cc
  )
  target_include_directories(
    hfs_placement
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
