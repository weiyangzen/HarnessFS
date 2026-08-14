if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME quota_reserve
    TYPE STATIC_LIBRARY
    SOURCES reserve.cc
  )
  target_include_directories(
    hfs_quota_reserve
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
