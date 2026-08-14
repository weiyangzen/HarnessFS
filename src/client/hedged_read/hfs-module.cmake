if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME client_hedged_read
    TYPE STATIC_LIBRARY
    SOURCES hedged_read.cc ../fast_path_dispatch/HFS-C-0044.cc
  )
  target_include_directories(
    hfs_client_hedged_read
    PUBLIC "${HFS_REPOSITORY_ROOT}/src/client/hedged_read"
  )
endif()
