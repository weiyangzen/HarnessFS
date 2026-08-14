if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME client_passthrough
    TYPE STATIC_LIBRARY
    SOURCES passthrough.cc
  )
  target_include_directories(
    hfs_client_passthrough
    PUBLIC
      "${HFS_REPOSITORY_ROOT}/include"
      "${HFS_ACTIVE_MODULE_DIRECTORY}"
  )
  hfs_add_cpp_module(
    NAME client_fast_path_dispatch
    TYPE STATIC_LIBRARY
    ROOT_RELATIVE
    SOURCES src/client/fast_path_dispatch/HFS-C-0043.cc
    MODULE_DEPENDENCIES client_passthrough
  )
  target_include_directories(
    hfs_client_fast_path_dispatch
    PUBLIC
      "${HFS_REPOSITORY_ROOT}/include"
      "${HFS_REPOSITORY_ROOT}/src/client/fast_path_dispatch"
      "${HFS_REPOSITORY_ROOT}/src/client/passthrough"
  )
endif()
