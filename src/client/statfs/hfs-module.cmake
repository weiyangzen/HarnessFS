hfs_add_cpp_module(
  NAME client_statfs
  TYPE STATIC_LIBRARY
  SOURCES statfs.cc
  MODULE_DEPENDENCIES client_core
)

if(HFS_ENABLE_CPP)
  target_include_directories(
    hfs_client_statfs
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
