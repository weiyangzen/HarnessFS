if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME namespace_core
    TYPE STATIC_LIBRARY
    SOURCES core.cc
  )
  target_include_directories(
    hfs_namespace_core
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )

  hfs_add_cpp_module(
    NAME client_namespace_backend
    TYPE STATIC_LIBRARY
    ROOT_RELATIVE
    SOURCES src/client/namespace_backend/HFS-C-0016.cc
    MODULE_DEPENDENCIES namespace_core client_core
  )
  target_include_directories(
    hfs_client_namespace_backend
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
