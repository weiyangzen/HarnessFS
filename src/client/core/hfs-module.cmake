if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME client_core
    TYPE STATIC_LIBRARY
    SOURCES core.cc model.cc
    MODULE_DEPENDENCIES cluster platform_ports
  )
  target_include_directories(
    hfs_client_core
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
