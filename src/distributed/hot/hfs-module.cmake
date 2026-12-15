if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME distributed_hot
    TYPE STATIC_LIBRARY
    SOURCES hot.cc
    MODULE_DEPENDENCIES format crypto platform_ports
  )
  target_include_directories(
    hfs_distributed_hot
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
