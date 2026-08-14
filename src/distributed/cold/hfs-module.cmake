if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME distributed_cold
    TYPE STATIC_LIBRARY
    SOURCES cold.cc
    MODULE_DEPENDENCIES codec format manifest placement
  )
  target_include_directories(
    hfs_distributed_cold
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
