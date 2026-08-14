if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME coldifier
    TYPE STATIC_LIBRARY
    SOURCES coldifier.cc
    MODULE_DEPENDENCIES codec distributed_cold distributed_hot format locator_journal manifest placement
  )
  target_include_directories(
    hfs_coldifier
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
