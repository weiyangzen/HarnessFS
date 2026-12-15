if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME edition_community
    TYPE STATIC_LIBRARY
    SOURCES decision.cc
    MODULE_DEPENDENCIES platform_ports
  )
  target_include_directories(
    hfs_edition_community
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
