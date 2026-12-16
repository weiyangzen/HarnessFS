if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME edition_w6
    TYPE STATIC_LIBRARY
    SOURCES
      paged_scale_roster.cc
      scale_admission.cc
    MODULE_DEPENDENCIES
      edition_community
      platform_ports
      cluster
      crypto
  )
  target_include_directories(
    hfs_edition_w6
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
