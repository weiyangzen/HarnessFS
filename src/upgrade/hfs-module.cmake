if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME community_upgrade
    TYPE STATIC_LIBRARY
    SOURCES community_upgrade.cc
  )
  target_include_directories(
    hfs_community_upgrade
    PUBLIC "${HFS_REPOSITORY_ROOT}"
  )
endif()
