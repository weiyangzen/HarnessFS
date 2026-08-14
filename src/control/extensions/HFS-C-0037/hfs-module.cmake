if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME community_upgrade_control
    TYPE STATIC_LIBRARY
    SOURCES upgrade_contract.cc
    MODULE_DEPENDENCIES community_upgrade
  )
  target_include_directories(
    hfs_community_upgrade_control
    PUBLIC "${HFS_REPOSITORY_ROOT}"
  )
endif()
