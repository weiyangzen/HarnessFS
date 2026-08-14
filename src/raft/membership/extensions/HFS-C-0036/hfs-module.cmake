if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME edition_membership
    TYPE STATIC_LIBRARY
    SOURCES admission.cc
    MODULE_DEPENDENCIES edition_community raft_membership
  )
  target_include_directories(
    hfs_edition_membership
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
