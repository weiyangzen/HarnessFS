if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME edition_admission_rpc
    TYPE STATIC_LIBRARY
    SOURCES admission_rpc.cc
    MODULE_DEPENDENCIES edition_membership
  )
  target_include_directories(
    hfs_edition_admission_rpc
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
