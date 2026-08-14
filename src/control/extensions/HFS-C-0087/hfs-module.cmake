if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME restore_control
    TYPE STATIC_LIBRARY
    SOURCES restore_contract.cc
    MODULE_DEPENDENCIES restore
  )
  target_include_directories(
    hfs_restore_control
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
