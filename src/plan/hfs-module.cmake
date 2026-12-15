if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME operation_plan
    TYPE STATIC_LIBRARY
    SOURCES operation_plan.cc
    MODULE_DEPENDENCIES crypto wal
  )

  target_include_directories(
    hfs_operation_plan
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
