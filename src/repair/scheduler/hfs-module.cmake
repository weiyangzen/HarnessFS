if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME repair_scheduler
    TYPE STATIC_LIBRARY
    SOURCES scheduler.cc
    MODULE_DEPENDENCIES repair_reconstruction manifest codec
  )
  target_include_directories(
    hfs_repair_scheduler
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
