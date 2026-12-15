if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME repair_throttle
    TYPE STATIC_LIBRARY
    SOURCES throttle.cc
    MODULE_DEPENDENCIES platform_ports repair_scheduler
  )
  target_include_directories(
    hfs_repair_throttle
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
