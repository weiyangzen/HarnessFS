if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME repair_scheduler_extension
    TYPE STATIC_LIBRARY
    SOURCES dispatcher.cc
    MODULE_DEPENDENCIES repair_extension_abi repair_scheduler repair_throttle
  )
  target_include_directories(
    hfs_repair_scheduler_extension
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
