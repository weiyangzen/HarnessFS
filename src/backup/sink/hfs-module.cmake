if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME backup_sink
    TYPE STATIC_LIBRARY
    SOURCES sink.cc
    MODULE_DEPENDENCIES backup_chain backup_export backup_inventory
  )
  target_include_directories(
    hfs_backup_sink
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
