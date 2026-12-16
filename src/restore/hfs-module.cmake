if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME restore
    TYPE STATIC_LIBRARY
    SOURCES restore.cc
    MODULE_DEPENDENCIES
      restore_backup
      restore_quorum_salvage
      backup_sink
      backup_chain
      backup_export
      backup_inventory
  )
  target_include_directories(
    hfs_restore
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
