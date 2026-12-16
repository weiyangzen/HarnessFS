if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME restore_w6
    TYPE STATIC_LIBRARY
    SOURCES cell_scoped_restore.cc
    MODULE_DEPENDENCIES
      restore_backup
      backup_w6
      platform_ports
      cluster
      format
      wal
      crypto
  )
  target_include_directories(
    hfs_restore_w6
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
