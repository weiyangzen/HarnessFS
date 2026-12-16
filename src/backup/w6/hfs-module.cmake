if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME backup_w6
    TYPE STATIC_LIBRARY
    SOURCES cell_dag_backup.cc
    MODULE_DEPENDENCIES
      backup_sink
      backup_chain
      backup_export
      backup_inventory
      platform_ports
      format
      wal
      crypto
  )
  target_include_directories(
    hfs_backup_w6
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
