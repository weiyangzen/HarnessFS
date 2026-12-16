if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME restore_backup
    TYPE STATIC_LIBRARY
    SOURCES backup_restore.cc
    MODULE_DEPENDENCIES platform_ports cluster wal crypto
  )
  target_include_directories(
    hfs_restore_backup
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
