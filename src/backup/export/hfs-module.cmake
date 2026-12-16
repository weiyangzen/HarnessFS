if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME backup_export
    TYPE STATIC_LIBRARY
    SOURCES export.cc
    MODULE_DEPENDENCIES backup_inventory platform_ports wal crypto
  )
  target_include_directories(
    hfs_backup_export
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
