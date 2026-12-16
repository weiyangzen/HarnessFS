if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME backup_inventory
    TYPE STATIC_LIBRARY
    SOURCES inventory.cc
    MODULE_DEPENDENCIES platform_ports wal crypto
  )
  target_include_directories(
    hfs_backup_inventory
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
