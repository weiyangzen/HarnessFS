if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME backup_chain
    TYPE STATIC_LIBRARY
    SOURCES chain.cc
    MODULE_DEPENDENCIES backup_export backup_inventory platform_ports wal crypto
  )
  target_include_directories(
    hfs_backup_chain
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
