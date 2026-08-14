if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME backup_repository
    TYPE STATIC_LIBRARY
    SOURCES repository.cc
    MODULE_DEPENDENCIES backup_export backup_inventory
  )
  target_include_directories(
    hfs_backup_repository
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
