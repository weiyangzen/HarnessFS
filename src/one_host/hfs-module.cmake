if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME one_host
    TYPE STATIC_LIBRARY
    SOURCES assembly.cc importer.cc
    MODULE_DEPENDENCIES crypto format platform_ports wal
  )
  target_include_directories(
    hfs_one_host
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )

  hfs_add_cpp_module(
    NAME migrate_v01_to_v2
    TYPE EXECUTABLE
    SOURCES migrate_v01_to_v2_main.cc
    MODULE_DEPENDENCIES
      one_host store_target store_recovery store_index store_segment
      locator_journal crypto format platform_ports wal
  )
  target_include_directories(
    hfs_migrate_v01_to_v2
    PRIVATE "${HFS_REPOSITORY_ROOT}/include"
  )
  set_target_properties(
    hfs_migrate_v01_to_v2
    PROPERTIES OUTPUT_NAME migrate-v01-to-v2
  )
endif()
