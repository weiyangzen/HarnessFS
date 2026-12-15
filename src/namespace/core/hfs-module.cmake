if(HFS_ENABLE_CPP)
  find_library(HFS_ROCKSDB_ARCHIVE NAMES librocksdb.a QUIET)
  find_path(HFS_ROCKSDB_INCLUDE NAMES rocksdb/db.h QUIET)
  set(_hfs_ns_locked_deps)
  if(HFS_ROCKSDB_ARCHIVE AND HFS_ROCKSDB_INCLUDE)
    list(APPEND _hfs_ns_locked_deps rocksdb)
  endif()

  hfs_add_cpp_module(
    NAME namespace_core
    TYPE STATIC_LIBRARY
    SOURCES
      core.cc
      kv_engine_9cf.cc
      wal_kv_engine.cc
      rocksdb_kv_engine.cc
      overlay_dir.cc
      metadata_state_machine.cc
    MODULE_DEPENDENCIES
      platform_ports
      cluster
      crypto
      wal
      format
    LOCKED_DEPENDENCIES ${_hfs_ns_locked_deps}
  )
  target_include_directories(
    hfs_namespace_core
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  if(HFS_ROCKSDB_ARCHIVE AND HFS_ROCKSDB_INCLUDE)
    target_compile_definitions(hfs_namespace_core PRIVATE HFS_HAS_ROCKSDB=1)
  endif()
endif()
