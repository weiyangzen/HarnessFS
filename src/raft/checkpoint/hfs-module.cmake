if(HFS_ENABLE_CPP)
  find_library(HFS_ROCKSDB_ARCHIVE NAMES librocksdb.a QUIET)
  find_path(HFS_ROCKSDB_INCLUDE NAMES rocksdb/db.h QUIET)
  set(_hfs_ckpt_locked_deps)
  if(HFS_ROCKSDB_ARCHIVE AND HFS_ROCKSDB_INCLUDE)
    list(APPEND _hfs_ckpt_locked_deps rocksdb)
  endif()

  hfs_add_cpp_module(
    NAME raft_checkpoint
    TYPE STATIC_LIBRARY
    SOURCES
      checkpoint.cc
      snapshot_backend.cc
    MODULE_DEPENDENCIES raft_core wal crypto
    LOCKED_DEPENDENCIES ${_hfs_ckpt_locked_deps}
  )
  target_include_directories(
    hfs_raft_checkpoint
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  if(HFS_ROCKSDB_ARCHIVE AND HFS_ROCKSDB_INCLUDE)
    target_compile_definitions(hfs_raft_checkpoint PRIVATE HFS_HAS_ROCKSDB=1)
  endif()
endif()
