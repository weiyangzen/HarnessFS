if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME gc_proof
    TYPE STATIC_LIBRARY
    SOURCES
      proof.cc
      proof_v2.cc
    MODULE_DEPENDENCIES
      format
      crypto
      wal
      platform_ports
      cluster
  )
  target_include_directories(
    hfs_gc_proof
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )

  hfs_add_cpp_module(
    NAME gc_proof_ver_bridge
    TYPE STATIC_LIBRARY
    SOURCES
      ver_gc_bridge.cc
    MODULE_DEPENDENCIES
      gc_proof
      versioning
      snapshot
      manifest
      namespace_core
      format
      crypto
      wal
      platform_ports
      cluster
  )
  target_include_directories(
    hfs_gc_proof_ver_bridge
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
