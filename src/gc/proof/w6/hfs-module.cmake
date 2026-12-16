if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME gc_proof_w6
    TYPE STATIC_LIBRARY
    SOURCES
      root_inventory_v21.cc
      hfgp_v21_coordinator.cc
    MODULE_DEPENDENCIES
      gc_proof
      namespace_core_w6
      namespace_core
      platform_ports
      cluster
      crypto
      wal
      format
  )
  target_include_directories(
    hfs_gc_proof_w6
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
