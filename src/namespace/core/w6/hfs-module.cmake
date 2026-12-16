if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME namespace_core_w6
    TYPE STATIC_LIBRARY
    SOURCES
      w6_projection_codec.cc
      hfdt_trie_v21.cc
      w6_metadata_state_machine.cc
    MODULE_DEPENDENCIES
      namespace_core
      platform_ports
      cluster
      crypto
      wal
      format
  )
  target_include_directories(
    hfs_namespace_core_w6
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
