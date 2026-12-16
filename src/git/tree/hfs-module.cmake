if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME git_tree
    TYPE STATIC_LIBRARY
    SOURCES
      blob_cid.cc
      hfdt_trie.cc
      hfcm_dag.cc
    MODULE_DEPENDENCIES
      platform_ports
      cluster
      crypto
  )
  target_include_directories(
    hfs_git_tree
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
