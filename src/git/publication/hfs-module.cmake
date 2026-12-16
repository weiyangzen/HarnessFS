if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME git_publication
    TYPE STATIC_LIBRARY
    SOURCES
      idempotency_and_refs.cc
      publication_coordinator.cc
    MODULE_DEPENDENCIES
      git_tree
      platform_ports
      cluster
      crypto
  )
  target_include_directories(
    hfs_git_publication
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
