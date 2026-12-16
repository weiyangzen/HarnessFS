if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME git_train
    TYPE STATIC_LIBRARY
    SOURCES
      merge_train_coordinator.cc
    MODULE_DEPENDENCIES
      git_checks
      git_merge
      git_policy
      git_review
      git_publication
      git_oid
      git_tree
      platform_ports
      cluster
      crypto
  )
  target_include_directories(
    hfs_git_train
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
