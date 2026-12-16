if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME git_views
    TYPE STATIC_LIBRARY
    SOURCES
      cli_v21_and_containment.cc
      repository_workspace_v2.cc
    MODULE_DEPENDENCIES
      git_train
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
    hfs_git_views
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
