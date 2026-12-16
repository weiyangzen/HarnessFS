if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME git_receive
    TYPE STATIC_LIBRARY
    SOURCES
      ref_validation.cc
      receive_pack_service.cc
    MODULE_DEPENDENCIES
      git_ingest
      git_policy
      git_publication
      git_review
      git_oid
      git_tree
      platform_ports
      cluster
      crypto
  )
  target_include_directories(
    hfs_git_receive
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
