hfs_add_cpp_module(
  NAME git_views_test
  TYPE TEST
  SOURCES
    git_views_test.cc
  MODULE_DEPENDENCIES
    git_views
    git_gateway
    git_fetch
    git_pack
    git_receive
    git_ingest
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

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.git_views_test
    PROPERTIES LABELS "cpp;unit;w6;git;views" TIMEOUT 90
  )
endif()
