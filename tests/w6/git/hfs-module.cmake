hfs_add_cpp_module(
  NAME git_w6_g01_g16_campaign_test
  TYPE TEST
  SOURCES
    g01_g16_adversarial_campaign_test.cc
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
    cpp.git_w6_g01_g16_campaign_test
    PROPERTIES LABELS "cpp;w6;git;campaign" TIMEOUT 180
  )
endif()
