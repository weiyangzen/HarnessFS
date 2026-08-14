hfs_add_rust_tool(
  NAME community_performance_repair_evidence
  MANIFEST Cargo.toml
)

if(HFS_ENABLE_RUST AND HFS_BUILD_TESTING)
  set_tests_properties(
    rust.community_performance_repair_evidence
    PROPERTIES
      LABELS "rust;unit;release-evidence;benchmark;repair;community-production"
      TIMEOUT 60
  )
endif()

