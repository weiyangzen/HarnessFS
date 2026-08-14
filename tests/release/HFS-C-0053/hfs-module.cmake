hfs_add_rust_tool(
  NAME community_compatibility_manifest
  MANIFEST Cargo.toml
)

if(HFS_ENABLE_RUST AND HFS_BUILD_TESTING)
  set_tests_properties(
    rust.community_compatibility_manifest
    PROPERTIES LABELS "rust;release;upgrade;compatibility" TIMEOUT 30
  )
endif()
