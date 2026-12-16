hfs_add_rust_tool(
  NAME community_correspondence
  MANIFEST Cargo.toml
)

if(HFS_ENABLE_RUST AND HFS_BUILD_TESTING)
  set_tests_properties(rust.community_correspondence
    PROPERTIES LABELS "rust;unit;package;release;reproducibility"
               ENVIRONMENT "PYTHONDONTWRITEBYTECODE=1"
               TIMEOUT 120)
endif()
