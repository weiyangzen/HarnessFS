hfs_add_rust_tool(
  NAME publication_release_evidence
  MANIFEST Cargo.toml
)

if(HFS_ENABLE_RUST AND HFS_BUILD_TESTING)
  set_tests_properties(
    rust.publication_release_evidence
    PROPERTIES
      LABELS "rust;unit;release-evidence;publication;fault"
      TIMEOUT 60
  )
endif()
