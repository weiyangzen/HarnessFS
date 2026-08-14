hfs_add_rust_tool(
  NAME publication_crash_matrix
  MANIFEST Cargo.toml
)

if(HFS_ENABLE_RUST AND HFS_BUILD_TESTING)
  set_tests_properties(
    rust.publication_crash_matrix
    PROPERTIES
      LABELS "rust;fault;publication;checkpoint;cleaner"
      TIMEOUT 240
  )
endif()
