hfs_add_rust_tool(
  NAME namespace_linearizability
  MANIFEST Cargo.toml
)

if(HFS_ENABLE_RUST AND HFS_BUILD_TESTING)
  set_tests_properties(
    rust.namespace_linearizability
    PROPERTIES
      LABELS "rust;release;linearizability;namespace;fault;election;partition"
      TIMEOUT 120
  )
endif()
