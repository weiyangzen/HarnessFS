hfs_add_rust_tool(
  NAME one_node_raid5_service_ha
  MANIFEST Cargo.toml
)

if(HFS_ENABLE_RUST AND HFS_BUILD_TESTING)
  set_tests_properties(
    rust.one_node_raid5_service_ha
    PROPERTIES
      LABELS "rust;fault;release;service-HA;distributed-repair"
      TIMEOUT 60
  )
endif()
