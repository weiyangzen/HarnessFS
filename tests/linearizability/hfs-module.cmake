hfs_add_rust_tool(
  NAME failover_linearizability
  MANIFEST Cargo.toml
)

if(HFS_ENABLE_RUST AND HFS_BUILD_TESTING)
  set_tests_properties(
    rust.failover_linearizability
    PROPERTIES
      LABELS "rust;linearizability;fault;failover;partition;election;reconnection;fencing"
      TIMEOUT 120
  )
endif()

# The independently compiled languages exchange only bounded history files.
# This combined profile test is available whenever a validation tree enables
# both languages; the ordinary language-specific profiles remain independent.
if(HFS_ENABLE_CPP AND HFS_ENABLE_RUST AND HFS_BUILD_TESTING)
  add_test(
    NAME linearizability.community_failover
    COMMAND "${CMAKE_COMMAND}"
            "-DGENERATOR=$<TARGET_FILE:hfs_failover_history_matrix>"
            "-DCARGO=${HFS_CARGO_EXECUTABLE}"
            "-DMANIFEST=${CMAKE_CURRENT_LIST_DIR}/Cargo.toml"
            "-DTARGET_DIR=${CMAKE_CURRENT_BINARY_DIR}/cargo/failover_linearizability"
            "-DWORK_DIR=${CMAKE_CURRENT_BINARY_DIR}/community-failover-histories"
            -P "${CMAKE_CURRENT_LIST_DIR}/run_failover_linearizability.cmake"
  )
  set_tests_properties(
    linearizability.community_failover
    PROPERTIES
      LABELS "linearizability;fault;failover;file-history;cross-language"
      TIMEOUT 120
  )
endif()
