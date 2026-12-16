hfs_add_cpp_module(
  NAME publication_crash_matrix_cpp
  TYPE TEST
  SOURCES publication_crash_matrix_test.cc
  MODULE_DEPENDENCIES
    distributed_cold
    storage_target
    locator_journal
    capability_authorization
    codec
    placement
    cluster_harness
    format
    crypto
    wal
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  target_include_directories(
    hfs_publication_crash_matrix_cpp
    PRIVATE "${HFS_REPOSITORY_ROOT}" "${HFS_REPOSITORY_ROOT}/include"
  )
  set_tests_properties(
    cpp.publication_crash_matrix_cpp
    PROPERTIES
      LABELS "cpp;fault;publication;checkpoint;cleaner"
      TIMEOUT 120
  )
endif()

hfs_add_rust_tool(
  NAME publication_crash_matrix
  MANIFEST Cargo.toml
)

if(HFS_ENABLE_RUST AND HFS_BUILD_TESTING)
  set_tests_properties(
    rust.publication_crash_matrix
    PROPERTIES
      LABELS "rust;fault;publication;checkpoint;cleaner"
      TIMEOUT 120
  )
endif()
