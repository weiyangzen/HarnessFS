hfs_add_rust_tool(
  NAME community_release
  MANIFEST Cargo.toml
)

if(HFS_ENABLE_RUST AND HFS_BUILD_TESTING)
  set_tests_properties(
    rust.community_release
    PROPERTIES LABELS "rust;unit;package;release"
               ENVIRONMENT "PYTHONDONTWRITEBYTECODE=1"
               TIMEOUT 60
  )
endif()

if(HFS_BUILD_TESTING)
  find_program(HFS_RELEASE_CARGO_EXECUTABLE NAMES cargo REQUIRED)
  add_test(
    NAME package.community_release_metadata
    COMMAND "${CMAKE_COMMAND}" -E env
            CARGO_NET_OFFLINE=true LC_ALL=C PYTHONDONTWRITEBYTECODE=1 SOURCE_DATE_EPOCH=0 TZ=UTC
            "${HFS_RELEASE_CARGO_EXECUTABLE}" run
            --manifest-path "${HFS_ACTIVE_MODULE_DIRECTORY}/Cargo.toml"
            --locked --offline
            --target-dir "${CMAKE_CURRENT_BINARY_DIR}/release-metadata-cargo"
            -- verify --source-root "${HFS_REPOSITORY_ROOT}"
  )
  set_tests_properties(
    package.community_release_metadata
    PROPERTIES LABELS "rust;unit;package;release"
               ENVIRONMENT "PYTHONDONTWRITEBYTECODE=1"
               TIMEOUT 60
  )
endif()
