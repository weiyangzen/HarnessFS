hfs_add_rust_tool(
  NAME c0058_membership_validation
  MANIFEST Cargo.toml
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  find_program(HFS_C0058_CARGO_EXECUTABLE NAMES cargo REQUIRED)
  find_program(HFS_C0058_DPKG_DEB_EXECUTABLE NAMES dpkg-deb REQUIRED)

  add_test(
    NAME release.community_membership_boundary
    COMMAND "${HFS_C0058_CARGO_EXECUTABLE}" run
            --manifest-path "${HFS_ACTIVE_MODULE_DIRECTORY}/Cargo.toml"
            --locked --offline
            --target-dir "${CMAKE_CURRENT_BINARY_DIR}/cargo/c0058-membership"
            --
            --cli $<TARGET_FILE:hfs_hfs>
            --daemon $<TARGET_FILE:hfs_hfsd>
            --rpc-contract $<TARGET_FILE:hfs_edition_community_contract>
            --cmake "${CMAKE_COMMAND}"
            --dpkg-deb "${HFS_C0058_DPKG_DEB_EXECUTABLE}"
            --packaging "${HFS_REPOSITORY_ROOT}/packaging"
            --matrix "${HFS_REPOSITORY_ROOT}/Artifacts/evidence/HFS-C-0058/community-membership-oracle.v1.tsv"
            --work-root "${CMAKE_CURRENT_BINARY_DIR}/c0058-membership-runs"
  )
  set_tests_properties(
    release.community_membership_boundary
    PROPERTIES
      ENVIRONMENT "CARGO_NET_OFFLINE=true;LC_ALL=C;SOURCE_DATE_EPOCH=0;TZ=UTC"
      LABELS "rust;release;edition-membership;package"
      RUN_SERIAL TRUE
      TIMEOUT 180
      WORKING_DIRECTORY "${HFS_ACTIVE_MODULE_DIRECTORY}"
  )
endif()

