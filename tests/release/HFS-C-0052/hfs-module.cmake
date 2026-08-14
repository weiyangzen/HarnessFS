hfs_add_rust_tool(
  NAME watermark_repair_reserve_evidence
  MANIFEST Cargo.toml
)

if(HFS_ENABLE_RUST AND HFS_BUILD_TESTING)
  set_tests_properties(
    rust.watermark_repair_reserve_evidence
    PROPERTIES
      FIXTURES_SETUP hfs_c0052_rust_evidence
      LABELS "rust;fault;release;watermark;repair-reserve"
      TIMEOUT 60
  )
  if(TEST rust.publication_crash_matrix)
    set_tests_properties(
      rust.publication_crash_matrix
      PROPERTIES FIXTURES_REQUIRED hfs_c0052_rust_evidence
    )
  else()
    message(FATAL_ERROR
      "HFS-C-0052 requires the publication crash-matrix dependency")
  endif()
endif()

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  add_test(
    NAME release.watermark_repair_reserve
    COMMAND "${CMAKE_COMMAND}"
            "-DHFS_CTEST_COMMAND=${CMAKE_CTEST_COMMAND}"
            "-DHFS_EVIDENCE_MANIFEST=${HFS_REPOSITORY_ROOT}/Artifacts/evidence/HFS-C-0052/watermark-repair-reserve.v1.json"
            "-DHFS_SOURCE_ROOT=${HFS_REPOSITORY_ROOT}"
            "-DHFS_TEST_DIRECTORY=${CMAKE_BINARY_DIR}"
            -P "${HFS_ACTIVE_MODULE_DIRECTORY}/release_contract.cmake"
  )
  set_tests_properties(
    release.watermark_repair_reserve
    PROPERTIES
      FIXTURES_SETUP hfs_c0052_cpp_evidence
      LABELS "cpp;release;watermark;repair-reserve"
      TIMEOUT 60
  )
  if(TEST acceptance.community_production)
    set_tests_properties(
      acceptance.community_production
      PROPERTIES FIXTURES_REQUIRED hfs_c0052_cpp_evidence
    )
  else()
    message(FATAL_ERROR
      "HFS-C-0052 requires the Community production acceptance dependency")
  endif()
endif()
