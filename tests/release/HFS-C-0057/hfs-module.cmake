if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  find_program(HFS_RELEASE_CARGO_EXECUTABLE NAMES cargo REQUIRED)
  set(_hfs_c_0057_target_dir
      "${CMAKE_CURRENT_BINARY_DIR}/cargo/hfs_c_0057_restore_gate")
  set(_hfs_c_0057_report
      "${CMAKE_CURRENT_BINARY_DIR}/hfs-c-0057-restore-report.json")
  add_test(
    NAME release.hfs_c_0057_newest_backup_restore
    COMMAND
      "${CMAKE_COMMAND}" -E env
      "CARGO_NET_OFFLINE=true"
      "CARGO_TARGET_DIR=${_hfs_c_0057_target_dir}"
      "${HFS_RELEASE_CARGO_EXECUTABLE}" run
      --manifest-path "${HFS_ACTIVE_MODULE_DIRECTORY}/Cargo.toml"
      --locked --offline --quiet --
      --restore-contract $<TARGET_FILE:hfs_disaster_restore_contract>
      --recovery-runner $<TARGET_FILE:hfs_disaster_recovery_runner>
      --cli $<TARGET_FILE:hfs_hfs>
      --expected-report
      "${HFS_REPOSITORY_ROOT}/Artifacts/evidence/HFS-C-0057/restore-report.v1.json"
      --output-report "${_hfs_c_0057_report}"
  )
  set_tests_properties(
    release.hfs_c_0057_newest_backup_restore
    PROPERTIES
      LABELS "rust;release;restore;disaster-recovery"
      TIMEOUT 120
  )
endif()
