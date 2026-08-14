if(HFS_ENABLE_CPP)
  function(hfs_c0028_install_cli_extension)
    target_sources(
      hfs_hfs
      PRIVATE
        "${HFS_REPOSITORY_ROOT}/src/cli/extensions/HFS-C-0028/planned_fsck.cc"
    )
    target_link_libraries(hfs_hfs PRIVATE hfs_operation_plan)
  endfunction()
  # Extension manifests sort before src/cli/hfs-module.cmake. Defer only the
  # target attachment until discovery has created both required targets.
  cmake_language(DEFER CALL hfs_c0028_install_cli_extension)
endif()
