if(HFS_ENABLE_CPP)
  function(hfs_c0087_install_cli_extension)
    target_sources(
      hfs_hfs
      PRIVATE
        "${HFS_REPOSITORY_ROOT}/src/cli/extensions/HFS-C-0087/restore_command.cc"
    )
  endfunction()
  cmake_language(DEFER CALL hfs_c0087_install_cli_extension)
endif()
