if(HFS_ENABLE_CPP)
  function(hfs_c0035_install_cli_extension)
    target_sources(
      hfs_hfs
      PRIVATE
        "${HFS_REPOSITORY_ROOT}/src/cli/extensions/HFS-C-0035/backup_command.cc"
    )
    target_link_libraries(hfs_hfs PRIVATE hfs_backup_inventory)
  endfunction()
  cmake_language(DEFER CALL hfs_c0035_install_cli_extension)
endif()
