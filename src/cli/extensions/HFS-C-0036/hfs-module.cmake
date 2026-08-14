if(HFS_ENABLE_CPP)
  function(hfs_c0036_install_cli_extension)
    target_sources(
      hfs_hfs
      PRIVATE
        "${HFS_REPOSITORY_ROOT}/src/cli/extensions/HFS-C-0036/admission_command.cc"
    )
    target_link_libraries(hfs_hfs PRIVATE hfs_edition_membership)
  endfunction()
  cmake_language(DEFER CALL hfs_c0036_install_cli_extension)
endif()
