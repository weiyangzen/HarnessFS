if(HFS_ENABLE_CPP)
  function(hfs_c0037_install_cli_extension)
    target_sources(
      hfs_hfs
      PRIVATE
        "${HFS_REPOSITORY_ROOT}/src/cli/extensions/HFS-C-0037/upgrade_command.cc"
    )
    target_link_libraries(hfs_hfs PRIVATE hfs_community_upgrade)
    target_include_directories(hfs_hfs PRIVATE "${HFS_REPOSITORY_ROOT}")
  endfunction()
  cmake_language(DEFER CALL hfs_c0037_install_cli_extension)
endif()
