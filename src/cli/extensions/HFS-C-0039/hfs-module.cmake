if(HFS_ENABLE_CPP)
  function(hfs_c0039_install_cli_extension)
    target_sources(
      hfs_hfs
      PRIVATE
        "${HFS_REPOSITORY_ROOT}/src/cli/extensions/HFS-C-0039/join_command.cc"
    )
    target_link_libraries(hfs_hfs PRIVATE hfs_community_bootstrap)
    target_include_directories(
      hfs_hfs
      PRIVATE "${HFS_REPOSITORY_ROOT}" "${HFS_REPOSITORY_ROOT}/include"
    )
  endfunction()
  cmake_language(DEFER CALL hfs_c0039_install_cli_extension)
endif()
