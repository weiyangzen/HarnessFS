if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME hfs
    TYPE EXECUTABLE
    SOURCES
      main.cc
      commands.cc
      unified_commands.cc
    MODULE_DEPENDENCIES
      control
      community_bootstrap
      operation_plan
      backup_inventory
      edition_community
      community_upgrade
      community_upgrade_control
      restore
      restore_control
      one_host
      crypto
      cluster
      format
      platform_ports
      daemon_w6
  )

  target_include_directories(
    hfs_hfs
    PRIVATE
      "${HFS_REPOSITORY_ROOT}"
      "${HFS_REPOSITORY_ROOT}/include"
  )

  set_target_properties(hfs_hfs PROPERTIES OUTPUT_NAME hfs)
endif()
