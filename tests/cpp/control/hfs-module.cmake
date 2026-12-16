if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  hfs_add_cpp_module(
    NAME control_plane_contract
    TYPE TEST
    SOURCES control_plane_contract_test.cc
    MODULE_DEPENDENCIES
      control
      edition_admission_rpc
      community_upgrade_control
      restore_control
      daemon_mount_assembly
  )
  target_include_directories(
    hfs_control_plane_contract
    PRIVATE
      "${HFS_REPOSITORY_ROOT}"
      "${HFS_REPOSITORY_ROOT}/include"
  )
  set_tests_properties(
    cpp.control_plane_contract
    PROPERTIES LABELS "cpp;unit;control;harvest" TIMEOUT 120
  )
endif()
