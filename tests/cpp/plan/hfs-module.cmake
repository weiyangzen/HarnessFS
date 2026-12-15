if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME operation_plan_contract
    TYPE TEST
    SOURCES operation_plan_contract_test.cc
    MODULE_DEPENDENCIES operation_plan
  )

  hfs_add_cpp_module(
    NAME operation_plan_security
    TYPE TEST
    SOURCES operation_plan_security_test.cc
    MODULE_DEPENDENCIES operation_plan wal crypto
  )

  hfs_add_cpp_module(
    NAME planned_fsck_cli_contract
    TYPE TEST
    ROOT_RELATIVE
    SOURCES
      tests/cpp/plan/planned_fsck_cli_contract_test.cc
      src/cli/extensions/HFS-C-0028/planned_fsck.cc
    MODULE_DEPENDENCIES control operation_plan
  )

  if(HFS_BUILD_TESTING)
    target_include_directories(
      hfs_operation_plan_contract
      PRIVATE "${HFS_REPOSITORY_ROOT}/include"
    )
    set_tests_properties(
      cpp.operation_plan_contract
      PROPERTIES LABELS "cpp;unit;control;plan-first;identity;replay"
    )
    target_include_directories(
      hfs_operation_plan_security
      PRIVATE "${HFS_REPOSITORY_ROOT}/include"
    )
    set_tests_properties(
      cpp.operation_plan_security
      PROPERTIES LABELS "cpp;unit;security;control;plan-first;identity;replay"
    )
    target_include_directories(
      hfs_planned_fsck_cli_contract
      PRIVATE "${HFS_REPOSITORY_ROOT}/include"
    )
    set_tests_properties(
      cpp.planned_fsck_cli_contract
      PROPERTIES LABELS "cpp;unit;cli;plan-first;identity;replay"
    )
  endif()
endif()
