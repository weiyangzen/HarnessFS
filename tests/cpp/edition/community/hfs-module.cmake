if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  hfs_add_cpp_module(
    NAME edition_community_contract
    TYPE TEST
    SOURCES edition_contract_test.cc
    MODULE_DEPENDENCIES edition_admission_rpc
  )
  target_include_directories(
    hfs_edition_community_contract
    PRIVATE "${HFS_REPOSITORY_ROOT}/include"
  )
  set_tests_properties(
    cpp.edition_community_contract
    PROPERTIES LABELS "cpp;unit;edition-membership;Raft-fault" TIMEOUT 30
  )

  find_program(HFS_C0036_C11_COMPILER NAMES cc clang gcc REQUIRED)
  add_test(
    NAME edition.abi_c11_contract
    COMMAND "${HFS_C0036_C11_COMPILER}" -std=c11 -Wall -Wextra -Werror
            -pedantic-errors -I "${HFS_REPOSITORY_ROOT}/include"
            "${CMAKE_CURRENT_LIST_DIR}/abi_c11_contract.c"
            -o "${CMAKE_CURRENT_BINARY_DIR}/edition-abi-c11-contract"
  )
  set_tests_properties(
    edition.abi_c11_contract
    PROPERTIES LABELS "cpp;unit;edition-membership" TIMEOUT 30
  )

  add_test(
    NAME edition.cli_contract
    COMMAND "${CMAKE_COMMAND}"
            "-DHFS_CLI=$<TARGET_FILE:hfs_hfs>"
            "-DHFS_CMAKE_COMMAND=${CMAKE_COMMAND}"
            -P "${CMAKE_CURRENT_LIST_DIR}/cli_contract_test.cmake"
  )
  set_tests_properties(
    edition.cli_contract
    PROPERTIES LABELS "cpp;cli;integration;edition-membership" TIMEOUT 30
  )
endif()
