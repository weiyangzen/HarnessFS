if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  hfs_add_cpp_module(
    NAME extension_retention_contract
    TYPE TEST
    SOURCES retention_v2_test.cc
    MODULE_DEPENDENCIES extension_retention
  )
  target_include_directories(
    hfs_extension_retention_contract
    PRIVATE "${HFS_REPOSITORY_ROOT}/include"
  )
  set_tests_properties(
    cpp.extension_retention_contract
    PROPERTIES LABELS "cpp;unit;extension-retention-v2" TIMEOUT 30
  )

  find_program(HFS_RETENTION_C11_COMPILER NAMES cc clang gcc REQUIRED)
  add_test(
    NAME extension_retention.abi_c11_contract
    COMMAND "${HFS_RETENTION_C11_COMPILER}" -std=c11 -Wall -Wextra -Werror
            -pedantic-errors -I "${HFS_REPOSITORY_ROOT}/include"
            "${CMAKE_CURRENT_LIST_DIR}/abi_c11_contract.c"
            -o "${CMAKE_CURRENT_BINARY_DIR}/extension-retention-abi-c11"
  )
  set_tests_properties(
    extension_retention.abi_c11_contract
    PROPERTIES LABELS "cpp;unit;extension-retention-v2" TIMEOUT 30
  )
endif()
