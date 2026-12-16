if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  hfs_add_cpp_module(
    NAME edition_w6_test
    TYPE TEST
    SOURCES
      scale_admission_w6_test.cc
    MODULE_DEPENDENCIES
      edition_w6
      edition_community
      platform_ports
      cluster
      crypto
  )
  target_include_directories(
    hfs_edition_w6_test
    PRIVATE "${HFS_REPOSITORY_ROOT}/include"
  )
  set_tests_properties(
    cpp.edition_w6_test
    PROPERTIES LABELS "cpp;unit;w6;edition" TIMEOUT 60
  )

  find_program(HFS_PLT018_C11_COMPILER NAMES cc clang gcc REQUIRED)
  add_test(
    NAME edition.abi_v22_c11_contract
    COMMAND "${HFS_PLT018_C11_COMPILER}" -std=c11 -Wall -Wextra -Wpedantic
            -Werror -pedantic-errors -I "${HFS_REPOSITORY_ROOT}/include"
            "${CMAKE_CURRENT_LIST_DIR}/abi_v22_c11_contract.c"
            -o "${CMAKE_CURRENT_BINARY_DIR}/edition-abi-v22-c11-contract"
  )
  set_tests_properties(
    edition.abi_v22_c11_contract
    PROPERTIES LABELS "cpp;unit;w6;edition" TIMEOUT 30
  )
endif()
