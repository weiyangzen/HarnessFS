if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  hfs_add_cpp_module(
    NAME extension_io_contract
    TYPE TEST
    SOURCES extension_io_contract_test.cc
    MODULE_DEPENDENCIES extension_io
  )
  target_include_directories(
    hfs_extension_io_contract
    PRIVATE "${HFS_REPOSITORY_ROOT}/include"
  )
  set_tests_properties(
    cpp.extension_io_contract
    PROPERTIES LABELS "cpp;unit;extension-io-spi" TIMEOUT 30
  )

  find_program(HFS_C0095_C11_COMPILER NAMES cc clang gcc REQUIRED)
  add_test(
    NAME extension_io.abi_c11_contract
    COMMAND "${HFS_C0095_C11_COMPILER}" -std=c11 -Wall -Wextra -Werror
            -pedantic-errors -I "${HFS_REPOSITORY_ROOT}/include"
            "${CMAKE_CURRENT_LIST_DIR}/abi_c11_contract.c"
            -o "${CMAKE_CURRENT_BINARY_DIR}/extension-io-abi-c11-contract"
  )
  set_tests_properties(
    extension_io.abi_c11_contract
    PROPERTIES LABELS "cpp;unit;extension-io-spi" TIMEOUT 30
  )
endif()
