hfs_add_cpp_module(
  NAME repair_extension_contract
  TYPE TEST
  SOURCES repair_extension_contract_test.cc
  MODULE_DEPENDENCIES repair_scheduler_extension repair_reconstruction repair_verify repair_throttle codec manifest format
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  target_include_directories(
    hfs_repair_extension_contract
    PRIVATE "${HFS_REPOSITORY_ROOT}/include"
  )
  set_tests_properties(
    cpp.repair_extension_contract
    PROPERTIES LABELS "cpp;unit;extension-repair-spi;distributed-repair;metrics-integration"
               TIMEOUT 120
  )

  find_program(HFS_C0096_C11_COMPILER NAMES cc clang gcc REQUIRED)
  add_test(
    NAME repair_extension.abi_c11_contract
    COMMAND "${HFS_C0096_C11_COMPILER}" -std=c11 -Wall -Wextra -Werror
            -pedantic-errors -I "${HFS_REPOSITORY_ROOT}/include"
            "${CMAKE_CURRENT_LIST_DIR}/abi_c11_contract.c"
            -o "${CMAKE_CURRENT_BINARY_DIR}/repair-extension-abi-c11-contract"
  )
  set_tests_properties(
    repair_extension.abi_c11_contract
    PROPERTIES LABELS "cpp;unit;extension-repair-spi;distributed-repair;metrics-integration"
               TIMEOUT 30
  )
endif()
