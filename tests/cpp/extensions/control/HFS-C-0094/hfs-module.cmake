if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  hfs_add_cpp_module(
    NAME extension_control_spi_contract
    TYPE TEST
    SOURCES control_extension_contract_test.cc
    MODULE_DEPENDENCIES extension_control_spi platform_ports
  )
  target_include_directories(
    hfs_extension_control_spi_contract
    PRIVATE "${HFS_REPOSITORY_ROOT}/include"
  )
  set_tests_properties(
    cpp.extension_control_spi_contract
    PROPERTIES
      LABELS "cpp;unit;extension-control-spi;metrics-integration;placement"
      TIMEOUT 30
  )

  find_program(HFS_C0094_C11_COMPILER NAMES cc clang gcc REQUIRED)
  add_test(
    NAME extension.control_abi_c11_contract
    COMMAND "${CMAKE_COMMAND}"
            "-DHFS_C_COMPILER=${HFS_C0094_C11_COMPILER}"
            "-DHFS_SOURCE_ROOT=${HFS_REPOSITORY_ROOT}"
            "-DHFS_TEST_SOURCE=${CMAKE_CURRENT_LIST_DIR}/abi_c11_contract.c"
            "-DHFS_TEST_BINARY=${CMAKE_CURRENT_BINARY_DIR}/extension-control-abi-c11"
            -P "${CMAKE_CURRENT_LIST_DIR}/abi_c11_contract.cmake"
  )
  set_tests_properties(
    extension.control_abi_c11_contract
    PROPERTIES LABELS "cpp;unit;extension-control-spi" TIMEOUT 30
  )
endif()
