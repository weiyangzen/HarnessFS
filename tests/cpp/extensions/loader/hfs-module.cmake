if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  find_program(HFS_LOADER_C11_COMPILER NAMES cc clang gcc REQUIRED)
  set(_hfs_test_plugin_so
      "${CMAKE_CURRENT_BINARY_DIR}/libhfs_test_ext_v2${CMAKE_SHARED_LIBRARY_SUFFIX}")
  add_custom_command(
    OUTPUT "${_hfs_test_plugin_so}"
    COMMAND "${HFS_LOADER_C11_COMPILER}" -std=c11 -Wall -Wextra -Wpedantic -Werror
            -shared -fPIC -I "${HFS_REPOSITORY_ROOT}/include"
            "${CMAKE_CURRENT_LIST_DIR}/test_plugin.c"
            -o "${_hfs_test_plugin_so}"
    DEPENDS "${CMAKE_CURRENT_LIST_DIR}/test_plugin.c"
    COMMENT "Building C11 signed test extension plugin"
    VERBATIM
  )
  add_custom_target(hfs_test_ext_v2_plugin ALL DEPENDS "${_hfs_test_plugin_so}")

  hfs_add_cpp_module(
    NAME extension_signed_loader_contract
    TYPE TEST
    SOURCES signed_loader_test.cc
    MODULE_DEPENDENCIES extension_loader extension_control_spi extension_retention
  )
  target_include_directories(
    hfs_extension_signed_loader_contract
    PRIVATE "${HFS_REPOSITORY_ROOT}/include"
  )
  add_dependencies(hfs_extension_signed_loader_contract hfs_test_ext_v2_plugin)
  set_tests_properties(
    cpp.extension_signed_loader_contract
    PROPERTIES
      LABELS "cpp;unit;extension-loader"
      ENVIRONMENT "HFS_TEST_PLUGIN_SO=${_hfs_test_plugin_so}"
      TIMEOUT 60
  )
endif()
