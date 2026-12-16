if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  find_program(HFS_VER007_C11_COMPILER NAMES cc clang gcc REQUIRED)
  set(_hfs_ver007_plugin_so
      "${CMAKE_CURRENT_BINARY_DIR}/libhfs_ver007_retention_v2${CMAKE_SHARED_LIBRARY_SUFFIX}")
  add_custom_command(
    OUTPUT "${_hfs_ver007_plugin_so}"
    COMMAND "${HFS_VER007_C11_COMPILER}" -std=c11 -Wall -Wextra -Wpedantic -Werror
            -shared -fPIC -I "${HFS_REPOSITORY_ROOT}/include"
            "${CMAKE_CURRENT_LIST_DIR}/synthetic_retention_plugin.c"
            -o "${_hfs_ver007_plugin_so}"
    DEPENDS "${CMAKE_CURRENT_LIST_DIR}/synthetic_retention_plugin.c"
    COMMENT "Building VER-007 synthetic C11 ABI v2 retention plugin"
    VERBATIM
  )
  add_custom_target(hfs_ver007_retention_plugin ALL DEPENDS "${_hfs_ver007_plugin_so}")

  hfs_add_cpp_module(
    NAME ver007_versioning_e2e
    TYPE TEST
    SOURCES ver007_e2e_test.cc
    MODULE_DEPENDENCIES
      versioning
      snapshot
      manifest
      namespace_core
      namespace_attributes
      namespace_handles
      namespace_quota_v2
      quota_reserve
      quota_admission
      gc_proof
      gc_proof_ver_bridge
      client_version_shadow
      extension_retention
      extension_loader
      edition_community
      format
      crypto
      wal
      platform_ports
      cluster
  )
  target_include_directories(
    hfs_ver007_versioning_e2e
    PRIVATE "${HFS_REPOSITORY_ROOT}/include"
  )
  add_dependencies(hfs_ver007_versioning_e2e hfs_ver007_retention_plugin)
  set_tests_properties(
    cpp.ver007_versioning_e2e
    PROPERTIES
      LABELS "cpp;unit;versioning;e2e;ver007"
      ENVIRONMENT "HFS_VER007_RETENTION_PLUGIN_SO=${_hfs_ver007_plugin_so}"
      TIMEOUT 120
  )
endif()
