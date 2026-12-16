hfs_add_cpp_module(
  NAME posix_profile
  TYPE TEST
  SOURCES posix_profile.cc
)

hfs_add_cpp_module(
  NAME ver006_shadow_and_clone
  TYPE TEST
  SOURCES ver006_shadow_and_clone_test.cc
  MODULE_DEPENDENCIES
    client_version_shadow
    client_core
    versioning
    snapshot
    namespace_quota_v2
    namespace_core
    manifest
    format
    crypto
    wal
    platform_ports
    cluster
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  target_compile_definitions(
    hfs_posix_profile PRIVATE
    HFS_POSIX_INVENTORY_DIR="${CMAKE_CURRENT_LIST_DIR}"
  )
  set_tests_properties(
    cpp.posix_profile
    PROPERTIES LABELS "cpp;unit;posix" TIMEOUT 60
  )
  set_tests_properties(
    cpp.ver006_shadow_and_clone
    PROPERTIES LABELS "cpp;unit;posix;versioning" TIMEOUT 120
  )
endif()
