hfs_add_cpp_module(
  NAME posix_profile
  TYPE TEST
  SOURCES posix_profile.cc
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
endif()
