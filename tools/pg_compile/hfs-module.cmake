hfs_add_cpp_module(
  NAME pg_compile
  TYPE EXECUTABLE
  SOURCES main.cc
  MODULE_DEPENDENCIES placement
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  add_test(
    NAME cpp.pg_compile_cli
    COMMAND "${CMAKE_COMMAND}"
            "-DHFS_PG_COMPILE=$<TARGET_FILE:hfs_pg_compile>"
            -P "${HFS_REPOSITORY_ROOT}/tests/cpp/placement/pg_compile_cli_test.cmake"
  )
  set_tests_properties(cpp.pg_compile_cli PROPERTIES LABELS "cpp;unit")
endif()
