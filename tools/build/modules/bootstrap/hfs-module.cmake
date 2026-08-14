hfs_add_cpp_module(
  NAME build_smoke
  TYPE EXECUTABLE
  ROOT_RELATIVE
  SOURCES src/build_smoke.cc
)

hfs_add_cpp_module(
  NAME build_smoke_unit
  TYPE TEST
  ROOT_RELATIVE
  SOURCES tests/cpp/build_smoke.cc
)
