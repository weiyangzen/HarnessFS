# M-060 Wave-6 Release Closure Gate Test Registration (zero DEFER)
find_package(Python3 REQUIRED COMPONENTS Interpreter)
add_test(
  NAME release.m060_w6_release_gate
  COMMAND "${Python3_EXECUTABLE}" -m unittest
          "${CMAKE_CURRENT_LIST_DIR}/test_m060_release_gate.py"
  WORKING_DIRECTORY "${HFS_REPOSITORY_ROOT}"
)
