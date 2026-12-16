if(HFS_BUILD_TESTING)
  find_package(Python3 COMPONENTS Interpreter REQUIRED)
  add_test(
    NAME build.w6_plt014_suite
    COMMAND "${CMAKE_COMMAND}" -E env PYTHONDONTWRITEBYTECODE=1 LC_ALL=C TZ=UTC
            "${Python3_EXECUTABLE}" -m unittest discover -v
            -s "${HFS_ACTIVE_MODULE_DIRECTORY}" -p "test_*.py"
  )
  set_tests_properties(
    build.w6_plt014_suite
    PROPERTIES LABELS "python;unit;build-contract;w6"
               ENVIRONMENT "PYTHONDONTWRITEBYTECODE=1"
               TIMEOUT 180
  )
endif()
