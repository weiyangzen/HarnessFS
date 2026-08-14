if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME format
    TYPE INTERFACE_LIBRARY
  )
  target_include_directories(
    hfs_format
    INTERFACE "${HFS_REPOSITORY_ROOT}/include"
  )

  hfs_add_cpp_module(
    NAME format_contract
    TYPE TEST
    SOURCES format_contract_test.cc
    MODULE_DEPENDENCIES format
  )

  if(HFS_BUILD_TESTING)
    add_test(
      NAME build.format_profile_isolation
      COMMAND "${CMAKE_COMMAND}"
              "-DHFS_SOURCE_ROOT=${HFS_REPOSITORY_ROOT}"
              "-DHFS_CMAKE_COMMAND=${CMAKE_COMMAND}"
              "-DHFS_TEST_ROOT=${CMAKE_CURRENT_BINARY_DIR}/format-profile-isolation"
              -P "${HFS_ACTIVE_MODULE_DIRECTORY}/HFS-C-0098/format_profile_isolation_test.cmake"
    )
    set_tests_properties(
      build.format_profile_isolation
      PROPERTIES LABELS "cpp;build-contract" TIMEOUT 120
    )
  endif()
endif()
