if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME codec
    TYPE STATIC_LIBRARY
    SOURCES codec.cc isa_l.cc portable.cc
  )
  target_include_directories(
    hfs_codec
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(hfs_codec PRIVATE "${CMAKE_DL_LIBS}")

  if(HFS_BUILD_TESTING)
    add_test(
      NAME build.codec_profile_isolation
      COMMAND "${CMAKE_COMMAND}"
              "-DHFS_SOURCE_ROOT=${HFS_REPOSITORY_ROOT}"
              "-DHFS_CMAKE_COMMAND=${CMAKE_COMMAND}"
              "-DHFS_TEST_ROOT=${CMAKE_CURRENT_BINARY_DIR}/codec-profile-isolation"
              -P "${HFS_REPOSITORY_ROOT}/tests/cpp/codec/HFS-C-0098/codec_profile_isolation_test.cmake"
    )
    set_tests_properties(
      build.codec_profile_isolation
      PROPERTIES LABELS "cpp;build-contract" TIMEOUT 120
    )
  endif()
endif()
