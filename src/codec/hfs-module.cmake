if(HFS_ENABLE_CPP)
  set(_hfs_codec_locked_deps)
  get_property(_hfs_locked_names GLOBAL PROPERTY HFS_LOCKED_DEPENDENCY_NAMES)
  if("libisal" IN_LIST _hfs_locked_names)
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
      pkg_check_modules(_hfs_probe_isal QUIET "libisal>=2.31.0" "libisal<3.0")
      if(_hfs_probe_isal_FOUND)
        list(APPEND _hfs_codec_locked_deps libisal)
      endif()
    endif()
  endif()

  hfs_add_cpp_module(
    NAME codec
    TYPE STATIC_LIBRARY
    SOURCES codec.cc erasure_codec_port.cc isa_l.cc portable.cc
    MODULE_DEPENDENCIES platform_ports
    LOCKED_DEPENDENCIES ${_hfs_codec_locked_deps}
  )
  target_include_directories(
    hfs_codec
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
  target_link_libraries(hfs_codec PRIVATE "${CMAKE_DL_LIBS}")
  if(TARGET ISAL::isal)
    target_compile_definitions(hfs_codec PRIVATE HFS_HAS_LIBISAL=1)
  endif()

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
