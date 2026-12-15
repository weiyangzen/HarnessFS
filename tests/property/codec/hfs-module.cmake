hfs_add_cpp_module(
  NAME codec_property
  TYPE TEST
  SOURCES codec_property_test.cc
  MODULE_DEPENDENCIES codec
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  # Keep the item-specific profile independently selectable through CTest while
  # retaining the repository-wide cpp-unit label applied by the module API.
  set_tests_properties(
    cpp.codec_property
    PROPERTIES LABELS "cpp;unit;property;codec-property" TIMEOUT 180
  )

  # Exercise native ISA-L dispatch on builders without a system ISA-L.  The
  # existing codec contract module sorts before this manifest during discovery.
  if(TARGET codec_mock_isal)
    add_dependencies(hfs_codec_property codec_mock_isal)
    set_tests_properties(
      cpp.codec_property
      PROPERTIES ENVIRONMENT
                 "LD_LIBRARY_PATH=$<TARGET_FILE_DIR:codec_mock_isal>;DYLD_LIBRARY_PATH=$<TARGET_FILE_DIR:codec_mock_isal>;HFS_EXPECT_NATIVE_ISAL=1"
    )
  endif()
endif()
