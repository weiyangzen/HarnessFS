hfs_add_cpp_module(
  NAME codec_contract
  TYPE TEST
  SOURCES codec_contract_test.cc
  MODULE_DEPENDENCIES codec
)

# Exercise the dynamically selected ISA-L v2 C ABI even on builders that do not
# install ISA-L. The mock implements only the two ABI functions used by the
# codec; the independently compiled portable backend remains the byte oracle.
if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  add_library(codec_mock_isal SHARED
              "${HFS_ACTIVE_MODULE_DIRECTORY}/mock_isa_l.cc")
  set_target_properties(codec_mock_isal PROPERTIES OUTPUT_NAME isal SOVERSION 2)
  target_compile_features(codec_mock_isal PRIVATE cxx_std_20)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(codec_mock_isal PRIVATE -Wall -Wextra -Wpedantic -Werror)
  endif()
  add_dependencies(hfs_codec_contract codec_mock_isal)
  set_tests_properties(
    cpp.codec_contract
    PROPERTIES ENVIRONMENT
               "LD_LIBRARY_PATH=$<TARGET_FILE_DIR:codec_mock_isal>;DYLD_LIBRARY_PATH=$<TARGET_FILE_DIR:codec_mock_isal>;HFS_EXPECT_NATIVE_ISAL=1"
  )
endif()
