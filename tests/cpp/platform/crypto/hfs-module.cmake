hfs_add_cpp_module(
  NAME platform_crypto_test
  TYPE TEST
  SOURCES crypto_vectors_test.cc
  MODULE_DEPENDENCIES crypto
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.platform_crypto_test
    PROPERTIES LABELS "cpp;unit;crypto" TIMEOUT 60
  )
endif()
