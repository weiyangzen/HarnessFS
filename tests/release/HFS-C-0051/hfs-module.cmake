hfs_add_cpp_module(
  NAME hfs_c0051_exact_repair
  TYPE TEST
  SOURCES corruption_repair_test.cc
  MODULE_DEPENDENCIES repair_reconstruction repair_verify codec manifest format
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  target_compile_definitions(
    hfs_hfs_c0051_exact_repair
    PRIVATE
      "HFS_C0051_CORPUS_PATH=\"${HFS_ACTIVE_MODULE_DIRECTORY}/corruption-corpus.tsv\""
  )
  set_tests_properties(
    cpp.hfs_c0051_exact_repair
    PROPERTIES
      LABELS "cpp;fault;repair;distributed-repair;release;corruption"
      TIMEOUT 120
  )
endif()
