hfs_add_cpp_module(
  NAME distributed_repair_conformance
  TYPE TEST
  SOURCES distributed_repair_conformance_test.cc
  MODULE_DEPENDENCIES repair_replacement repair_reconstruction repair_verify codec manifest format
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.distributed_repair_conformance
    PROPERTIES LABELS "cpp;fault;repair;replacement;distributed-repair"
               TIMEOUT 120
  )
endif()
