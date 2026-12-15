hfs_add_cpp_module(
  NAME platform_ports_test
  TYPE TEST
  SOURCES
    ports_and_queues_test.cc
  MODULE_DEPENDENCIES
    platform_ports
    daemon_queues
    cluster
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.platform_ports_test
    PROPERTIES LABELS "cpp;unit;ports;queues" TIMEOUT 60
  )
endif()
