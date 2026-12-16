hfs_add_cpp_module(
  NAME disaster_recovery_runner
  TYPE EXECUTABLE
  SOURCES runner.cc
  MODULE_DEPENDENCIES restore_backup
)

if(HFS_ENABLE_CPP)
  target_include_directories(
    hfs_disaster_recovery_runner
    PRIVATE "${HFS_REPOSITORY_ROOT}/include"
  )
  set_target_properties(
    hfs_disaster_recovery_runner
    PROPERTIES OUTPUT_NAME hfs-disaster-recovery-runner
  )
endif()
