hfs_add_cpp_module(
  NAME locator_replay
  TYPE TEST
  SOURCES locator_replay_test.cc
  MODULE_DEPENDENCIES locator_journal
)
