#pragma once

#include <filesystem>
#include <iosfwd>

namespace harnessfs::daemon::w6 {

// Attempts to dispatch a Wave-6 v2.2 CLI command (`hfs git serve --stdio`,
// `hfs topology recommend|explain|plan-switch|switch`, and Wave-6 enabled
// `hfs workspace|repo|mr`).
//
// Returns `false` when the invocation must fall through untouched to the frozen
// Community `hfs.cli.v2` (`0x0F`) CLI dispatcher (preserving 100% backward
// compatibility with PLT-012 & VER-007).
//
// Returns `true` and populates `exit_code_out` when handled by Wave-6.
[[nodiscard]] bool try_dispatch_w6_cli(int argc, const char* const* argv,
                                       const std::filesystem::path& state_dir,
                                       std::istream& in, std::ostream& out,
                                       std::ostream& err, int& exit_code_out);

}  // namespace harnessfs::daemon::w6
