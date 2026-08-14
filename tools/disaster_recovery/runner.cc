#include <harnessfs/restore/restore.hpp>

#include <charconv>
#include <cstdint>
#include <iostream>
#include <map>
#include <string_view>

namespace {

bool number(std::string_view input, std::uint64_t& output) {
  const auto [end, error] =
      std::from_chars(input.data(), input.data() + input.size(), output);
  return error == std::errc{} && end == input.data() + input.size();
}

int usage(std::string_view detail = {}) {
  if (!detail.empty()) std::cerr << "disaster-recovery: " << detail << '\n';
  std::cerr <<
      "usage: hfs-disaster-recovery-runner --backup-completed SEC "
      "--disaster-declared SEC --restore-started SEC --serving SEC "
      "--maximum-schedule-gap SEC\n";
  return 2;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 11) return usage("five timestamp/interval options are required");
  std::map<std::string_view, std::uint64_t*> options;
  harnessfs::restore::RecoveryTiming timing;
  options.emplace("--backup-completed",
                  &timing.selected_backup_completed_unix_seconds);
  options.emplace("--disaster-declared",
                  &timing.disaster_declared_unix_seconds);
  options.emplace("--restore-started", &timing.restore_started_unix_seconds);
  options.emplace("--serving", &timing.serving_unix_seconds);
  options.emplace("--maximum-schedule-gap",
                  &timing.maximum_measured_schedule_gap_seconds);
  for (int index = 1; index < argc; index += 2) {
    const auto found = options.find(argv[index]);
    if (found == options.end() || found->second == nullptr ||
        !number(argv[index + 1], *found->second)) {
      return usage("unknown, duplicate, or nonnumeric option");
    }
    found->second = nullptr;
  }
  for (const auto& [name, value] : options) {
    (void)name;
    if (value != nullptr) return usage("missing option");
  }
  auto report = harnessfs::restore::evaluate_objectives(timing);
  if (!report) {
    std::cerr << "disaster-recovery: "
              << harnessfs::restore::to_string(report.error().code) << '\n';
    return 2;
  }
  std::cout << "DISASTER_RECOVERY_OBJECTIVES v1\n"
            << "RPO_SECONDS " << report.value().metadata_rpo_seconds << '\n'
            << "RPO_TARGET_SECONDS "
            << report.value().metadata_rpo_target_seconds << '\n'
            << "MAXIMUM_SCHEDULE_GAP_SECONDS "
            << report.value().maximum_schedule_gap_seconds << '\n'
            << "RTO_SECONDS " << report.value().restore_rto_seconds << '\n'
            << "RPO_TARGET_MET "
            << (report.value().rpo_target_met ? "yes" : "no") << '\n'
            << "PUBLISHED yes\n";
  return report.value().rpo_target_met ? 0 : 1;
}
