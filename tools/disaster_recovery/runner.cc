#include <harnessfs/restore/backup_restore.hpp>

#include <charconv>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace br = harnessfs::restore::backup_restore;

namespace {

bool parse_u64(std::string_view input, std::uint64_t& output) {
  const auto [end, err] = std::from_chars(input.data(), input.data() + input.size(), output);
  return err == std::errc{} && end == input.data() + input.size();
}

int usage(std::string_view detail = {}) {
  if (!detail.empty()) std::cerr << "disaster-recovery: " << detail << '\n';
  std::cerr << "usage: hfs-disaster-recovery-runner --backup-completed SEC "
               "--disaster-declared SEC --restore-started SEC --serving SEC "
               "--maximum-schedule-gap SEC [--acknowledge-rpo-breach]\n"
               "       hfs-disaster-recovery-runner --execute-restore --repository DIR "
               "--target-dir DIR --topology 2|3|4 --source-cluster UUID_HEX "
               "--trust-signer ID --trust-pubkey PUB_HEX [--disaster-declared SEC] "
               "[--maximum-schedule-gap SEC] [--acknowledge-rpo-breach]\n";
  return 2;
}

int emit_objectives(const br::RecoveryObjectives& obj, bool ack_breach) {
  std::cout << "DISASTER_RECOVERY_OBJECTIVES v1\n"
            << "RPO_SECONDS " << obj.metadata_rpo_seconds << '\n'
            << "RPO_TARGET_SECONDS " << obj.metadata_rpo_target_seconds << '\n'
            << "MAXIMUM_SCHEDULE_GAP_SECONDS " << obj.maximum_schedule_gap_seconds << '\n'
            << "RTO_SECONDS " << obj.restore_rto_seconds << '\n'
            << "RPO_TARGET_MET " << (obj.rpo_target_met ? "yes" : "no") << '\n'
            << "PUBLISHED yes\n";
  return (obj.rpo_target_met || ack_breach) ? 0 : 1;
}

int run_live_restore(int argc, char** argv) {
  std::string repo_dir, target_dir, signer_id, pub_hex, cluster_hex;
  std::uint64_t topology = 0, gap = br::kMetadataRpoTargetSeconds;
  std::optional<std::uint64_t> declared_opt;
  bool ack_breach = false;
  for (int i = 1; i < argc; ++i) {
    const std::string_view flag(argv[i]);
    if (flag == "--execute-restore") continue;
    if (flag == "--acknowledge-rpo-breach") { ack_breach = true; continue; }
    if (i + 1 >= argc) return usage("missing option value");
    const std::string_view val(argv[++i]);
    if (flag == "--repository") repo_dir = std::string(val);
    else if (flag == "--target-dir") target_dir = std::string(val);
    else if (flag == "--trust-signer") signer_id = std::string(val);
    else if (flag == "--trust-pubkey") pub_hex = std::string(val);
    else if (flag == "--source-cluster") cluster_hex = std::string(val);
    else if (flag == "--topology") { if (!parse_u64(val, topology)) return usage("bad topology"); }
    else if (flag == "--maximum-schedule-gap") { if (!parse_u64(val, gap)) return usage("bad schedule gap"); }
    else if (flag == "--disaster-declared") {
      std::uint64_t d = 0; if (!parse_u64(val, d)) return usage("bad disaster-declared");
      declared_opt = d;
    } else return usage("unknown execute-restore option");
  }
  if (repo_dir.empty() || target_dir.empty() || signer_id.empty() || topology < 2 || topology > 4)
    return usage("incomplete execute-restore arguments");
  auto src_uuid = br::parse_uuid_hex(cluster_hex);
  auto pub_key = br::parse_digest_hex(pub_hex);
  if (!src_uuid || !pub_key) return usage("invalid hex UUID or Ed25519 public key");

  auto repo = br::DirectoryBackupRepository::open(repo_dir, false);
  if (!repo) return usage("unable to open backup repository");
  br::Ed25519TrustAnchor trust(signer_id, pub_key.value());
  auto sel = br::select_newest_valid(*repo.value(), trust, src_uuid.value(), false);
  if (!sel) {
    std::cerr << "disaster-recovery: " << br::to_string(sel.error().code) << '\n';
    return 2;
  }

  const auto now_sys = static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::system_clock::now().time_since_epoch()).count());
  const std::uint64_t backup_completed =
      sel.value().receipt ? sel.value().receipt->completed_unix_seconds : now_sys;
  const std::uint64_t disaster_declared = declared_opt.value_or(std::max(now_sys, backup_completed));
  const std::uint64_t restore_started = std::max(now_sys, disaster_declared);
  const auto mono_start = std::chrono::steady_clock::now();

  std::vector<std::filesystem::path> node_dirs;
  for (std::uint64_t s = 0; s != topology; ++s) {
    node_dirs.push_back(std::filesystem::path(target_dir) / ("node-" + std::to_string(s)));
  }
  auto target = br::ReplacementCluster::open_target(std::move(node_dirs));
  if (!target) {
    std::cerr << "disaster-recovery: " << br::to_string(target.error().code) << '\n';
    return 2;
  }
  const auto elapsed_s = static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::steady_clock::now() - mono_start).count());
  br::BootstrapRequest req;
  req.expected_source_cluster = src_uuid.value();
  req.operation_id = br::digest_bytes({reinterpret_cast<const br::Byte*>(target_dir.data()), target_dir.size()});
  req.rotation_entropy = br::digest_bytes(sel.value().manifest_digest);
  req.acknowledge_rpo_breach = ack_breach;
  req.timing = {backup_completed, disaster_declared, restore_started, restore_started + elapsed_s, gap};

  br::OffClusterRestoreEngine engine;
  auto rep = engine.bootstrap(*repo.value(), trust, req, target.value());
  if (!rep && rep.error().code == br::Errc::rpo_exceeded) {
    auto obj = br::evaluate_objectives(req.timing);
    if (obj) return emit_objectives(obj.value(), false);
  }
  if (!rep) {
    std::cerr << "disaster-recovery: " << br::to_string(rep.error().code) << '\n';
    return 2;
  }
  const auto total_s = static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::steady_clock::now() - mono_start).count());
  auto final_timing = req.timing;
  final_timing.serving_unix_seconds = restore_started + total_s;
  auto final_obj = br::evaluate_objectives(final_timing);
  if (!final_obj) return 2;
  return emit_objectives(final_obj.value(), ack_breach);
}

}  // namespace

int main(int argc, char** argv) {
  for (int i = 1; i < argc; ++i) {
    if (std::string_view(argv[i]) == "--execute-restore") return run_live_restore(argc, argv);
  }
  bool ack_breach = false;
  br::RecoveryTiming timing;
  std::map<std::string_view, std::uint64_t*> options{
      {"--backup-completed", &timing.selected_backup_completed_unix_seconds},
      {"--disaster-declared", &timing.disaster_declared_unix_seconds},
      {"--restore-started", &timing.restore_started_unix_seconds},
      {"--serving", &timing.serving_unix_seconds},
      {"--maximum-schedule-gap", &timing.maximum_measured_schedule_gap_seconds},
  };
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    if (arg == "--acknowledge-rpo-breach") {
      if (ack_breach) return usage("duplicate --acknowledge-rpo-breach");
      ack_breach = true;
      continue;
    }
    const auto found = options.find(arg);
    if (found == options.end() || found->second == nullptr || i + 1 >= argc ||
        !parse_u64(argv[++i], *found->second)) {
      return usage("unknown, duplicate, or nonnumeric option");
    }
    found->second = nullptr;
  }
  for (const auto& [name, ptr] : options) {
    (void)name;
    if (ptr != nullptr) return usage("five timestamp/interval options are required");
  }
  auto report = br::evaluate_objectives(timing);
  if (!report) {
    std::cerr << "disaster-recovery: " << br::to_string(report.error().code) << '\n';
    return 2;
  }
  return emit_objectives(report.value(), ack_breach);
}
