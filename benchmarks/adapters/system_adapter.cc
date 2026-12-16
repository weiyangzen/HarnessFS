#include "system_adapter.hpp"

#include <cctype>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <stdexcept>
#include <system_error>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <fstream>

namespace harnessfs::benchmark {
namespace {

constexpr std::uint64_t kMemoryBytes = 17179869184ULL;
constexpr std::uint64_t kScratchBytes = 1099511627776ULL;
constexpr std::uint64_t kNetworkBps = 10000000000ULL;

ResourceEnvelope distributed_resources() {
  return {.cpu_set = "2-9",
          .numa_nodes = "0",
          .memory_bytes = kMemoryBytes,
          .scratch_bytes = kScratchBytes,
          .network_bits_per_second = kNetworkBps,
          .process_limit = 4096,
          .host_ids = {"hfs-bench-client-01", "hfs-bench-storage-01",
                       "hfs-bench-storage-02"},
          .device_ids = {"nvme-eui.0025385b01a00001",
                         "nvme-eui.0025385b01a00002"}};
}

ResourceEnvelope local_resources() {
  auto resources = distributed_resources();
  resources.host_ids = {"hfs-bench-client-01"};
  resources.device_ids = {"nvme-eui.0025385b01c00001",
                          "nvme-eui.0025385b01c00002"};
  return resources;
}

DurabilityContract equivalent_durability() {
  return {.acknowledgement_point = "commit_after_all_required_members_stable",
          .flush_primitive = "fsync_or_fua_equivalent",
          .stable_media_required = true,
          .tolerated_storage_failures = 1,
          .degraded_write_policy = "block_until_declared_protection_restored",
          .client_write_cache = "disabled_or_stably_flushed_before_ack",
          .server_write_cache = "power_loss_safe_or_disabled"};
}

Command command(std::string phase, std::initializer_list<const char*> argv) {
  Command value;
  value.phase = std::move(phase);
  for (const auto* argument : argv) {
    value.argv.emplace_back(argument);
  }
  return value;
}

void throw_errno(std::string_view operation) {
  throw std::system_error(errno, std::generic_category(), std::string(operation));
}

void write_all(int descriptor, const std::string& payload) {
  std::size_t offset = 0;
  while (offset != payload.size()) {
    const auto written = ::write(descriptor, payload.data() + offset,
                                 payload.size() - offset);
    if (written < 0) {
      if (errno == EINTR) {
        continue;
      }
      throw_errno("write fixture");
    }
    offset += static_cast<std::size_t>(written);
  }
}

void add_reason(Assessment& assessment, bool failure, std::string reason) {
  if (failure) {
    assessment.reasons.push_back(std::move(reason));
  }
}

}  // namespace

const std::vector<AdapterRecipe>& adapter_registry() {
  // Digests are of the public JSON files and their canonical command_plan
  // arrays. Tests independently bind them to the checked-in bytes.
  static const std::vector<AdapterRecipe> recipes = {
      {.id = "harnessfs-community",
       .role = "candidate",
       .version = "2.0.0-community",
       .configuration_path =
           "benchmarks/adapters/harnessfs-community.v1.json",
       .configuration_sha256 =
           "af6e88c42443242f6ec872052626bb267d6c7c27f1421d102c8ff24e18a281b3",
       .command_plan_sha256 =
           "c6ae7471ef768f6fe6180b33c73d02dfdaad1153eaca2dc1696512e7324ac7b2",
       .protection = "rep2-all-members-stable",
       .required_stable_members = 2,
       .durability = equivalent_durability(),
       .ceiling = distributed_resources(),
       .commands = {
           command("configure", {"hfs", "init", "--name", "hfsbench",
                                  "--advertise", "{server}", "--disk",
                                  "{device0}", "--apply", "{plan_sha256}"}),
           command("mount", {"hfs", "mount", "{mount}"}),
           command("cache-reset", {"hfs", "unmount"}),
           command("cache-reset", {"hfs", "mount", "{mount}"}),
           command("stable-write-proof", {"hfs", "status"}),
           command("metadata-proof", {"hfs", "fsck"})}},
      {.id = "local-nvme",
       .role = "hardware_ceiling",
       .version = "linux-md-6.8.0/e2fsprogs-1.47.0",
       .configuration_path = "benchmarks/adapters/local-nvme.v1.json",
       .configuration_sha256 =
           "405eebd5e0ff3b4628a556ffe685d1286ccf0bcc002c0784c19ae13bbf16714c",
       .command_plan_sha256 =
           "c4fc8657d9a028f2c94b2e2fc191a1f41b0641befea3f1d083a0d199ce308ced",
       .protection = "raid1-all-members-stable",
       .required_stable_members = 2,
       .durability = equivalent_durability(),
       .ceiling = local_resources(),
       .commands = {
           command("configure", {"mdadm", "--create", "/dev/md/hfsbench",
                                  "--level=1", "--raid-devices=2", "{device0}",
                                  "{device1}"}),
           command("mount", {"mount", "-t", "ext4", "-o",
                              "rw,data=ordered,barrier=1,nodelalloc", "/dev/md/hfsbench",
                              "{mount}"}),
           command("cache-reset", {"vmtouch", "-e", "{mount}"}),
           command("cache-reset", {"blockdev", "--flushbufs",
                                    "/dev/md/hfsbench"}),
           command("stable-write-proof", {"mdadm", "--detail", "--test",
                                           "/dev/md/hfsbench"}),
           command("metadata-proof", {"debugfs", "-R", "logdump -O",
                                       "/dev/md/hfsbench"})}},
      {.id = "nfsv4.2",
       .role = "competitor",
       .version = "nfs-utils-2.6.4/ubuntu-24.04",
       .configuration_path = "benchmarks/adapters/nfsv4.2.v1.json",
       .configuration_sha256 =
           "689dd7a566eeb7da95c0aa3d40405838cf25ac1d5a599cdfea4b76c6e23c07fe",
       .command_plan_sha256 =
           "991ce27621913ae9e9fc185102e4048994b7caff57ca14e2b6b7e9f4f7d9c0c0",
       .protection = "raid1-nfs-file-sync-all-members-stable",
       .required_stable_members = 2,
       .durability = equivalent_durability(),
       .ceiling = distributed_resources(),
       .commands = {
           command("configure", {"exportfs", "-rav"}),
           command("mount", {"mount", "-t", "nfs4", "-o",
                              "vers=4.2,proto=tcp,sync,noac", "{server}:/bench",
                              "{mount}"}),
           command("cache-reset", {"nfsstat", "--zero"}),
           command("cache-reset", {"vmtouch", "-e", "{mount}"}),
           command("cache-reset", {"blockdev", "--flushbufs",
                                    "/dev/md/hfsbench"}),
           command("stable-write-proof",
                   {"tshark", "-r", "{capture}", "-Y",
                    "nfs.procedure_v4==38 && nfs.write.stable_how==2"}),
           command("metadata-proof", {"exportfs", "-v"})}},
      {.id = "beegfs",
       .role = "competitor",
       .version = "beegfs-7.4.4",
       .configuration_path = "benchmarks/adapters/beegfs.v1.json",
       .configuration_sha256 =
           "7165cb24d4af947c45e6f79f24ae2706f7745f9507df66b6ddff834c35f30efd",
       .command_plan_sha256 =
           "03f01bc7465e893f8ab69f2541490fb73b1b845e380bb0fb165791e26782e4b1",
       .protection = "beegfs-buddy-all-members-stable",
       .required_stable_members = 2,
       .durability = equivalent_durability(),
       .ceiling = distributed_resources(),
       .commands = {
           command("configure", {"beegfs-ctl", "--addmirrorgroup", "--automatic",
                                  "--nodetype=storage"}),
           command("mount", {"mount", "-t", "beegfs", "-o",
                              "cfgFile={config},tuneUseGlobalFileLocks=true", "beegfs_nodev",
                              "{mount}"}),
           command("cache-reset", {"beegfs-ctl", "--dropcache",
                                    "--mount={mount}"}),
           command("cache-reset", {"vmtouch", "-e", "{mount}"}),
           command("stable-write-proof", {"beegfs-ctl", "--getentryinfo",
                                           "{fixture}", "--verbose"}),
           command("metadata-proof", {"beegfs-ctl", "--listmirrorgroups",
                                       "--nodetype=meta"})}},
      {.id = "cephfs",
       .role = "competitor",
       .version = "ceph-19.2.3",
       .configuration_path = "benchmarks/adapters/cephfs.v1.json",
       .configuration_sha256 =
           "391d36c65f779783c854605dd8e67f1f0c96136e034b99a5810b1a6b4d79c827",
       .command_plan_sha256 =
           "73b576284de0ba5c9cce3c92e46bf7976b544de785b1e86b54a16c4fc3209d7c",
       .protection = "ceph-replicated-size2-min-size2-all-stable",
       .required_stable_members = 2,
       .durability = equivalent_durability(),
       .ceiling = distributed_resources(),
       .commands = {
           command("configure", {"ceph", "osd", "pool", "set", "hfsbench_data",
                                  "size", "2"}),
           command("configure", {"ceph", "osd", "pool", "set", "hfsbench_data",
                                  "min_size", "2"}),
           command("configure", {"ceph", "osd", "pool", "set",
                                  "hfsbench_metadata", "size", "2"}),
           command("configure", {"ceph", "osd", "pool", "set",
                                  "hfsbench_metadata", "min_size", "2"}),
           command("mount", {"mount", "-t", "ceph", "{monitors}:/", "{mount}",
                              "-o", "fs=hfsbench,write_congestion_kb=0"}),
           command("cache-reset", {"ceph", "tell", "mds.hfsbench:0", "cache",
                                    "drop", "0"}),
           command("cache-reset", {"vmtouch", "-e", "{mount}"}),
           command("stable-write-proof", {"ceph", "osd", "pool", "get",
                                           "hfsbench_data", "all"}),
           command("metadata-proof", {"ceph", "fs", "status", "hfsbench", "-f",
                                       "json"})}}};
  return recipes;
}

const AdapterRecipe* find_adapter(std::string_view id) {
  const auto& registry = adapter_registry();
  const auto found = std::find_if(registry.begin(), registry.end(),
                                  [id](const auto& recipe) {
                                    return recipe.id == id;
                                  });
  return found == registry.end() ? nullptr : &*found;
}

FixtureEvidence run_durable_fixture(const std::filesystem::path& mount_root,
                                    std::string_view system_id) {
  if (system_id.empty()) {
    throw std::invalid_argument("fixture system ID must not be empty");
  }
  std::filesystem::create_directories(mount_root);
  const auto temporary = mount_root / (".hfs-durable-" + std::string(system_id));
  const auto durable = mount_root / ("hfs-durable-" + std::string(system_id));
  const std::string payload =
      "HarnessFS benchmark durable fixture v1\n" + std::string(system_id) + "\n";

  int file = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
                    0600);
  if (file < 0) {
    throw_errno("open fixture");
  }
  bool file_synced = false;
  try {
    write_all(file, payload);
    if (::fsync(file) != 0) {
      throw_errno("fsync fixture");
    }
    file_synced = true;
    if (::close(file) != 0) {
      file = -1;
      throw_errno("close fixture");
    }
    file = -1;
  } catch (...) {
    if (file >= 0) {
      ::close(file);
    }
    throw;
  }
  std::filesystem::rename(temporary, durable);

  const int directory = ::open(mount_root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (directory < 0) {
    throw_errno("open fixture directory");
  }
  bool directory_synced = false;
  if (::fsync(directory) == 0) {
    directory_synced = true;
  } else {
    const auto saved = errno;
    ::close(directory);
    errno = saved;
    throw_errno("fsync fixture directory");
  }
  if (::close(directory) != 0) {
    throw_errno("close fixture directory");
  }

  std::ifstream input(durable, std::ios::binary);
  if (!input) {
    throw std::runtime_error("fixture reopen failed");
  }
  const std::string observed((std::istreambuf_iterator<char>(input)),
                             std::istreambuf_iterator<char>());
  if (input.bad()) {
    throw std::runtime_error("fixture readback failed");
  }
  return {.bytes = observed.size(),
          .content_matches = observed == payload,
          .stable_file_sync = file_synced,
          .metadata_directory_sync = directory_synced};
}

Assessment assess_for_scoring(const AdapterRecipe& expected,
                              const RunEvidence& observed) {
  Assessment result;
  add_reason(result, observed.system_id != expected.id, "system-id-mismatch");
  add_reason(result, observed.version != expected.version, "software-version-drift");
  add_reason(result, observed.configuration_sha256 != expected.configuration_sha256,
             "configuration-drift");
  add_reason(result, observed.command_plan_sha256 != expected.command_plan_sha256,
             "hidden-retune-or-command-drift");
  add_reason(result, observed.observed_resources != expected.ceiling,
             "resource-envelope-drift");
  add_reason(result, observed.fixture.bytes == 0, "empty-fixture");
  add_reason(result, !observed.fixture.content_matches, "fixture-readback-failed");
  add_reason(result, !observed.fixture.stable_file_sync, "fixture-fsync-failed");
  add_reason(result, !observed.fixture.metadata_directory_sync,
             "fixture-metadata-fsync-failed");
  add_reason(result, observed.cache_reset_exit_code != 0,
             "cache-reset-command-failed");
  add_reason(result,
             observed.cache_generation_after <= observed.cache_generation_before,
             "cache-reset-not-positively-verified");
  add_reason(result, !observed.stable_write_verified,
             "stable-write-not-positively-verified");
  add_reason(result, observed.stable_member_acks != expected.required_stable_members,
             "required-stable-member-acks-mismatch");
  add_reason(result, observed.observed_protection != expected.protection,
             "protection-layout-not-equivalent");
  add_reason(result, observed.observed_durability != expected.durability,
             "durability-contract-not-equivalent");
  add_reason(result, !observed.protection_verified,
             "replication-or-ec-not-positively-verified");
  add_reason(result, !observed.metadata_durability_verified,
             "metadata-durability-not-positively-verified");
  add_reason(result, observed.hidden_retune_detected, "hidden-retune-detected");
  add_reason(result, !observed.host_allowlist_enforced,
             "host-allowlist-not-enforced");
  add_reason(result, !observed.device_allowlist_enforced,
             "device-allowlist-not-enforced");
  add_reason(result, !observed.network_ceiling_enforced,
             "network-ceiling-not-enforced");
  add_reason(result, !observed.cpu_ceiling_enforced,
             "cpu-ceiling-not-enforced");
  add_reason(result, !observed.memory_ceiling_enforced,
             "memory-ceiling-not-enforced");
  add_reason(result, !observed.scratch_ceiling_enforced,
             "scratch-ceiling-not-enforced");
  if (result.reasons.empty()) {
    result.disposition = Disposition::scored;
  }
  return result;
}

const char* disposition_name(Disposition disposition) {
  return disposition == Disposition::scored ? "scored" :
                                               "diagnostic_non_equivalent";
}

bool has_unresolved_token(std::string_view text) noexcept {
  return text.find('{') != std::string_view::npos ||
         text.find('}') != std::string_view::npos;
}

namespace {

std::string lookup_var(std::string_view key, const AdapterVariables& vars) {
  if (key == "server") return vars.server;
  if (key == "device0") return vars.device0;
  if (key == "device1") return vars.device1;
  if (key == "mount") return vars.mount;
  if (key == "config") return vars.config;
  if (key == "fixture") return vars.fixture;
  if (key == "capture") return vars.capture;
  if (key == "cache_proof") return vars.cache_proof;
  if (key == "plan_sha256") return vars.plan_sha256;
  if (key == "monitors") return vars.monitors;
  if (key == "storage_identity") return vars.storage_identity;
  return {};
}

bool expand_one_arg(std::string_view raw, const AdapterVariables& vars,
                    std::string& out, std::string& error_reason) {
  out.clear();
  std::size_t pos = 0;
  while (pos < raw.size()) {
    const auto open = raw.find('{', pos);
    if (open == std::string_view::npos) {
      const auto tail = raw.substr(pos);
      if (tail.find('}') != std::string_view::npos) {
        error_reason = "unmatched-closing-brace:" + std::string(raw);
        return false;
      }
      out.append(tail);
      break;
    }
    const auto prefix = raw.substr(pos, open - pos);
    if (prefix.find('}') != std::string_view::npos) {
      error_reason = "unmatched-closing-brace:" + std::string(raw);
      return false;
    }
    out.append(prefix);
    const auto close = raw.find('}', open + 1);
    if (close == std::string_view::npos) {
      error_reason = "unclosed-token:" + std::string(raw);
      return false;
    }
    const auto key = raw.substr(open + 1, close - open - 1);
    const auto value = lookup_var(key, vars);
    if (value.empty() || has_unresolved_token(value)) {
      error_reason = "unresolved-token:{" + std::string(key) + "}";
      return false;
    }
    out.append(value);
    pos = close + 1;
  }
  if (out.empty() || has_unresolved_token(out)) {
    error_reason = "invalid-expanded-argument:" + std::string(raw);
    return false;
  }
  return true;
}

ExpandedCommandPlan expand_list(const std::vector<Command>& raw_cmds,
                                const AdapterVariables& vars) {
  ExpandedCommandPlan plan;
  plan.commands.reserve(raw_cmds.size());
  for (const auto& cmd : raw_cmds) {
    if (cmd.argv.empty()) {
      plan.error_reason = "empty-command-argv";
      plan.commands.clear();
      return plan;
    }
    Command expanded;
    expanded.phase = cmd.phase;
    expanded.argv.reserve(cmd.argv.size());
    for (std::size_t i = 0; i < cmd.argv.size(); ++i) {
      if (i == 0 && cmd.argv[i] == "hfs" && !vars.hfs_bin.empty()) {
        if (has_unresolved_token(vars.hfs_bin)) {
          plan.error_reason = "invalid-hfs-binary-path";
          plan.commands.clear();
          return plan;
        }
        expanded.argv.push_back(vars.hfs_bin);
        continue;
      }
      std::string arg_out;
      if (!expand_one_arg(cmd.argv[i], vars, arg_out, plan.error_reason)) {
        plan.commands.clear();
        return plan;
      }
      expanded.argv.push_back(std::move(arg_out));
    }
    plan.commands.push_back(std::move(expanded));
  }
  plan.ok = true;
  return plan;
}

bool is_hex64(std::string_view s) noexcept {
  if (s.size() != 64) return false;
  for (const char ch : s) {
    const bool digit = (ch >= '0' && ch <= '9');
    const bool lower = (ch >= 'a' && ch <= 'f');
    if (!digit && !lower) return false;
  }
  return true;
}

std::string find_json_string(std::string_view json, std::string_view key) {
  const std::string needle = "\"" + std::string(key) + "\"";
  const auto kpos = json.find(needle);
  if (kpos == std::string_view::npos) return {};
  const auto colon = json.find(':', kpos + needle.size());
  if (colon == std::string_view::npos) return {};
  const auto q1 = json.find('"', colon + 1);
  if (q1 == std::string_view::npos) return {};
  const auto q2 = json.find('"', q1 + 1);
  if (q2 == std::string_view::npos) return {};
  return std::string(json.substr(q1 + 1, q2 - q1 - 1));
}

}  // namespace

ExpandedCommandPlan expand_adapter_commands(const AdapterRecipe& recipe,
                                            const AdapterVariables& vars) {
  return expand_list(recipe.commands, vars);
}

ExpandedCommandPlan fault_repair_commands(std::string_view system_id,
                                          std::string_view condition,
                                          const AdapterVariables& vars) {
  if (find_adapter(system_id) == nullptr) {
    return {.ok = false, .error_reason = "unknown-system", .commands = {}};
  }
  std::vector<Command> templates;
  if (condition == "healthy") {
    if (system_id == "harnessfs-community") {
      templates.push_back(command("assert-healthy", {"hfs", "status"}));
      templates.push_back(command("assert-clean", {"hfs", "fsck"}));
    } else if (system_id == "local-nvme") {
      templates.push_back(
          command("assert-healthy", {"mdadm", "--detail", "--test", "/dev/md/hfsbench"}));
    } else if (system_id == "nfsv4.2") {
      templates.push_back(command("assert-healthy", {"exportfs", "-v"}));
    } else if (system_id == "beegfs") {
      templates.push_back(
          command("assert-healthy", {"beegfs-ctl", "--listmirrorgroups", "--nodetype=storage"}));
    } else if (system_id == "cephfs") {
      templates.push_back(
          command("assert-healthy", {"ceph", "fs", "status", "hfsbench", "-f", "json"}));
    }
  } else if (condition == "scrub") {
    if (system_id == "harnessfs-community") {
      templates.push_back(command("scrub-plan", {"hfs", "scrub", "--plan"}));
      templates.push_back(
          command("scrub-apply", {"hfs", "scrub", "--apply", "{plan_sha256}"}));
      templates.push_back(command("assert-healthy", {"hfs", "status"}));
    } else if (system_id == "local-nvme" || system_id == "nfsv4.2") {
      templates.push_back(
          command("scrub-check", {"mdadm", "--detail", "--test", "/dev/md/hfsbench"}));
    } else if (system_id == "beegfs") {
      templates.push_back(
          command("scrub-check", {"beegfs-ctl", "--listtargets", "--nodetype=storage", "--state"}));
    } else if (system_id == "cephfs") {
      templates.push_back(
          command("scrub-begin", {"ceph", "osd", "deep-scrub", "{storage_identity}"}));
    }
  } else if (condition == "one-storage-failure" || condition == "repair") {
    if (system_id == "harnessfs-community") {
      templates.push_back(command("pre-check", {"hfs", "status"}));
      templates.push_back(command("fsck-check", {"hfs", "fsck"}));
      if (condition == "repair") {
        templates.push_back(
            command("repair-apply", {"hfs", "fsck", "--repair", "--apply", "{plan_sha256}"}));
      }
      templates.push_back(command("post-check", {"hfs", "status"}));
    } else if (system_id == "local-nvme" || system_id == "nfsv4.2") {
      templates.push_back(command(
          "fail-storage", {"mdadm", "--manage", "/dev/md/hfsbench", "--fail", "{device1}"}));
      if (condition == "repair") {
        templates.push_back(command(
            "restore-storage", {"mdadm", "--manage", "/dev/md/hfsbench", "--re-add", "{device1}"}));
      }
    } else if (system_id == "beegfs") {
      templates.push_back(command(
          "check-targets", {"beegfs-ctl", "--listtargets", "--nodetype=storage", "--state"}));
      if (condition == "repair") {
        templates.push_back(command(
            "begin-resync", {"beegfs-ctl", "--startresync", "--storageid={storage_identity}"}));
      }
    } else if (system_id == "cephfs") {
      templates.push_back(
          command("fail-storage", {"ceph", "osd", "out", "{storage_identity}"}));
      if (condition == "repair") {
        templates.push_back(
            command("restore-storage", {"ceph", "osd", "in", "{storage_identity}"}));
      }
    }
  } else {
    return {.ok = false, .error_reason = "unknown-condition", .commands = {}};
  }
  return expand_list(templates, vars);
}

std::string extract_hfs_plan_hash(std::string_view plan_output) {
  for (const auto key : {"plan_hash", "hash", "plan_sha256"}) {
    const auto jval = find_json_string(plan_output, key);
    if (is_hex64(jval)) return jval;
  }
  for (std::size_t i = 0; i + 64 <= plan_output.size(); ++i) {
    const auto cand = plan_output.substr(i, 64);
    const bool left_ok =
        (i == 0) || !(std::isalnum(static_cast<unsigned char>(plan_output[i - 1])));
    const bool right_ok =
        (i + 64 == plan_output.size()) ||
        !(std::isalnum(static_cast<unsigned char>(plan_output[i + 64])));
    if (left_ok && right_ok && is_hex64(cand)) {
      return std::string(cand);
    }
  }
  return {};
}

HfsCliProof parse_hfs_cli_proof(std::string_view status_output,
                                std::string_view fsck_output) {
  HfsCliProof proof;
  const auto jhealth = find_json_string(status_output, "health");
  if (!jhealth.empty()) {
    proof.serving = (jhealth == "SERVING" || jhealth == "serving" ||
                     jhealth == "HEALTHY" || jhealth == "healthy");
  } else if (status_output.find("HEALTH SERVING") != std::string_view::npos ||
             status_output.find("HEALTH HEALTHY") != std::string_view::npos) {
    proof.serving = true;
  }
  if (status_output.find("WRITE yes") != std::string_view::npos ||
      status_output.find("\"write_admitted\":true") != std::string_view::npos ||
      status_output.find("\"write_admitted\": true") != std::string_view::npos ||
      status_output.find("\"write\":\"yes\"") != std::string_view::npos ||
      (proof.serving && status_output.find("\"ok\":true") != std::string_view::npos) ||
      (proof.serving && status_output.find("\"ok\": true") != std::string_view::npos)) {
    proof.write_admitted = true;
  }
  const auto npos = status_output.find("NODES ");
  if (npos != std::string_view::npos) {
    const auto rest = status_output.substr(npos + 6);
    const auto slash = rest.find('/');
    if (slash != std::string_view::npos && slash > 0) {
      std::uint32_t h = 0;
      std::uint32_t t = 0;
      std::size_t i = 0;
      while (i < slash && rest[i] >= '0' && rest[i] <= '9') {
        h = h * 10U + static_cast<std::uint32_t>(rest[i] - '0');
        ++i;
      }
      std::size_t j = slash + 1;
      while (j < rest.size() && rest[j] >= '0' && rest[j] <= '9') {
        t = t * 10U + static_cast<std::uint32_t>(rest[j] - '0');
        ++j;
      }
      if (i == slash && j > slash + 1) {
        proof.healthy_nodes = h;
        proof.total_nodes = t;
      }
    }
  }
  if (fsck_output.find("FSCK CLEAN") != std::string_view::npos ||
      fsck_output.find("\"ok\":true") != std::string_view::npos ||
      fsck_output.find("\"ok\": true") != std::string_view::npos) {
    proof.fsck_clean = true;
  }
  return proof;
}

}  // namespace harnessfs::benchmark
