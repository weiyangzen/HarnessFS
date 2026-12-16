#include "../../../benchmarks/adapters/system_adapter.hpp"
#include "../../../benchmarks/runner/adapters/workload_runner.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace {

using namespace harnessfs::benchmark;

int failures = 0;

void check(bool condition, std::string_view expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}

#define CHECK(expression) check(static_cast<bool>(expression), #expression, __LINE__)

RunEvidence passing_evidence(const AdapterRecipe& recipe,
                             const FixtureEvidence& fixture) {
  return {.system_id = recipe.id,
          .version = recipe.version,
          .configuration_sha256 = recipe.configuration_sha256,
          .command_plan_sha256 = recipe.command_plan_sha256,
          .observed_resources = recipe.ceiling,
          .fixture = fixture,
          .cache_reset_exit_code = 0,
          .cache_generation_before = 41,
          .cache_generation_after = 42,
          .stable_write_verified = true,
          .stable_member_acks = recipe.required_stable_members,
          .observed_protection = recipe.protection,
          .observed_durability = recipe.durability,
          .protection_verified = true,
          .metadata_durability_verified = true,
          .hidden_retune_detected = false,
          .host_allowlist_enforced = true,
          .device_allowlist_enforced = true,
          .network_ceiling_enforced = true,
          .cpu_ceiling_enforced = true,
          .memory_ceiling_enforced = true,
          .scratch_ceiling_enforced = true};
}

bool has_reason(const Assessment& assessment, std::string_view reason) {
  return std::find(assessment.reasons.begin(), assessment.reasons.end(), reason) !=
         assessment.reasons.end();
}

void prove_positive_fixtures(const std::filesystem::path& root) {
  const auto& recipes = adapter_registry();
  CHECK(recipes.size() == 5);
  const std::set<std::string> expected_ids = {
      "harnessfs-community", "local-nvme", "nfsv4.2", "beegfs", "cephfs"};
  std::set<std::string> observed_ids;
  for (const auto& recipe : recipes) {
    observed_ids.insert(recipe.id);
    CHECK(!recipe.version.empty());
    CHECK(recipe.configuration_sha256.size() == 64);
    CHECK(recipe.command_plan_sha256.size() == 64);
    CHECK(recipe.required_stable_members >= 2);
    CHECK(recipe.commands.size() >= 5);
    CHECK(recipe.ceiling.memory_bytes > 0);
    CHECK(recipe.ceiling.network_bits_per_second > 0);
    CHECK(!recipe.ceiling.host_ids.empty());
    CHECK(recipe.ceiling.device_ids.size() == 2);
    const auto fixture = run_durable_fixture(root / recipe.id, recipe.id);
    CHECK(fixture.bytes > 0);
    CHECK(fixture.content_matches);
    CHECK(fixture.stable_file_sync);
    CHECK(fixture.metadata_directory_sync);
    const auto assessment = assess_for_scoring(recipe,
                                                passing_evidence(recipe, fixture));
    CHECK(assessment.may_enter_scored_cell());
    CHECK(std::string(disposition_name(assessment.disposition)) == "scored");
  }
  CHECK(observed_ids == expected_ids);
  CHECK(find_adapter("missing-system") == nullptr);
}

void prove_fail_closed(const std::filesystem::path& root) {
  const auto& recipe = *find_adapter("cephfs");
  const auto fixture = run_durable_fixture(root / "negative", recipe.id);

  auto evidence = passing_evidence(recipe, fixture);
  evidence.observed_protection = "ceph-size-1";
  auto assessment = assess_for_scoring(recipe, evidence);
  CHECK(!assessment.may_enter_scored_cell());
  CHECK(has_reason(assessment, "protection-layout-not-equivalent"));

  evidence = passing_evidence(recipe, fixture);
  evidence.configuration_sha256[0] =
      evidence.configuration_sha256[0] == '0' ? '1' : '0';
  assessment = assess_for_scoring(recipe, evidence);
  CHECK(has_reason(assessment, "configuration-drift"));

  evidence = passing_evidence(recipe, fixture);
  evidence.cache_reset_exit_code = 1;
  evidence.cache_generation_after = evidence.cache_generation_before;
  assessment = assess_for_scoring(recipe, evidence);
  CHECK(has_reason(assessment, "cache-reset-command-failed"));
  CHECK(has_reason(assessment, "cache-reset-not-positively-verified"));

  evidence = passing_evidence(recipe, fixture);
  evidence.hidden_retune_detected = true;
  evidence.command_plan_sha256[0] = evidence.command_plan_sha256[0] == '0' ? '1' : '0';
  assessment = assess_for_scoring(recipe, evidence);
  CHECK(has_reason(assessment, "hidden-retune-detected"));
  CHECK(has_reason(assessment, "hidden-retune-or-command-drift"));

  evidence = passing_evidence(recipe, fixture);
  ++evidence.observed_resources.memory_bytes;
  evidence.memory_ceiling_enforced = false;
  assessment = assess_for_scoring(recipe, evidence);
  CHECK(has_reason(assessment, "resource-envelope-drift"));
  CHECK(has_reason(assessment, "memory-ceiling-not-enforced"));

  evidence = passing_evidence(recipe, fixture);
  evidence.observed_durability.server_write_cache = "unsafe-enabled";
  assessment = assess_for_scoring(recipe, evidence);
  CHECK(has_reason(assessment, "durability-contract-not-equivalent"));

  evidence = passing_evidence(recipe, fixture);
  evidence.stable_write_verified = false;
  evidence.stable_member_acks = 1;
  evidence.metadata_durability_verified = false;
  assessment = assess_for_scoring(recipe, evidence);
  CHECK(has_reason(assessment, "stable-write-not-positively-verified"));
  CHECK(has_reason(assessment, "required-stable-member-acks-mismatch"));
  CHECK(has_reason(assessment, "metadata-durability-not-positively-verified"));
  CHECK(std::string(disposition_name(assessment.disposition)) ==
        "diagnostic_non_equivalent");
}

void prove_cli_alignment_and_zero_unresolved_tokens() {
  const auto* hfs = find_adapter("harnessfs-community");
  CHECK(hfs != nullptr);
  if (hfs != nullptr) {
    for (const auto& cmd : hfs->commands) {
      for (const auto& arg : cmd.argv) {
        CHECK(arg != "--config");
        CHECK(arg != "debug");
        CHECK(arg != "inspect");
        CHECK(arg != "--options");
      }
    }
  }

  const AdapterVariables vars{
      .server = "10.88.0.11:7420",
      .device0 = "/dev/disk/by-id/nvme-eui.0025385b01a00001",
      .device1 = "/dev/disk/by-id/nvme-eui.0025385b01a00002",
      .mount = "/mnt/hfsbench",
      .config = "/var/tmp/hfsbench/adapter.cfg",
      .fixture = "/mnt/hfsbench/hfs-durable-fixture",
      .capture = "/var/tmp/hfsbench/nfs.pcap",
      .cache_proof = "/var/tmp/hfsbench/cache.gen",
      .plan_sha256 =
          "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      .monitors = "10.88.0.11:6789",
      .storage_identity = "c2-storage-0",
      .hfs_bin = "/usr/bin/hfs",
  };

  for (const auto& recipe : adapter_registry()) {
    const auto expanded = expand_adapter_commands(recipe, vars);
    CHECK(expanded.ok);
    CHECK(expanded.commands.size() == recipe.commands.size());
    for (const auto& cmd : expanded.commands) {
      CHECK(!cmd.argv.empty());
      for (const auto& arg : cmd.argv) {
        CHECK(!arg.empty());
        CHECK(!has_unresolved_token(arg));
      }
    }
    for (const auto* cond :
         {"healthy", "one-storage-failure", "repair", "scrub"}) {
      const auto fplan = fault_repair_commands(recipe.id, cond, vars);
      CHECK(fplan.ok);
      CHECK(!fplan.commands.empty());
      for (const auto& cmd : fplan.commands) {
        for (const auto& arg : cmd.argv) {
          CHECK(!has_unresolved_token(arg));
        }
      }
    }
  }

  AdapterVariables incomplete = vars;
  incomplete.mount.clear();
  CHECK(!expand_adapter_commands(*hfs, incomplete).ok);
  CHECK(!fault_repair_commands("harnessfs-community", "unknown", vars).ok);

  const std::string text_plan =
      "PLAN_HASH=89abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567\n";
  CHECK(extract_hfs_plan_hash(text_plan) ==
        "89abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567");
  const std::string json_plan =
      "{\"schema_version\":\"hfs.cli.v2\",\"ok\":true,\"data\":{\"plan_hash\":"
      "\"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\"}}";
  CHECK(extract_hfs_plan_hash(json_plan) ==
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210");

  const auto p_txt = parse_hfs_cli_proof(
      "HEALTH SERVING  NODES 2/2  EDITION Community\nPOLICY raid5  WRITE yes\n",
      "FSCK CLEAN cluster=abc changed=no\n");
  CHECK(p_txt.serving && p_txt.write_admitted && p_txt.fsck_clean);
  CHECK(p_txt.healthy_nodes == 2 && p_txt.total_nodes == 2);

  const auto p_json = parse_hfs_cli_proof(
      "{\"schema_version\":\"hfs.cli.v2\",\"command\":\"status\",\"ok\":true,"
      "\"data\":{\"health\":\"SERVING\",\"write_admitted\":true}}",
      "{\"schema_version\":\"hfs.cli.v2\",\"command\":\"fsck\",\"ok\":true}");
  CHECK(p_json.serving && p_json.write_admitted && p_json.fsck_clean);
}

std::filesystem::path write_exec_script(const std::filesystem::path& path,
                                        std::string_view body) {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  out << body;
  out.close();
  ::chmod(path.c_str(), 0755);
  return path;
}

void prove_real_workloads_and_subprocess_execution(
    const std::filesystem::path& root, std::string_view argv0) {
  ToolPaths tools = discover_tool_paths(argv0);

  // Verify unresolved token in subprocess argv fails closed without spawning
  const auto bad_sub = run_subprocess({"/bin/echo", "{unsubstituted}"});
  CHECK(bad_sub.spawn_failed);

  // Direct subcommand unit execution: publish, metadata (4 ops), io (4 ops x direct & buffered)
  const auto pub_src = root / "pub_src";
  const auto pub_dst = root / "pub_dst";
  std::filesystem::create_directories(pub_src);
  {
    std::ofstream f(pub_src / "a.txt", std::ios::binary);
    f << "artifact-bytes-v2\n";
  }
  std::string pub_sha;
  std::string pub_err;
  CHECK(run_publish_subcommand(pub_src, pub_dst, true, pub_sha, pub_err) == 0);
  CHECK(pub_sha.size() == 64 && pub_sha == sha256_tree_hex(pub_src));

  for (const auto* meta_op : {"lookup", "getattr", "create-unlink", "rename"}) {
    WorkloadMetrics mm;
    std::string trace;
    CHECK(run_metadata_subcommand(meta_op, root / ("meta_" + std::string(meta_op)),
                                  16, true, true, mm, trace) == 0);
    CHECK(mm.ok && mm.content_verified && mm.latency_p99_ns >= mm.latency_p50_ns);
    CHECK(!trace.empty());
  }

  for (const bool direct : {false, true}) {
    for (const auto* io_op :
         {"sequential-write", "sequential-read", "random-4k-write", "random-4k-read"}) {
      WorkloadMetrics im;
      const auto io_file =
          root / (std::string("io_") + (direct ? "d_" : "b_") + io_op + ".bin");
      CHECK(run_io_subcommand(io_op, io_file, 16384, 4096, direct, true, im) == 0);
      CHECK(im.ok && im.content_verified && im.throughput_per_sec > 0.0);
    }
  }

  // Real subprocess workloads: git (clone/fetch/status/checkout), tar, find
  const auto mnt = root / "live_mount";
  const auto scr = root / "live_scratch";
  if (!tools.git_bin.empty()) {
    for (const auto* gw :
         {"git-clone", "git-fetch", "git-status", "git-checkout"}) {
      const auto res = execute_single_workload(
          gw, mnt, scr, tools, IoMode::buffered, true, 16384, 16, 30000);
      CHECK(res.ok && res.content_verified);
      CHECK(res.expected_sha256.size() == 64 &&
            res.expected_sha256 == res.observed_sha256);
    }
  }
  if (!tools.tar_bin.empty()) {
    const auto res = execute_single_workload("archive-extract", mnt, scr, tools,
                                             IoMode::buffered, true, 16384, 16, 30000);
    CHECK(res.ok && res.content_verified);
  }
  if (!tools.find_bin.empty()) {
    const auto res = execute_single_workload("tree-walk", mnt, scr, tools,
                                             IoMode::buffered, true, 16384, 16, 30000);
    CHECK(res.ok && res.content_verified);
  }

  // Test real fio JSON subprocess driver path (both direct=1 and direct=0)
  ToolPaths fio_tools = tools;
  if (fio_tools.fio_bin.empty()) {
    const auto mock_fio = write_exec_script(
        root / "fio_driver_stub.sh",
        "#!/bin/sh\n"
        "FILE=\"\"\n"
        "SIZE=16384\n"
        "RW=\"read\"\n"
        "for a in \"$@\"; do\n"
        "  case \"$a\" in\n"
        "    --filename=*) FILE=\"${a#--filename=}\" ;;\n"
        "    --size=*) SIZE=\"${a#--size=}\" ;;\n"
        "    --rw=*) RW=\"${a#--rw=}\" ;;\n"
        "  esac\n"
        "done\n"
        "if [ \"$RW\" = \"write\" ] || [ \"$RW\" = \"randwrite\" ]; then\n"
        "  dd if=/dev/zero of=\"$FILE\" bs=4096 count=$((SIZE / 4096)) 2>/dev/null\n"
        "fi\n"
        "printf '{\"jobs\":[{\"read\":{\"bw_bytes\":524288000,\"iops\":128000,"
        "\"clat_ns\":{\"percentile\":{\"50.000000\":1200,\"95.000000\":2400,\"99.000000\":4800}}},"
        "\"write\":{\"bw_bytes\":419430400,\"iops\":102400,"
        "\"clat_ns\":{\"percentile\":{\"50.000000\":1500,\"95.000000\":3000,\"99.000000\":6000}}}}]}\\n'\n");
    fio_tools.fio_bin = mock_fio.string();
  }
  for (const IoMode mode : {IoMode::direct, IoMode::buffered}) {
    for (const auto* fw :
         {"sequential-write", "sequential-read", "random-4k-write", "random-4k-read"}) {
      const auto res = execute_single_workload(
          fw, mnt, scr / (mode == IoMode::direct ? "fio_d" : "fio_b"),
          fio_tools, mode, false, 16384, 16, 30000);
      CHECK(res.ok && res.content_verified && res.used_fio_subprocess);
      CHECK(res.throughput_per_sec > 0.0 && res.latency_p99_ns > 0);
    }
  }

  // Test checkout-build-loop subprocess path
  ToolPaths cmake_tools = tools;
  if (cmake_tools.cmake_bin.empty()) {
    const auto mock_cmake = write_exec_script(
        root / "cmake_driver_stub.sh",
        "#!/bin/sh\n"
        "if [ \"$1\" = \"-S\" ]; then\n"
        "  mkdir -p \"$4\"\n"
        "  printf 'configured\\n' > \"$4/CMakeCache.txt\"\n"
        "  exit 0\n"
        "fi\n"
        "if [ \"$1\" = \"--build\" ]; then\n"
        "  printf 'built-binary\\n' > \"$2/hfs_bench_app\"\n"
        "  exit 0\n"
        "fi\n"
        "exit 2\n");
    cmake_tools.cmake_bin = mock_cmake.string();
  }
  const auto cbl = execute_single_workload("checkout-build-loop", mnt, scr,
                                           cmake_tools, IoMode::buffered, true,
                                           16384, 16, 30000);
  CHECK(cbl.ok && cbl.content_verified);

  // Test full suite execution + JSON rendering under repair condition
  SuiteRunOptions sopts;
  sopts.system_id = "harnessfs-community";
  sopts.mount_root = root / "suite_mount";
  sopts.scratch_root = root / "suite_scratch";
  sopts.condition = "repair";
  sopts.workloads = {"archive-extract", "tree-walk"};
  sopts.tools = fio_tools;
  const auto srep = execute_benchmark_suite(sopts);
  CHECK(srep.ok);
  CHECK(srep.cli_error_count == 0 && srep.unresolved_token_count == 0);
  const auto sjson = render_suite_report_json(srep);
  CHECK(sjson.find("\"schema_version\": \"hfs.benchmark.run.v2\"") !=
        std::string::npos);
  CHECK(sjson.find("\"foreground_p99_degradation_pct\":") != std::string::npos);
}

}  // namespace

int main(int argc, char** argv) {
  const auto root = std::filesystem::temp_directory_path() /
                    ("hfs-adapter-contract-" + std::to_string(::getpid()));
  try {
    std::filesystem::remove_all(root);
    prove_positive_fixtures(root);
    prove_fail_closed(root);
    prove_cli_alignment_and_zero_unresolved_tokens();
    prove_real_workloads_and_subprocess_execution(
        root, (argc > 0 && argv != nullptr && argv[0] != nullptr) ? argv[0] : "");
    std::filesystem::remove_all(root);
  } catch (const std::exception& error) {
    std::cerr << "adapter contract exception: " << error.what() << '\n';
    std::filesystem::remove_all(root);
    return 1;
  }
  return failures == 0 ? 0 : 1;
}
