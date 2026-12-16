#include "../../adapters/system_adapter.hpp"
#include "workload_runner.hpp"

#include <charconv>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

namespace {

using namespace harnessfs::benchmark;

void usage() {
  std::cerr
      << "usage: hfs_benchmark_adapter_runner list | plan SYSTEM [--expand ...]\n"
      << "       hfs_benchmark_adapter_runner publish --source SRC --destination DST [--fsync]\n"
      << "       hfs_benchmark_adapter_runner metadata OP --root DIR [--ops N] [--fsync-parent] [--emit-trace]\n"
      << "       hfs_benchmark_adapter_runner io OP --path FILE [--bytes N] [--block-size N] [--direct 0|1] [--fsync 0|1]\n"
      << "       hfs_benchmark_adapter_runner [run] [--system ID] [--mount DIR] [--scratch DIR]\n"
      << "            [--workloads CSV|all] [--condition COND] [--io-mode direct|buffered|both]\n"
      << "            [--hfs-bin PATH] [--fio-bin PATH] [--cmake-bin PATH] [--strict-fio] [--json]\n";
}

bool parse_size_arg(std::string_view sv, std::size_t& out) noexcept {
  if (sv.empty() || sv.front() == '-') return false;
  std::uint64_t val = 0;
  const auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), val);
  if (ec != std::errc{} || ptr != sv.data() + sv.size()) return false;
  out = static_cast<std::size_t>(val);
  return true;
}

std::vector<std::string> split_csv(std::string_view csv) {
  if (csv == "all") {
    return {"git-clone",
            "git-fetch",
            "git-status",
            "git-checkout",
            "checkout-build-loop",
            "archive-extract",
            "tree-walk",
            "artifact-publication",
            "sequential-read",
            "sequential-write",
            "random-4k-read",
            "random-4k-write",
            "metadata-lookup",
            "metadata-getattr",
            "metadata-create-unlink",
            "metadata-rename"};
  }
  std::vector<std::string> items;
  std::size_t pos = 0;
  while (pos < csv.size()) {
    const auto comma = csv.find(',', pos);
    const auto tok = csv.substr(
        pos, comma == std::string_view::npos ? csv.size() - pos : comma - pos);
    if (!tok.empty()) items.emplace_back(tok);
    if (comma == std::string_view::npos) break;
    pos = comma + 1;
  }
  return items;
}

std::string find_mount_from_t2_config(std::string_view path) {
  std::ifstream in{std::string(path)};
  if (!in) return {};
  const std::string content((std::istreambuf_iterator<char>(in)),
                            std::istreambuf_iterator<char>());
  for (const auto key : {"mount_point", "mount_root", "mountpoint"}) {
    const std::string needle = "\"" + std::string(key) + "\"";
    const auto kpos = content.find(needle);
    if (kpos == std::string::npos) continue;
    const auto colon = content.find(':', kpos + needle.size());
    if (colon == std::string::npos) continue;
    const auto q1 = content.find('"', colon + 1);
    if (q1 == std::string::npos) continue;
    const auto q2 = content.find('"', q1 + 1);
    if (q2 == std::string::npos) continue;
    return content.substr(q1 + 1, q2 - q1 - 1);
  }
  return {};
}

int cmd_plan(int argc, char** argv) {
  if (argc < 3) {
    usage();
    return 2;
  }
  const auto* adapter = find_adapter(argv[2]);
  if (adapter == nullptr) {
    std::cerr << "unknown adapter: " << argv[2] << '\n';
    return 2;
  }
  if (argc == 3) {
    std::cout << "system=" << adapter->id << '\n'
              << "version=" << adapter->version << '\n'
              << "configuration_sha256=" << adapter->configuration_sha256 << '\n'
              << "command_plan_sha256=" << adapter->command_plan_sha256 << '\n'
              << "protection=" << adapter->protection << '\n'
              << "required_stable_members=" << adapter->required_stable_members
              << '\n';
    for (const auto& command : adapter->commands) {
      std::cout << command.phase;
      for (const auto& argument : command.argv) {
        std::cout << '\t' << argument;
      }
      std::cout << '\n';
    }
    return 0;
  }

  bool do_expand = false;
  AdapterVariables vars;
  for (int i = 3; i < argc; ++i) {
    const std::string_view flag(argv[i]);
    if (flag == "--expand") {
      do_expand = true;
      continue;
    }
    if (i + 1 >= argc) {
      usage();
      return 2;
    }
    const std::string val(argv[++i]);
    if (flag == "--server") vars.server = val;
    else if (flag == "--device0") vars.device0 = val;
    else if (flag == "--device1") vars.device1 = val;
    else if (flag == "--mount") vars.mount = val;
    else if (flag == "--config") vars.config = val;
    else if (flag == "--fixture") vars.fixture = val;
    else if (flag == "--capture") vars.capture = val;
    else if (flag == "--cache-proof") vars.cache_proof = val;
    else if (flag == "--plan-sha256") vars.plan_sha256 = val;
    else if (flag == "--monitors") vars.monitors = val;
    else if (flag == "--storage-identity") vars.storage_identity = val;
    else if (flag == "--hfs-bin") vars.hfs_bin = val;
    else {
      usage();
      return 2;
    }
  }
  if (!do_expand) {
    usage();
    return 2;
  }
  const auto expanded = expand_adapter_commands(*adapter, vars);
  if (!expanded.ok) {
    std::cerr << "plan expansion failed: " << expanded.error_reason << '\n';
    return 2;
  }
  for (const auto& command : expanded.commands) {
    std::cout << command.phase;
    for (const auto& argument : command.argv) {
      std::cout << '\t' << argument;
    }
    std::cout << '\n';
  }
  return 0;
}

int cmd_publish(int argc, char** argv) {
  std::string source;
  std::string destination;
  bool fsync_req = false;
  for (int i = 2; i < argc; ++i) {
    const std::string_view opt(argv[i]);
    if (opt == "--fsync") {
      fsync_req = true;
    } else if (opt == "--source" && i + 1 < argc) {
      source = argv[++i];
    } else if (opt == "--destination" && i + 1 < argc) {
      destination = argv[++i];
    } else {
      usage();
      return 2;
    }
  }
  if (source.empty() || destination.empty()) {
    usage();
    return 2;
  }
  std::string digest;
  std::string err;
  const int rc = run_publish_subcommand(source, destination, fsync_req, digest, err);
  if (rc != 0) {
    std::cerr << "publish failed: " << err << '\n';
    return rc;
  }
  std::cout << "published_sha256=" << digest << '\n';
  return 0;
}

int cmd_metadata(int argc, char** argv) {
  if (argc < 3) {
    usage();
    return 2;
  }
  const std::string_view op(argv[2]);
  std::string root;
  std::size_t ops_count = 64;
  bool fsync_parent = false;
  bool emit_trace = false;
  for (int i = 3; i < argc; ++i) {
    const std::string_view opt(argv[i]);
    if (opt == "--fsync-parent") {
      fsync_parent = true;
    } else if (opt == "--emit-trace") {
      emit_trace = true;
    } else if (opt == "--root" && i + 1 < argc) {
      root = argv[++i];
    } else if (opt == "--ops" && i + 1 < argc) {
      if (!parse_size_arg(argv[++i], ops_count) || ops_count == 0) return 2;
    } else {
      usage();
      return 2;
    }
  }
  if (root.empty()) {
    usage();
    return 2;
  }
  WorkloadMetrics metrics;
  std::string trace;
  const int rc = run_metadata_subcommand(op, root, ops_count, fsync_parent,
                                         emit_trace, metrics, trace);
  if (rc != 0) {
    std::cerr << "metadata failed: " << metrics.error_reason << '\n';
    return rc;
  }
  std::cerr << "elapsed_ns=" << metrics.elapsed_ns << '\n'
            << "latency_p50_ns=" << metrics.latency_p50_ns << '\n'
            << "latency_p95_ns=" << metrics.latency_p95_ns << '\n'
            << "latency_p99_ns=" << metrics.latency_p99_ns << '\n'
            << "throughput=" << metrics.throughput_per_sec << '\n'
            << "expected_sha256=" << metrics.expected_sha256 << '\n'
            << "observed_sha256=" << metrics.observed_sha256 << '\n';
  std::cout << trace;
  return 0;
}

int cmd_io(int argc, char** argv) {
  if (argc < 3) {
    usage();
    return 2;
  }
  const std::string_view op(argv[2]);
  std::string path;
  std::size_t bytes = 65536;
  std::size_t block_size = 4096;
  bool direct_io = false;
  bool fsync_end = true;
  for (int i = 3; i < argc; ++i) {
    const std::string_view opt(argv[i]);
    if (i + 1 >= argc) {
      usage();
      return 2;
    }
    const std::string_view val(argv[++i]);
    if (opt == "--path") {
      path = std::string(val);
    } else if (opt == "--bytes") {
      if (!parse_size_arg(val, bytes) || bytes == 0) return 2;
    } else if (opt == "--block-size") {
      if (!parse_size_arg(val, block_size) || block_size == 0) return 2;
    } else if (opt == "--direct") {
      if (val == "1") direct_io = true;
      else if (val == "0") direct_io = false;
      else return 2;
    } else if (opt == "--fsync") {
      if (val == "1") fsync_end = true;
      else if (val == "0") fsync_end = false;
      else return 2;
    } else {
      usage();
      return 2;
    }
  }
  if (path.empty()) {
    usage();
    return 2;
  }
  WorkloadMetrics metrics;
  const int rc = run_io_subcommand(op, path, bytes, block_size, direct_io,
                                   fsync_end, metrics);
  if (rc != 0) {
    std::cerr << "io failed: " << metrics.error_reason << '\n';
    return rc;
  }
  std::cout << "elapsed_ns=" << metrics.elapsed_ns << '\n'
            << "latency_p50_ns=" << metrics.latency_p50_ns << '\n'
            << "latency_p95_ns=" << metrics.latency_p95_ns << '\n'
            << "latency_p99_ns=" << metrics.latency_p99_ns << '\n'
            << "throughput=" << metrics.throughput_per_sec << '\n'
            << "expected_sha256=" << metrics.expected_sha256 << '\n'
            << "observed_sha256=" << metrics.observed_sha256 << '\n';
  return 0;
}

int cmd_run(int argc, char** argv, int start_idx) {
  SuiteRunOptions opts;
  opts.tools = discover_tool_paths(argc > 0 ? argv[0] : "");
  if (const char* env_state = std::getenv("HFS_STATE_DIRECTORY");
      env_state != nullptr && *env_state != '\0') {
    opts.state_dir = env_state;
  }
  if (const char* t2_cfg = std::getenv("HFS_T2_LAB_CONFIG");
      t2_cfg != nullptr && *t2_cfg != '\0') {
    const auto mnt = find_mount_from_t2_config(t2_cfg);
    if (!mnt.empty()) opts.mount_root = mnt;
  }

  bool emit_json = false;
  bool auto_scratch = false;
  for (int i = start_idx; i < argc; ++i) {
    const std::string_view opt(argv[i]);
    if (opt == "--json") {
      emit_json = true;
      continue;
    }
    if (opt == "--strict-fio") {
      opts.allow_builtin_io_fallback = false;
      continue;
    }
    if (i + 1 >= argc) {
      usage();
      return 2;
    }
    const std::string_view val(argv[++i]);
    if (opt == "--system") {
      opts.system_id = std::string(val);
    } else if (opt == "--mount") {
      opts.mount_root = std::string(val);
    } else if (opt == "--scratch") {
      opts.scratch_root = std::string(val);
    } else if (opt == "--state-dir") {
      opts.state_dir = std::string(val);
    } else if (opt == "--workloads") {
      opts.workloads = split_csv(val);
      if (opts.workloads.empty()) return 2;
    } else if (opt == "--condition") {
      opts.condition = std::string(val);
    } else if (opt == "--io-mode") {
      if (val == "direct") {
        opts.io_mode = IoMode::direct;
        opts.run_both_io_modes = false;
      } else if (val == "buffered") {
        opts.io_mode = IoMode::buffered;
        opts.run_both_io_modes = false;
      } else if (val == "both") {
        opts.run_both_io_modes = true;
      } else {
        return 2;
      }
    } else if (opt == "--io-bytes") {
      if (!parse_size_arg(val, opts.io_bytes) || opts.io_bytes == 0) return 2;
    } else if (opt == "--metadata-ops") {
      if (!parse_size_arg(val, opts.metadata_ops) || opts.metadata_ops == 0) return 2;
    } else if (opt == "--hfs-bin") {
      opts.tools.hfs_bin = std::string(val);
    } else if (opt == "--fio-bin") {
      opts.tools.fio_bin = std::string(val);
    } else if (opt == "--cmake-bin") {
      opts.tools.cmake_bin = std::string(val);
    } else if (opt == "--git-bin") {
      opts.tools.git_bin = std::string(val);
    } else {
      usage();
      return 2;
    }
  }

  if (opts.scratch_root.empty()) {
    std::error_code ec;
    opts.scratch_root = std::filesystem::temp_directory_path(ec) /
                        ("hfs-bench-run-" + std::to_string(::getpid()));
    auto_scratch = true;
  }

  const auto report = execute_benchmark_suite(opts);
  if (auto_scratch) {
    std::error_code ec;
    std::filesystem::remove_all(opts.scratch_root, ec);
  }

  if (emit_json) {
    std::cout << render_suite_report_json(report);
  } else {
    std::cout << "ok=" << (report.ok ? "true" : "false")
              << " system=" << report.system_id
              << " condition=" << report.condition
              << " workloads=" << report.workload_results.size()
              << " cli_errors=" << report.cli_error_count
              << " unresolved_tokens=" << report.unresolved_token_count
              << " fg_p99_degradation_pct="
              << report.foreground_p99_degradation_pct << '\n';
    if (!report.ok) {
      std::cerr << "benchmark run failed: " << report.error_reason << '\n';
    }
  }
  return report.ok ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    usage();
    return 2;
  }
  const std::string_view sub(argv[1]);
  if (argc == 2 && sub == "list") {
    for (const auto& adapter : adapter_registry()) {
      std::cout << adapter.id << '\t' << adapter.role << '\t' << adapter.version
                << '\t' << adapter.configuration_path << '\n';
    }
    return 0;
  }
  if (sub == "plan") return cmd_plan(argc, argv);
  if (sub == "publish") return cmd_publish(argc, argv);
  if (sub == "metadata") return cmd_metadata(argc, argv);
  if (sub == "io") return cmd_io(argc, argv);
  if (sub == "run") return cmd_run(argc, argv, 2);
  if (sub.starts_with("--")) return cmd_run(argc, argv, 1);
  usage();
  return 2;
}
