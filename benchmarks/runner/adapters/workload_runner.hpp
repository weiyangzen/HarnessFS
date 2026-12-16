#pragma once

#include "../../adapters/system_adapter.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::benchmark {

struct SubprocessResult {
  int exit_code{-1};
  bool timed_out{false};
  bool spawn_failed{false};
  std::uint64_t elapsed_ns{0};
  std::uint64_t cpu_time_ms{0};
  std::uint64_t peak_rss_bytes{0};
  std::string resolved_program;
  std::string stdout_data;
  std::string stderr_data;
};

struct ToolPaths {
  std::string self_bin;
  std::string hfs_bin;
  std::string hfsd_bin;
  std::string git_bin;
  std::string cmake_bin;
  std::string tar_bin;
  std::string find_bin;
  std::string fio_bin;
};

enum class IoMode {
  direct,
  buffered,
};

struct WorkloadMetrics {
  std::string workload_id;
  std::string io_mode{"n/a"};
  bool used_fio_subprocess{false};
  bool ok{false};
  bool content_verified{false};
  std::string error_reason;
  std::vector<std::string> executed_argv;
  std::uint64_t elapsed_ns{0};
  std::uint64_t latency_p50_ns{0};
  std::uint64_t latency_p95_ns{0};
  std::uint64_t latency_p99_ns{0};
  double throughput_per_sec{0.0};
  std::uint64_t cpu_time_ms{0};
  std::uint64_t peak_rss_bytes{0};
  std::string expected_sha256;
  std::string observed_sha256;
};

struct CliExecutionRecord {
  std::string phase;
  std::vector<std::string> argv;
  int exit_code{-1};
  std::uint64_t elapsed_ns{0};
  std::string stdout_data;
  std::string stderr_data;
};

struct SuiteRunOptions {
  std::string system_id{"harnessfs-community"};
  std::filesystem::path mount_root;
  std::filesystem::path scratch_root;
  std::string state_dir;
  std::vector<std::string> workloads;
  std::string condition{"healthy"};
  IoMode io_mode{IoMode::buffered};
  bool run_both_io_modes{false};
  bool allow_builtin_io_fallback{true};
  bool auto_init_hfs_state{false};
  std::size_t io_bytes{65536};
  std::size_t metadata_ops{64};
  std::uint64_t timeout_ms{60000};
  ToolPaths tools;
};

struct SuiteRunReport {
  bool ok{false};
  std::string system_id;
  std::string condition;
  std::string disposition{"diagnostic_non_equivalent"};
  std::string error_reason;
  std::uint64_t baseline_foreground_p99_ns{0};
  std::uint64_t repair_foreground_p99_ns{0};
  std::uint64_t rebuild_time_ms{0};
  double foreground_p99_degradation_pct{0.0};
  std::size_t cli_error_count{0};
  std::size_t unresolved_token_count{0};
  std::vector<CliExecutionRecord> cli_records;
  std::vector<WorkloadMetrics> workload_results;
};

[[nodiscard]] std::string resolve_trusted_executable(std::string_view program);

[[nodiscard]] ToolPaths discover_tool_paths(std::string_view argv0);

[[nodiscard]] SubprocessResult run_subprocess(
    const std::vector<std::string>& argv,
    const std::vector<std::pair<std::string, std::string>>& env_overrides = {},
    const std::filesystem::path& working_dir = {},
    std::uint64_t timeout_ms = 60000);

[[nodiscard]] std::string sha256_bytes_hex(std::string_view data);
[[nodiscard]] std::string sha256_file_hex(const std::filesystem::path& path);
[[nodiscard]] std::string sha256_tree_hex(const std::filesystem::path& root);

[[nodiscard]] int run_publish_subcommand(
    const std::filesystem::path& source,
    const std::filesystem::path& destination, bool fsync_required,
    std::string& digest_out, std::string& error_out);

[[nodiscard]] int run_metadata_subcommand(
    std::string_view op, const std::filesystem::path& root,
    std::size_t ops_count, bool fsync_parent, bool emit_trace,
    WorkloadMetrics& metrics_out, std::string& trace_out);

[[nodiscard]] int run_io_subcommand(
    std::string_view op, const std::filesystem::path& file_path,
    std::size_t total_bytes, std::size_t block_size, bool direct_io,
    bool fsync_end, WorkloadMetrics& metrics_out);

[[nodiscard]] WorkloadMetrics execute_single_workload(
    std::string_view workload_id, const std::filesystem::path& mount_root,
    const std::filesystem::path& scratch_root, const ToolPaths& tools,
    IoMode io_mode, bool allow_builtin_io_fallback, std::size_t io_bytes,
    std::size_t metadata_ops, std::uint64_t timeout_ms);

[[nodiscard]] SuiteRunReport execute_benchmark_suite(
    const SuiteRunOptions& options);

[[nodiscard]] std::string render_suite_report_json(
    const SuiteRunReport& report);

}  // namespace harnessfs::benchmark
