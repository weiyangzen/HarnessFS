#include <harnessfs/metrics/observability.hpp>

#include <algorithm>
#include <iomanip>
#include <locale>
#include <sstream>
#include <string>

namespace harnessfs::metrics {
namespace {

std::string yes_no(bool value) { return value ? "yes" : "no"; }

std::string status_reason(std::string_view input) {
  std::string result;
  result.reserve(std::min<std::size_t>(input.size(), 48));
  for (const unsigned char byte : input) {
    if (result.size() == 48) break;
    result.push_back(byte < 0x20U || byte == 0x7fU ? ' '
                                                    : static_cast<char>(byte));
  }
  while (!result.empty() && result.back() == ' ') result.pop_back();
  return result.empty() ? "not certified" : result;
}

std::string bytes(std::uint64_t value) {
  static constexpr const char* suffixes[]{"B", "KiB", "MiB", "GiB", "TiB",
                                          "PiB", "EiB"};
  std::size_t suffix = 0;
  long double scaled = static_cast<long double>(value);
  while (scaled >= 1024.0L && suffix + 1 < std::size(suffixes)) {
    scaled /= 1024.0L;
    ++suffix;
  }
  std::ostringstream output;
  output.imbue(std::locale::classic());
  if (suffix == 0) {
    output << value;
  } else {
    output << std::fixed << std::setprecision(1) << scaled;
  }
  output << suffixes[suffix];
  return output.str();
}

std::string latency(std::uint64_t nanoseconds) {
  std::ostringstream output;
  output.imbue(std::locale::classic());
  if (nanoseconds < 1'000) {
    output << nanoseconds << "ns";
  } else if (nanoseconds < 1'000'000) {
    output << std::fixed << std::setprecision(1)
           << static_cast<long double>(nanoseconds) / 1'000.0L << "us";
  } else if (nanoseconds < 1'000'000'000) {
    output << std::fixed << std::setprecision(1)
           << static_cast<long double>(nanoseconds) / 1'000'000.0L << "ms";
  } else {
    output << std::fixed << std::setprecision(2)
           << static_cast<long double>(nanoseconds) / 1'000'000'000.0L << 's';
  }
  return output.str();
}

std::string duration(std::uint64_t seconds) {
  if (seconds < 60) return std::to_string(seconds) + 's';
  if (seconds < 3600) return std::to_string(seconds / 60) + 'm';
  if (seconds < 86'400) return std::to_string(seconds / 3600) + 'h';
  return std::to_string(seconds / 86'400) + 'd';
}

}  // namespace

std::string render_status(const Snapshot& snapshot) {
  std::ostringstream output;
  output.imbue(std::locale::classic());
  if (!snapshot.protection_observed) {
    output << "HEALTH UNKNOWN  DECODABLE ?  WRITE ?  SELF-HEAL ?  POLICY ?\n";
  } else {
    const auto health = !snapshot.protection.decodable
                            ? "CRITICAL"
                            : snapshot.protection.writable &&
                                      snapshot.protection.self_heals_in_place &&
                                      snapshot.protection
                                          .every_record_satisfies_policy
                                  ? "OK"
                                  : "DEGRADED";
    output << "HEALTH " << health << "  DECODABLE "
           << yes_no(snapshot.protection.decodable) << "  WRITE "
           << yes_no(snapshot.protection.writable) << "  SELF-HEAL "
           << yes_no(snapshot.protection.self_heals_in_place);
    if (!snapshot.protection.self_heals_in_place) {
      output << ':' << status_reason(
                            snapshot.protection.self_healing_reason);
    }
    output << "  POLICY "
           << yes_no(snapshot.protection.every_record_satisfies_policy)
           << '\n';
  }

  if (snapshot.capacity_observed) {
    output << "CAPACITY raw " << bytes(snapshot.capacity.raw_total_bytes)
           << " used " << bytes(snapshot.capacity.raw_used_bytes)
           << " eligible-free "
           << bytes(snapshot.capacity.eligible_free_bytes)
           << " writable "
           << bytes(snapshot.capacity.writable_headroom_bytes)
           << " reserve " << bytes(snapshot.capacity.repair_reserve_bytes)
           << " stranded "
           << bytes(snapshot.capacity.stranded_capacity_bytes) << '\n';
  } else {
    output << "CAPACITY unknown  reserve unknown  stranded unknown\n";
  }

  if (snapshot.repair_observed) {
    output << "REPAIR risk " << bytes(snapshot.repair.bytes_at_risk)
           << " remaining " << bytes(snapshot.repair.bytes_remaining)
           << " ETA "
           << (snapshot.repair.eta_seconds
                   ? duration(*snapshot.repair.eta_seconds)
                   : std::string("unknown"));
  } else {
    output << "REPAIR unknown";
  }
  output << "  AMPLIFICATION ";
  if (snapshot.logical_write_bytes == 0) {
    output << "unknown\n";
  } else {
    output << std::fixed << std::setprecision(2)
           << static_cast<long double>(snapshot.physical_write_bytes) /
                  static_cast<long double>(snapshot.logical_write_bytes)
           << "x\n";
  }

  std::size_t workload_lines = 0;
  for (const auto& workload : snapshot.workloads) {
    if (workload.latency.sample_count == 0) continue;
    if (workload_lines == kWorkloadCount) break;
    output << "P99 " << to_string(workload.workload) << ' '
           << latency(workload.latency.p99_nanoseconds) << "  p50 "
           << latency(workload.latency.p50_nanoseconds) << "  p95 "
           << latency(workload.latency.p95_nanoseconds) << "  samples "
           << workload.latency.sample_count << '\n';
    ++workload_lines;
  }

  if (!snapshot.throttle_observed) {
    output << "REPAIR-THROTTLE unknown\n";
  } else {
    output << "REPAIR-THROTTLE " << to_string(snapshot.throttle.state)
           << " share "
           << snapshot.throttle.repair_share_parts_per_million / 10'000U
           << "%  foreground-p99 "
           << latency(snapshot.throttle.foreground_p99_nanoseconds)
           << " guard "
           << latency(snapshot.throttle.backoff_guard_nanoseconds)
           << " admission "
           << latency(snapshot.throttle.admission_threshold_nanoseconds)
           << '\n';
  }
  return output.str();
}

}  // namespace harnessfs::metrics
