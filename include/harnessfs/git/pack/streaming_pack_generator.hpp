#pragma once

#include <harnessfs/git/pack/reachability_bitmap.hpp>
#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <list>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace harnessfs::git::pack {

using PackChunkSink = std::function<bool(std::span<const Byte>)>;

// Standalone thread-safe MetricsAndBudgetPort controller for deterministic RAM
// & CPU/scheduler pacing during on-the-fly pack generation and cache residency.
class BoundedPackBudgetController final
    : public platform::ports::MetricsAndBudgetPort {
 public:
  explicit BoundedPackBudgetController(std::size_t memory_limit_bytes = 256ULL * 1024ULL * 1024ULL,
      std::uint64_t max_scheduler_ops = 10'000'000ULL) noexcept;

  void set_scheduler_op_ceiling(std::uint64_t max_ops) noexcept;
  [[nodiscard]] std::uint64_t observed_read_workloads() const noexcept;
  [[nodiscard]] std::uint64_t total_scheduler_grants() const noexcept;
  [[nodiscard]] std::uint64_t active_scheduler_leases() const noexcept;

  platform::ports::MetricsSink& metrics() noexcept override { return metrics_; }
  const platform::ports::MetricsSink& metrics() const noexcept override {
    return metrics_;
  }
  platform::ports::QuotaReservePort& quota() noexcept override { return quota_; }
  const platform::ports::QuotaReservePort& quota() const noexcept override {
    return quota_;
  }
  platform::ports::MemoryBudgetPort& memory_budget() noexcept override {
    return memory_;
  }
  const platform::ports::MemoryBudgetPort& memory_budget()
      const noexcept override {
    return memory_;
  }
  platform::ports::SchedulerBudgetPort& scheduler_budget() noexcept override {
    return scheduler_;
  }
  const platform::ports::SchedulerBudgetPort& scheduler_budget()
      const noexcept override {
    return scheduler_;
  }

 private:
  class LocalMetricsSink final : public platform::ports::MetricsSink {
   public:
    bool observe_workload(platform::ports::WorkloadKind kind, std::uint64_t latency_ns,
                          std::uint64_t logical_bytes, std::uint64_t physical_bytes) override;
    platform::ports::LatencyQuantiles foreground_latency()
        const noexcept override;
    bool replace_protection(const platform::ports::ProtectionObservation&) override {
      return true;
    }
    bool replace_capacity(const platform::ports::CapacityObservation&) override {
      return true;
    }
    bool replace_repair(const platform::ports::RepairObservation&) override {
      return true;
    }
    bool replace_throttle(const platform::ports::RepairThrottleDecision&) override {
      return true;
    }
    std::string render_prometheus() const override { return {}; }
    std::string render_status() const override { return {}; }

    std::atomic<std::uint64_t> read_calls{0};
    std::atomic<std::uint64_t> last_latency_ns{0};
  };

  class LocalQuotaPort final : public platform::ports::QuotaReservePort {
   public:
    platform::ports::Status check_reserve(const platform::ports::QuotaDeviceCharge&) const override {
      return platform::ports::Status::success();
    }
    platform::ports::Result<std::uint64_t> hold_reserve(const platform::ports::QuotaDeviceCharge&) override {
      return platform::ports::Result<std::uint64_t>::success(1ULL);
    }
    platform::ports::Status commit_hold(std::uint64_t) override {
      return platform::ports::Status::success();
    }
    platform::ports::Status release_hold(std::uint64_t) override {
      return platform::ports::Status::success();
    }
    platform::ports::Status reclaim_committed(const platform::ports::QuotaDeviceCharge&) override {
      return platform::ports::Status::success();
    }
    platform::ports::Result<platform::ports::QuotaStatus> device_status(const Uuid&) const override {
      return platform::ports::Result<platform::ports::QuotaStatus>::success({});
    }
  };

  class LocalMemoryBudget final : public platform::ports::MemoryBudgetPort {
   public:
    explicit LocalMemoryBudget(std::size_t limit) noexcept : limit_(limit) {}
    std::size_t limit_bytes() const noexcept override { return limit_; }
    std::size_t reserved_bytes() const noexcept override;
    std::size_t peak_bytes() const noexcept override;
    platform::ports::Status try_reserve_bytes(std::size_t bytes) noexcept override;
    void release_bytes(std::size_t bytes) noexcept override;

   private:
    const std::size_t limit_;
    mutable std::mutex mu_;
    std::size_t reserved_{0};
    std::size_t peak_{0};
  };

  class LocalSchedulerBudget final
      : public platform::ports::SchedulerBudgetPort {
   public:
    explicit LocalSchedulerBudget(std::uint64_t ceiling) noexcept
        : op_ceiling_(ceiling) {}
    void set_ceiling(std::uint64_t c) noexcept;
    platform::ports::Result<platform::ports::BudgetGrant> try_acquire_budget(
        const platform::ports::BudgetGrantRequest& request) override;
    platform::ports::Status release_budget(std::uint64_t lease_id) override;
    platform::ports::Result<platform::ports::RepairThrottleDecision>
    evaluate_throttle(const platform::ports::RepairThrottleConfig& config,
                      const platform::ports::LatencyQuantiles& foreground,
                      const platform::ports::RepairResourceView&) override;

    mutable std::mutex mu_;
    std::uint64_t op_ceiling_{0};
    std::uint64_t consumed_ops_{0};
    std::uint64_t next_lease_id_{1};
    std::uint64_t grants_total_{0};
    std::uint64_t active_leases_{0};
  };

  LocalMetricsSink metrics_{};
  LocalQuotaPort quota_{};
  LocalMemoryBudget memory_;
  LocalSchedulerBudget scheduler_;
};

// Bounded discardable LRU pack cache strictly partitioned by
// (repository_id, security_context_digest, oid_alg, request_shape_digest).
class SecurityPartitionedPackCache {
 public:
  explicit SecurityPartitionedPackCache(std::size_t max_cache_bytes = 64ULL * 1024ULL * 1024ULL,
      std::size_t max_single_entry_bytes = 16ULL * 1024ULL * 1024ULL,
      platform::ports::MetricsAndBudgetPort* budget_port = nullptr) noexcept;

  ~SecurityPartitionedPackCache() noexcept;

  [[nodiscard]] static Digest256 compute_request_shape_digest(const BitmapSelectionRequest& selection,
      std::uint32_t max_delta_depth, std::uint64_t nondelta_threshold_bytes) noexcept;

  [[nodiscard]] std::optional<Bytes> lookup(const SecurityPartitionKey& partition_key,
      const Digest256& request_shape_digest);

  bool store(const SecurityPartitionKey& partition_key, const Digest256& request_shape_digest, Bytes pack_bytes);

  void invalidate_repository(const Uuid& repository_id);
  void clear() noexcept;

  [[nodiscard]] std::size_t resident_bytes() const noexcept;
  [[nodiscard]] std::size_t entry_count() const noexcept;
  [[nodiscard]] std::uint64_t cache_hits() const noexcept;
  [[nodiscard]] std::uint64_t cache_misses() const noexcept;
  [[nodiscard]] std::uint64_t evictions() const noexcept;

 private:
  struct CacheKey { SecurityPartitionKey partition{};
    Digest256 request_digest{};
    friend bool operator==(const CacheKey&, const CacheKey&) = default;
  };
  struct CacheKeyHash {
    [[nodiscard]] std::size_t operator()(const CacheKey& k) const noexcept;
  };
  struct CacheEntry {
    CacheKey key{};
    Bytes payload{};
  };

  void evict_front_locked() noexcept;

  const std::size_t max_cache_bytes_;
  const std::size_t max_single_entry_bytes_;
  platform::ports::MetricsAndBudgetPort* budget_port_{nullptr};
  mutable std::mutex mu_;
  std::list<CacheEntry> lru_;
  std::unordered_map<CacheKey, std::list<CacheEntry>::iterator, CacheKeyHash>
      map_;
  std::size_t resident_bytes_{0};
  std::uint64_t hits_{0};
  std::uint64_t misses_{0};
  std::uint64_t evictions_{0};
};

struct StreamingPackConfig { format::w6::GitOidAlg oid_alg{format::w6::GitOidAlg::sha1};
  std::uint32_t delta_window_size{10};
  std::uint32_t max_delta_depth{50};
  std::uint64_t nondelta_binary_threshold_bytes{1024ULL * 1024ULL};
  int zlib_compression_level{6};
  std::size_t stream_chunk_bytes{65536};
  oid::GitEmptyDirExportPolicy empty_dir_policy{ oid::GitEmptyDirExportPolicy::preserve_sidecar};
};

struct PackStreamStats { std::uint32_t total_objects{0};
  std::uint32_t commit_objects{0};
  std::uint32_t tree_objects{0};
  std::uint32_t blob_objects{0};
  std::uint32_t tag_objects{0};
  std::uint32_t ofs_delta_objects{0};
  std::uint32_t nondelta_bypass_objects{0};
  std::uint32_t max_emitted_delta_depth{0};
  std::uint64_t logical_uncompressed_bytes{0};
  std::uint64_t emitted_pack_bytes{0};
  std::uint64_t peak_window_ram_bytes{0};
  std::uint64_t scheduler_budget_grants{0};
  bool served_from_pack_cache{false};
  format::w6::GitOidV21 pack_checksum_oid{};
};

class StreamingPackGenerator {
 public:
  explicit StreamingPackGenerator(platform::ports::MetricsAndBudgetPort* budget_port = nullptr,
      SecurityPartitionedPackCache* pack_cache = nullptr) noexcept
      : budget_port_(budget_port), pack_cache_(pack_cache) {}

  [[nodiscard]] PackResult<PackStreamStats> stream_pack_for_selection(
      const SecurityPartitionKey& caller_partition_key, const CommitGenerationBitmapSnapshot& bitmap_snapshot,
      NativeRepositoryPackSource& source, const BitmapSelectionRequest& selection,
      const StreamingPackConfig& config, const PackChunkSink& sink);

  [[nodiscard]] PackResult<PackStreamStats> stream_selected_objects(
      std::span<const SelectedPackObject> selected_objects, NativeRepositoryPackSource& source,
      const StreamingPackConfig& config, const PackChunkSink& sink);

 private:
  platform::ports::MetricsAndBudgetPort* budget_port_{nullptr};
  SecurityPartitionedPackCache* pack_cache_{nullptr};
};

}  // namespace harnessfs::git::pack
