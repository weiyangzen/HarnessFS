#pragma once

#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/git/fetch/pkt_line.hpp>
#include <harnessfs/git/oid/git_projection.hpp>
#include <harnessfs/git/oid/object_binding.hpp>
#include <harnessfs/git/pack/reachability_bitmap.hpp>
#include <harnessfs/git/pack/streaming_pack_generator.hpp>
#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>
#include <harnessfs/platform/ports/w6/git_forge_and_advisor_port.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace harnessfs::git::fetch {

using Uuid = format::Uuid;
using Digest256 = platform::crypto::Digest256;
using GitLimitsV21 = platform::ports::w6::GitLimitsV21;
using MonotonicClockFn = std::function<std::uint64_t()>;

enum class FetchErrc : std::uint8_t {
  none = 0,
  invalid_argument = 1,
  invalid_limits_configuration = 2,
  unauthorized_repository = 3,
  unauthorized_want = 4,
  malformed_protocol = 5,
  unsupported_command = 6,
  invalid_filter_spec = 7,
  want_cap_exceeded = 8,
  have_cap_exceeded = 9,
  pkt_line_cap_exceeded = 10,
  negotiation_rounds_exceeded = 11,
  visited_commits_exceeded = 12,
  deepen_cap_exceeded = 13,
  principal_deadline_exceeded = 14,
  gc_pin_lease_failed = 15,
  pack_stream_failed = 16,
  sink_write_failed = 17,
};

template <class T>
class FetchResult {
 public:
  static FetchResult success(T v) {
    FetchResult r;
    r.val_.emplace(std::move(v));
    return r;
  }
  static FetchResult failure(FetchErrc e) noexcept {
    FetchResult r;
    r.err_ = e;
    return r;
  }

  [[nodiscard]] explicit operator bool() const noexcept { return val_.has_value(); }
  [[nodiscard]] bool has_value() const noexcept { return val_.has_value(); }
  [[nodiscard]] T& value() & { return *val_; }
  [[nodiscard]] const T& value() const& { return *val_; }
  [[nodiscard]] T&& value() && { return std::move(*val_); }
  [[nodiscard]] FetchErrc error() const noexcept { return err_; }

 private:
  std::optional<T> val_;
  FetchErrc err_{FetchErrc::none};
};

[[nodiscard]] bool is_valid_downward_fetch_limits(const GitLimitsV21& candidate) noexcept;

// D_1 open_pins GC lease handle protecting negotiated reachable/promisor objects
// across multi-round fetch negotiation and sideband packfile streaming.
class OpenPinLeasePort;

class OpenPinLeaseHandle {
 public:
  OpenPinLeaseHandle() noexcept = default;
  OpenPinLeaseHandle(OpenPinLeasePort* port, std::uint64_t lease_id) noexcept
      : port_(port), lease_id_(lease_id) {}
  ~OpenPinLeaseHandle() noexcept { release(); }

  OpenPinLeaseHandle(const OpenPinLeaseHandle&) = delete;
  OpenPinLeaseHandle& operator=(const OpenPinLeaseHandle&) = delete;

  OpenPinLeaseHandle(OpenPinLeaseHandle&& other) noexcept;
  OpenPinLeaseHandle& operator=(OpenPinLeaseHandle&& other) noexcept;

  [[nodiscard]] bool valid() const noexcept { return port_ != nullptr && lease_id_ != 0ULL; }
  [[nodiscard]] std::uint64_t lease_id() const noexcept { return lease_id_; }
  void release() noexcept;

 private:
  OpenPinLeasePort* port_{nullptr};
  std::uint64_t lease_id_{0ULL};
};

class OpenPinLeasePort {
 public:
  virtual ~OpenPinLeasePort() = default;

  [[nodiscard]] virtual std::optional<OpenPinLeaseHandle> acquire_open_pin_lease(
      const Uuid& repository_id,
      const Digest256& principal_id,
      std::span<const Digest256> pinned_native_ids) = 0;

  virtual void release_open_pin_lease(std::uint64_t lease_id) noexcept = 0;
};

// Concrete thread-safe GC pin coordinator supporting concurrent prune sweeps
// against NativeRepositoryPackSource (verifying G-11 concurrent GC safety).
class InMemoryOpenPinGcCoordinator final : public OpenPinLeasePort {
 public:
  InMemoryOpenPinGcCoordinator() = default;

  [[nodiscard]] std::optional<OpenPinLeaseHandle> acquire_open_pin_lease(
      const Uuid& repository_id,
      const Digest256& principal_id,
      std::span<const Digest256> pinned_native_ids) override;

  void release_open_pin_lease(std::uint64_t lease_id) noexcept override;

  [[nodiscard]] std::size_t active_lease_count() const noexcept;
  [[nodiscard]] bool is_native_object_pinned(const Digest256& native_id) const noexcept;

  // Sweeps candidate_reclaim_blobs from source unless currently protected by an
  // active open_pins lease or present in live_root_blobs.
  [[nodiscard]] std::size_t run_concurrent_gc_prune(
      pack::NativeRepositoryPackSource& source,
      std::span<const Digest256> candidate_reclaim_blobs,
      std::span<const Digest256> live_root_blobs = {});

 private:
  struct LeaseRecord {
    Uuid repository_id{};
    Digest256 principal_id{};
    std::vector<Digest256> pinned_ids{};
  };

  mutable std::mutex mu_;
  std::uint64_t next_lease_id_{1ULL};
  std::unordered_map<std::uint64_t, LeaseRecord> active_leases_;
  std::unordered_map<Digest256, std::size_t, tree::Digest256Hash> pin_refcounts_;
};

struct RepositoryRefRecord {
  std::string ref_name{};
  format::w6::GitOidV21 target_oid{};
  oid::GitObjectKind target_kind{oid::GitObjectKind::commit};
  std::optional<format::w6::GitOidV21> peeled_oid{};
  std::optional<std::string> symref_target{};
  bool restricted{false};
  std::unordered_set<Digest256, tree::Digest256Hash> allowed_principals{};
};

class FetchRepositoryCatalog {
 public:
  FetchRepositoryCatalog() = default;

  void grant_repository_read(const Uuid& repository_id,
                             const platform::ports::AuthorityScope& scope,
                             const Digest256& principal_id);

  void upsert_ref(const Uuid& repository_id, RepositoryRefRecord ref);
  void delete_ref(const Uuid& repository_id, std::string_view ref_name);

  [[nodiscard]] bool is_authorized_reader(
      const Uuid& repository_id,
      const platform::ports::AuthorityScope& scope,
      const Digest256& principal_id) const;

  [[nodiscard]] std::vector<pack::AuthorizedRefTip> visible_refs_for_principal(
      const Uuid& repository_id, const Digest256& principal_id) const;

 private:
  struct RepoPrincipalKey {
    Uuid repo{};
    Digest256 principal{};
    friend bool operator==(const RepoPrincipalKey&, const RepoPrincipalKey&) = default;
  };
  struct RepoPrincipalHash {
    [[nodiscard]] std::size_t operator()(const RepoPrincipalKey& k) const noexcept;
  };
  struct UuidHash {
    [[nodiscard]] std::size_t operator()(const Uuid& u) const noexcept;
  };

  mutable std::mutex mu_;
  std::unordered_map<RepoPrincipalKey, platform::ports::AuthorityScope, RepoPrincipalHash>
      readers_;
  std::unordered_map<Uuid, std::vector<RepositoryRefRecord>, UuidHash> refs_by_repo_;
};

struct FetchNegotiationOutcome {
  bool packfile_emitted{false};
  bool negotiation_ready{false};
  std::uint32_t negotiation_rounds_used{0};
  std::uint32_t pkt_lines_processed{0};
  std::uint32_t wants_count{0};
  std::uint32_t haves_count{0};
  std::uint32_t visited_commits{0};
  std::uint64_t principal_cpu_elapsed_ns{0};
  pack::PackStreamStats pack_stats{};
};

class UploadPackNegotiationSession {
 public:
  UploadPackNegotiationSession(
      const Uuid& repository_id,
      const platform::ports::AuthorityScope& authority_scope,
      const Digest256& principal_id,
      format::w6::GitOidAlg oid_alg,
      pack::NativeRepositoryPackSource& pack_source,
      const FetchRepositoryCatalog& catalog,
      OpenPinLeasePort& pin_port,
      pack::SecurityPartitionedBitmapRegistry* bitmap_registry = nullptr,
      pack::SecurityPartitionedPackCache* pack_cache = nullptr,
      platform::ports::MetricsAndBudgetPort* budget_port = nullptr,
      GitLimitsV21 limits = GitLimitsV21{},
      MonotonicClockFn clock_fn = {});

  [[nodiscard]] FetchResult<Bytes> advertise_refs_v0_v1(bool emit_v1_banner = false);
  [[nodiscard]] static Bytes advertise_capabilities_v2(
      format::w6::GitOidAlg oid_alg = format::w6::GitOidAlg::sha1);

  [[nodiscard]] FetchResult<FetchNegotiationOutcome> handle_v0_v1_round(
      std::span<const Byte> request_wire, const WireOutputSink& response_sink);

  [[nodiscard]] FetchResult<FetchNegotiationOutcome> handle_v2_command(
      std::span<const Byte> request_wire, const WireOutputSink& response_sink);

  [[nodiscard]] bool has_active_open_pin_lease() const noexcept {
    return active_pin_lease_.valid();
  }
  [[nodiscard]] std::uint32_t cumulative_pkt_lines() const noexcept {
    return cumulative_pkt_lines_;
  }
  [[nodiscard]] std::uint32_t cumulative_haves() const noexcept {
    return static_cast<std::uint32_t>(session_haves_.size());
  }
  [[nodiscard]] std::uint32_t negotiation_rounds() const noexcept {
    return negotiation_rounds_;
  }

 private:
  [[nodiscard]] FetchErrc ensure_snapshot_and_open_pins();
  [[nodiscard]] FetchErrc check_deadline() noexcept;

  Uuid repository_id_{};
  platform::ports::AuthorityScope authority_scope_{};
  Digest256 principal_id_{};
  format::w6::GitOidAlg oid_alg_{format::w6::GitOidAlg::sha1};
  pack::NativeRepositoryPackSource& pack_source_;
  const FetchRepositoryCatalog& catalog_;
  OpenPinLeasePort& pin_port_;
  pack::SecurityPartitionedBitmapRegistry* bitmap_registry_{nullptr};
  pack::SecurityPartitionedPackCache* pack_cache_{nullptr};
  platform::ports::MetricsAndBudgetPort* budget_port_{nullptr};
  GitLimitsV21 limits_{};
  bool limits_valid_{true};
  MonotonicClockFn clock_fn_{};

  std::optional<std::uint64_t> first_activity_ns_{};
  std::uint64_t last_elapsed_ns_{0ULL};
  std::uint32_t cumulative_pkt_lines_{0U};
  std::uint32_t negotiation_rounds_{0U};
  std::uint32_t cumulative_visited_commits_{0U};

  std::vector<pack::AuthorizedRefTip> frozen_visible_refs_{};
  pack::SecurityPartitionKey partition_key_{};
  std::shared_ptr<const pack::CommitGenerationBitmapSnapshot> snapshot_{};
  OpenPinLeaseHandle active_pin_lease_{};

  // Stateful v0/v1 multi-round session accumulators
  std::vector<format::w6::GitOidV21> session_wants_{};
  std::vector<format::w6::GitOidV21> session_haves_{};
  std::vector<format::w6::GitOidV21> session_client_shallows_{};
  std::vector<format::w6::GitOidV21> session_computed_shallows_{};
  pack::PartialCloneFilterSpec session_filter_{};
  bool session_sideband_64k_{true};
  bool session_no_done_{false};
  bool session_multi_ack_detailed_{false};
  bool session_ofs_delta_{true};
};

}  // namespace harnessfs::git::fetch
