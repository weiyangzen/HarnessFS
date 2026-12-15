#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string_view>
#include <utility>

#include <harnessfs/platform/ports/metadata_state_machine_port.hpp>
#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>
#include <harnessfs/platform/ports/storage_target_port.hpp>
#include <harnessfs/store/index/index.hpp>

namespace harnessfs::gc::cleaner {

enum class CleanerErrc : std::uint8_t {
  none = 0,
  invalid_argument,
  busy,
  no_pending_operation,
  source_not_found,
  target_conflict,
  not_eligible,
  locator_conflict,
  corrupt_intent,
  unsupported_version,
  resource_limit,
  io_error,
  corrupt_segment,
  injected_crash,
  throttled,
};

[[nodiscard]] constexpr std::string_view to_string(
    CleanerErrc error) noexcept {
  switch (error) {
    case CleanerErrc::none: return "none";
    case CleanerErrc::invalid_argument: return "invalid_argument";
    case CleanerErrc::busy: return "busy";
    case CleanerErrc::no_pending_operation: return "no_pending_operation";
    case CleanerErrc::source_not_found: return "source_not_found";
    case CleanerErrc::target_conflict: return "target_conflict";
    case CleanerErrc::not_eligible: return "not_eligible";
    case CleanerErrc::locator_conflict: return "locator_conflict";
    case CleanerErrc::corrupt_intent: return "corrupt_intent";
    case CleanerErrc::unsupported_version: return "unsupported_version";
    case CleanerErrc::resource_limit: return "resource_limit";
    case CleanerErrc::io_error: return "io_error";
    case CleanerErrc::corrupt_segment: return "corrupt_segment";
    case CleanerErrc::injected_crash: return "injected_crash";
    case CleanerErrc::throttled: return "throttled";
  }
  return "unknown";
}

enum class CutPoint : std::uint8_t {
  intent_durable = 1,
  record_copied,
  target_sealed,
  locators_committed,
  reclamation_authorized,
  source_forgotten,
  source_retired,
  source_unlinked,
  intent_cleared,
};

enum class CleanPhase : std::uint8_t {
  copying = 1,
  awaiting_grace,
  reclaiming,
  complete,
};

struct CleanerError {
  CleanerErrc code{CleanerErrc::none};
  int system_error{};
  std::uint64_t detail{};
  std::optional<CutPoint> cut_point;

  constexpr CleanerError() noexcept = default;
  constexpr CleanerError(
      CleanerErrc error_code, int error_number = 0,
      std::uint64_t error_detail = 0,
      std::optional<CutPoint> injected_at = std::nullopt) noexcept
      : code(error_code),
        system_error(error_number),
        detail(error_detail),
        cut_point(injected_at) {}

  friend constexpr bool operator==(const CleanerError&,
                                   const CleanerError&) = default;
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }
  static Result failure(CleanerErrc code, int system_error = 0,
                        std::uint64_t detail = 0,
                        std::optional<CutPoint> cut_point = std::nullopt) {
    Result result;
    result.error_ = {code, system_error, detail, cut_point};
    return result;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const CleanerError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  CleanerError error_{};
};

struct CleanRequest {
  std::uint64_t source_segment{};
  std::uint64_t target_segment{};

  friend constexpr bool operator==(const CleanRequest&,
                                   const CleanRequest&) = default;
};

struct CleanerLimits {
  std::size_t maximum_records{1'600'000};
  std::uint64_t maximum_live_bytes{store::segment::kMaximumSegmentSize};
};

struct CleanerDependencies {
  platform::ports::StorageTargetPort* storage_target{nullptr};
  platform::ports::MetricsAndBudgetPort* metrics_budget{nullptr};
  platform::ports::ManifestReader* manifest_reader{nullptr};
  std::function<CleanerError(std::uint64_t segment_id)>
      on_forget_evict_readers{};
};

// The proof is emitted only after the target is sealed, every copied record's
// locator is durably committed, and a fresh index scan finds no source
// locator. The gate supplies the process-wide reader grace-period decision.
struct ReclamationProof {
  CleanRequest request;
  std::uint64_t locator_generation{};
  std::uint64_t copied_records{};
  std::uint64_t copied_bytes{};
  std::array<std::uint64_t, 4> copied_set_digest{};

  friend constexpr bool operator==(const ReclamationProof&,
                                   const ReclamationProof&) = default;
};

class ReclamationGate {
 public:
  virtual ~ReclamationGate() = default;

  // Returning true attests that readers which could have pinned the source
  // before locator_generation have drained. It must fail closed on uncertainty.
  [[nodiscard]] virtual bool grace_elapsed(
      const ReclamationProof& proof) noexcept = 0;
};

using FaultHook = std::function<bool(CutPoint)>;

struct CleanReport {
  CleanRequest request;
  CleanPhase phase{CleanPhase::copying};
  std::uint64_t copied_records{};
  std::uint64_t skipped_records{};
  std::uint64_t copied_bytes{};
  std::uint64_t locator_generation{};
  bool resumed{};
  bool reclaimed{};
};

// SegmentCleaner is a single-writer state machine. The caller must serialize
// DurableIndex mutation for the duration of clean/resume and run resume before
// normal catalog validation during daemon restart. A process-wide flock also
// excludes a second cleaner for the same state directory.
class SegmentCleaner {
 public:
  SegmentCleaner() noexcept;
  ~SegmentCleaner();
  SegmentCleaner(SegmentCleaner&&) noexcept;
  SegmentCleaner& operator=(SegmentCleaner&&) noexcept;
  SegmentCleaner(const SegmentCleaner&) = delete;
  SegmentCleaner& operator=(const SegmentCleaner&) = delete;

  [[nodiscard]] static Result<SegmentCleaner> open(
      const std::filesystem::path& segment_directory,
      const std::filesystem::path& state_directory,
      store::index::DurableIndex& locator_index,
      CleanerLimits limits = {});

  [[nodiscard]] static Result<SegmentCleaner> open(
      const std::filesystem::path& segment_directory,
      const std::filesystem::path& state_directory,
      store::index::DurableIndex& locator_index,
      CleanerLimits limits,
      CleanerDependencies dependencies);

  // A false grace decision is a successful, durable pause at awaiting_grace.
  [[nodiscard]] Result<CleanReport> clean(
      CleanRequest request, ReclamationGate& gate,
      FaultHook fault_hook = {});
  [[nodiscard]] Result<CleanReport> resume(
      ReclamationGate& gate, FaultHook fault_hook = {});

  [[nodiscard]] std::optional<CleanRequest> pending() const noexcept;
  [[nodiscard]] const std::filesystem::path& segment_directory() const noexcept;
  [[nodiscard]] const std::filesystem::path& state_directory() const noexcept;

 private:
  struct Impl;
  explicit SegmentCleaner(std::unique_ptr<Impl> implementation) noexcept;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::gc::cleaner
