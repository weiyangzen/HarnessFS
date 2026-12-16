#pragma once

#include <harnessfs/platform/ports/w6/git_forge_and_advisor_port.hpp>

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>

namespace harnessfs::git::ingest {

using GitLimitsV21 = platform::ports::w6::GitLimitsV21;

enum class LimitViolationKind : std::uint8_t {
  none = 0, zero_or_invalid_ceiling = 1, exceeds_frozen_v21_ceiling = 2, pack_compressed_bytes = 3,
  pack_inflated_bytes = 4, pack_reconstructed_bytes = 5, delta_depth = 6, delta_work_units = 7,
  objects_per_push = 8, concurrent_ingest_slots = 9, global_quarantine_disk_cap = 10, };

[[nodiscard]] constexpr GitLimitsV21 frozen_git_limits_v21() noexcept {
  return GitLimitsV21{};
}

// Enforces specs/monorepo_gitlab_v21.md §4: all git_limits_v21 entries are
// configurable downward only (0 < configured <= frozen_v21_default).
[[nodiscard]] LimitViolationKind validate_downward_git_limits(const GitLimitsV21& candidate) noexcept;

class QuarantineAdmissionTracker;

class QuarantineLease {
 public:
  QuarantineLease() noexcept = default;
  QuarantineLease(QuarantineAdmissionTracker* tracker, std::uint64_t reserved_bytes) noexcept;
  ~QuarantineLease() noexcept;

  QuarantineLease(const QuarantineLease&) = delete;
  QuarantineLease& operator=(const QuarantineLease&) = delete;

  QuarantineLease(QuarantineLease&& other) noexcept;
  QuarantineLease& operator=(QuarantineLease&& other) noexcept;

  [[nodiscard]] bool valid() const noexcept { return tracker_ != nullptr; }
  [[nodiscard]] std::uint64_t reserved_bytes() const noexcept {
    return reserved_bytes_;
  }

  [[nodiscard]] LimitViolationKind try_expand_disk_reservation(std::uint64_t additional_bytes) noexcept;

  void release() noexcept;

 private:
  QuarantineAdmissionTracker* tracker_{nullptr};
  std::uint64_t reserved_bytes_{0};
};

class QuarantineAdmissionTracker {
 public:
  explicit QuarantineAdmissionTracker(GitLimitsV21 limits = frozen_git_limits_v21()) noexcept;

  [[nodiscard]] bool reconfigure_limits(const GitLimitsV21& limits) noexcept;
  [[nodiscard]] GitLimitsV21 limits() const noexcept;

  [[nodiscard]] std::uint32_t active_ingest_count() const noexcept;
  [[nodiscard]] std::uint64_t reserved_quarantine_bytes() const noexcept;

  [[nodiscard]] std::optional<QuarantineLease> try_acquire(std::uint64_t initial_compressed_bytes,
      LimitViolationKind* violation_out = nullptr) noexcept;

 private:
  friend class QuarantineLease;

  [[nodiscard]] LimitViolationKind expand_locked_or_unlock(std::uint64_t additional_bytes) noexcept;
  void release_slot(std::uint64_t bytes) noexcept;

  mutable std::mutex mu_;
  GitLimitsV21 limits_{};
  std::uint32_t active_ingests_{0};
  std::uint64_t reserved_bytes_{0};
};

}  // namespace harnessfs::git::ingest
