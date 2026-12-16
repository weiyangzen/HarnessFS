#include <harnessfs/git/ingest/pack_limits.hpp>

#include <limits>
#include <utility>

namespace harnessfs::git::ingest {
namespace {

[[nodiscard]] constexpr bool add_u64_overflows(std::uint64_t a, std::uint64_t b, std::uint64_t& out) noexcept {
  if (a > std::numeric_limits<std::uint64_t>::max() - b) return true;
  out = a + b;
  return false;
}

}  // namespace

LimitViolationKind validate_downward_git_limits(const GitLimitsV21& candidate) noexcept {
  const GitLimitsV21 frozen = frozen_git_limits_v21();
  if (candidate.max_wants == 0U || candidate.max_haves == 0U ||
      candidate.max_pkt_lines == 0U || candidate.max_neg_rounds == 0U ||
      candidate.max_visited_commits == 0U || candidate.max_deepen == 0U ||
      candidate.max_pack_compressed == 0ULL || candidate.max_pack_inflated == 0ULL ||
      candidate.max_pack_reconstructed == 0ULL || candidate.max_delta_depth == 0U ||
      candidate.max_delta_work_units == 0ULL || candidate.max_objects_per_push == 0U ||
      candidate.max_concurrent_ingest == 0U || candidate.global_quarantine_disk_cap == 0ULL ||
      candidate.per_principal_neg_deadline_ns == 0ULL) {
    return LimitViolationKind::zero_or_invalid_ceiling;
  }

  if (candidate.max_wants > frozen.max_wants || candidate.max_haves > frozen.max_haves ||
      candidate.max_pkt_lines > frozen.max_pkt_lines || candidate.max_neg_rounds > frozen.max_neg_rounds ||
      candidate.max_visited_commits > frozen.max_visited_commits || candidate.max_deepen > frozen.max_deepen ||
      candidate.max_pack_compressed > frozen.max_pack_compressed ||
      candidate.max_pack_inflated > frozen.max_pack_inflated ||
      candidate.max_pack_reconstructed > frozen.max_pack_reconstructed ||
      candidate.max_delta_depth > frozen.max_delta_depth ||
      candidate.max_delta_work_units > frozen.max_delta_work_units ||
      candidate.max_objects_per_push > frozen.max_objects_per_push ||
      candidate.max_concurrent_ingest > frozen.max_concurrent_ingest || candidate.global_quarantine_disk_cap >
          frozen.global_quarantine_disk_cap || candidate.per_principal_neg_deadline_ns >
          frozen.per_principal_neg_deadline_ns) {
    return LimitViolationKind::exceeds_frozen_v21_ceiling;
  }

  return LimitViolationKind::none;
}

QuarantineLease::QuarantineLease(QuarantineAdmissionTracker* tracker, std::uint64_t reserved_bytes) noexcept
    : tracker_(tracker), reserved_bytes_(reserved_bytes) {}

QuarantineLease::~QuarantineLease() noexcept { release(); }

QuarantineLease::QuarantineLease(QuarantineLease&& other) noexcept
    : tracker_(std::exchange(other.tracker_, nullptr)),
      reserved_bytes_(std::exchange(other.reserved_bytes_, 0ULL)) {}

QuarantineLease& QuarantineLease::operator=(QuarantineLease&& other) noexcept {
  if (this != &other) {
    release();
    tracker_ = std::exchange(other.tracker_, nullptr);
    reserved_bytes_ = std::exchange(other.reserved_bytes_, 0ULL);
  }
  return *this;
}

LimitViolationKind QuarantineLease::try_expand_disk_reservation(std::uint64_t additional_bytes) noexcept {
  if (tracker_ == nullptr) return LimitViolationKind::zero_or_invalid_ceiling;
  if (additional_bytes == 0ULL) return LimitViolationKind::none;
  std::uint64_t next_local = 0;
  if (add_u64_overflows(reserved_bytes_, additional_bytes, next_local)) {
    return LimitViolationKind::global_quarantine_disk_cap;
  }
  const LimitViolationKind res = tracker_->expand_locked_or_unlock(additional_bytes);
  if (res == LimitViolationKind::none) {
    reserved_bytes_ = next_local;
  }
  return res;
}

void QuarantineLease::release() noexcept {
  if (tracker_ != nullptr) {
    tracker_->release_slot(reserved_bytes_);
    tracker_ = nullptr;
    reserved_bytes_ = 0ULL;
  }
}

QuarantineAdmissionTracker::QuarantineAdmissionTracker(GitLimitsV21 limits) noexcept {
  if (validate_downward_git_limits(limits) == LimitViolationKind::none) {
    limits_ = limits;
  } else {
    limits_ = frozen_git_limits_v21();
  }
}

bool QuarantineAdmissionTracker::reconfigure_limits(const GitLimitsV21& limits) noexcept {
  if (validate_downward_git_limits(limits) != LimitViolationKind::none) {
    return false;
  }
  std::lock_guard<std::mutex> lock(mu_);
  limits_ = limits;
  return true;
}

GitLimitsV21 QuarantineAdmissionTracker::limits() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return limits_;
}

std::uint32_t QuarantineAdmissionTracker::active_ingest_count() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return active_ingests_;
}

std::uint64_t QuarantineAdmissionTracker::reserved_quarantine_bytes()
    const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return reserved_bytes_;
}

std::optional<QuarantineLease> QuarantineAdmissionTracker::try_acquire(std::uint64_t initial_compressed_bytes,
    LimitViolationKind* violation_out) noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  if (initial_compressed_bytes > limits_.max_pack_compressed) {
    if (violation_out != nullptr) {
      *violation_out = LimitViolationKind::pack_compressed_bytes;
    }
    return std::nullopt;
  }
  if (active_ingests_ >= limits_.max_concurrent_ingest) {
    if (violation_out != nullptr) {
      *violation_out = LimitViolationKind::concurrent_ingest_slots;
    }
    return std::nullopt;
  }
  std::uint64_t next_reserved = 0;
  if (add_u64_overflows(reserved_bytes_, initial_compressed_bytes, next_reserved) ||
      next_reserved > limits_.global_quarantine_disk_cap) {
    if (violation_out != nullptr) {
      *violation_out = LimitViolationKind::global_quarantine_disk_cap;
    }
    return std::nullopt;
  }
  ++active_ingests_;
  reserved_bytes_ = next_reserved;
  if (violation_out != nullptr) *violation_out = LimitViolationKind::none;
  return QuarantineLease(this, initial_compressed_bytes);
}

LimitViolationKind QuarantineAdmissionTracker::expand_locked_or_unlock(
    std::uint64_t additional_bytes) noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  std::uint64_t next_reserved = 0;
  if (add_u64_overflows(reserved_bytes_, additional_bytes, next_reserved) ||
      next_reserved > limits_.global_quarantine_disk_cap) {
    return LimitViolationKind::global_quarantine_disk_cap;
  }
  reserved_bytes_ = next_reserved;
  return LimitViolationKind::none;
}

void QuarantineAdmissionTracker::release_slot(std::uint64_t bytes) noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  if (active_ingests_ > 0U) --active_ingests_;
  if (reserved_bytes_ >= bytes) {
    reserved_bytes_ -= bytes;
  } else {
    reserved_bytes_ = 0ULL;
  }
}

}  // namespace harnessfs::git::ingest
