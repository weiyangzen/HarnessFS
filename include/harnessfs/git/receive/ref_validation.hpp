#pragma once

#include <harnessfs/format/codec.hpp>
#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/git/publication/idempotency_and_refs.hpp>

#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::git::receive {

using Byte = format::Byte;
using Bytes = format::Bytes;

inline constexpr std::string_view kReservedInternalRefPrefix =
    "refs/hfs-internal/";

enum class RefValidationErrc : std::uint8_t {
  none = 0,
  empty_or_too_long = 1,
  missing_refs_prefix = 2,
  reserved_internal_namespace = 3,
  trailing_or_empty_slash_component = 4,
  leading_dot_in_component = 5,
  dot_lock_component = 6,
  double_dot_or_at_brace = 7,
  forbidden_control_or_glob_char = 8,
  duplicate_ref_in_batch = 9,
  file_directory_prefix_conflict = 10,
};

struct RefValidationError {
  RefValidationErrc code{RefValidationErrc::none};
  std::string offending_ref{};
  std::string conflicting_ref{};

  friend bool operator==(const RefValidationError&,
                         const RefValidationError&) = default;
};

// Enforces strict git-check-ref-format(1) grammar + reserved refs/hfs-internal/
// namespace isolation for external Git pushes.
[[nodiscard]] RefValidationError validate_receive_ref_name(
    std::string_view ref_name, bool allow_internal_namespace = false);

struct ProposedRefMutation {
  std::string ref_name{};
  bool is_delete{false};
};

// Verifies zero duplicate refnames in the batch and zero post-transaction
// file/directory hierarchy conflicts (e.g. refs/heads/a vs refs/heads/a/b),
// properly accounting for deletions within the same atomic batch.
[[nodiscard]] RefValidationError validate_post_txn_ref_hierarchy(
    std::span<const publication::LiveRefRecordV21> current_live_refs,
    std::span<const ProposedRefMutation> proposed_mutations);

}  // namespace harnessfs::git::receive
