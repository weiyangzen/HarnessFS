#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <harnessfs/edition/extension.h>

namespace harnessfs::edition {

inline constexpr std::uint32_t kCommunityMinimumStorageNodes = 2;
inline constexpr std::uint32_t kCommunityMaximumStorageNodes = 4;
inline constexpr std::size_t kMaximumNodes = 256;
inline constexpr std::size_t kMaximumIdentityBytes = 128;

enum class NodeRole : std::uint8_t {
  client = 1,
  metadata_witness = 2,
  storage = 3,
};

enum class Operation : std::uint8_t {
  join = 1,
  rejoin = 2,
  replace = 3,
  role_conversion = 4,
  remove = 5,
};

struct Node {
  std::string identity;
  NodeRole role{NodeRole::client};
  friend bool operator==(const Node&, const Node&) = default;
};

struct Proposal {
  Operation operation{Operation::join};
  std::vector<Node> current_nodes;
  std::string target_identity;
  NodeRole target_role{NodeRole::client};
  std::string replaced_identity;
  bool replaced_identity_fenced{};
  std::uint64_t topology_epoch{};
  friend bool operator==(const Proposal&, const Proposal&) = default;
};

enum class Outcome : std::uint8_t {
  admitted = 1,
  enterprise_required = 2,
  invalid_request = 3,
  invariant_rejected = 4,
  stale_plan = 5,
  mutation_failed = 6,
};

enum class ExtensionDisposition : std::uint8_t {
  not_needed = 1,
  absent = 2,
  untrusted = 3,
  incompatible = 4,
  failed = 5,
  malformed = 6,
  denied = 7,
  admitted = 8,
};

enum class ExtensionTrust : std::uint8_t { untrusted = 1, trusted = 2 };

// This is a borrowed synchronous view. The loader, not the extension, decides
// trust and keeps descriptor/context storage alive for the duration of decide.
struct ExtensionCandidate {
  const hfs_edition_extension_v1* descriptor{};
  ExtensionTrust trust{ExtensionTrust::untrusted};
};

struct Decision {
  Outcome outcome{Outcome::invalid_request};
  ExtensionDisposition extension{ExtensionDisposition::not_needed};
  std::uint32_t current_storage_nodes{};
  std::uint32_t proposed_storage_nodes{};
  bool net_expansion{};
  bool continuity_operation{};
  bool plan_only{true};
  std::string detail;

  [[nodiscard]] std::string_view stable_code() const noexcept;
  [[nodiscard]] bool admitted() const noexcept {
    return outcome == Outcome::admitted;
  }
};

class DecisionEngine {
 public:
  [[nodiscard]] Decision decide(
      const Proposal& proposal,
      ExtensionCandidate extension = {}) const noexcept;
};

[[nodiscard]] std::string_view to_string(NodeRole role) noexcept;
[[nodiscard]] std::string_view to_string(Operation operation) noexcept;
[[nodiscard]] std::string_view to_string(Outcome outcome) noexcept;
[[nodiscard]] std::string_view to_string(
    ExtensionDisposition disposition) noexcept;

}  // namespace harnessfs::edition
