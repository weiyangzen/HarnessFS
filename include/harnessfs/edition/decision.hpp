#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <harnessfs/edition/extension.h>
#include <harnessfs/platform/ports/placement_resolver_port.hpp>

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

enum class StoragePolicyOverride : std::uint8_t {
  none = 0,
  legacy_raid6 = 1,
  raid5 = 2,
};

struct CommunityStorageProfile {
  platform::ports::PlacementPolicy policy{
      platform::ports::PlacementPolicy::raid5};
  std::uint8_t data_shards{};
  std::uint8_t parity_shards{};
  std::uint8_t hot_replicas{};
  std::uint64_t required_format_features{format::kCommunityV2FullMask};
  bool legacy_raid6_override{};

  friend constexpr bool operator==(const CommunityStorageProfile&,
                                   const CommunityStorageProfile&) = default;
};

struct Proposal {
  Operation operation{Operation::join};
  std::vector<Node> current_nodes;
  std::string target_identity;
  NodeRole target_role{NodeRole::client};
  std::string replaced_identity;
  bool replaced_identity_fenced{};
  std::uint64_t topology_epoch{};
  StoragePolicyOverride policy_override{StoragePolicyOverride::none};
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
  std::optional<CommunityStorageProfile> community_storage_profile;
  std::string detail;

  [[nodiscard]] std::string_view stable_code() const noexcept;
  [[nodiscard]] bool admitted() const noexcept {
    return outcome == Outcome::admitted;
  }
};

// Pre-M-050 Community 2..4-node storage policy defaults to plain 1D RAID-5
// (2->REP2, 3->2+1, 4->3+1). Explicit legacy_raid6 override maps 3->REP3 and
// 4->2+2 (and returns std::nullopt on 2 nodes).
[[nodiscard]] std::optional<CommunityStorageProfile>
resolve_community_storage_profile(
    std::uint32_t storage_nodes,
    StoragePolicyOverride policy_override =
        StoragePolicyOverride::none) noexcept;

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
