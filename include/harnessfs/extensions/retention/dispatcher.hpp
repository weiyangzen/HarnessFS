#pragma once

#include <harnessfs/extensions/retention/extension.h>
#include <array>
#include <cstdint>

namespace harnessfs::extensions::retention {

enum class Operation : std::uint8_t {
  prune_versions = 1, continuity_read = 2, continuity_write = 3,
  continuity_repair = 4, continuity_replace = 5,
};
enum class EntitlementState : std::uint8_t { none = 0, active = 1, expired = 2 };
enum class Outcome : std::uint8_t { allow = 1, hold = 2 };
enum class Reason : std::uint8_t {
  none = 0, community_default = 1, legal_hold = 2,
  retention_window = 3, continuity_law = 4, fail_safe_hold = 5,
};

struct Request {
  Operation operation{Operation::prune_versions};
  EntitlementState entitlement_state{EntitlementState::none};
  std::uint64_t topology_epoch{}, retention_policy_id{}, ino{}, inode_gen{}, data_gen{};
  std::uint64_t created_seq{}, created_ns{}, current_seq{}, current_ns{}, hold_until_ns{};
  std::array<std::uint8_t, 16> origin_cluster_uuid{};
  std::array<std::uint8_t, 32> version_id{}, content_digest{};
};

struct Decision {
  Outcome outcome{Outcome::allow};
  Reason reason{Reason::community_default};
  std::uint64_t hold_until_ns{}, policy_epoch{};
  bool from_extension{}, quarantined{};
};

struct Statistics {
  std::uint64_t calls{}, community_defaults{}, continuity_bypassed{};
  std::uint64_t extension_allowed{}, extension_held{}, fail_safe_holds{};
};

[[nodiscard]] Decision evaluate(const Request& request) noexcept;
[[nodiscard]] Statistics statistics() noexcept;

class Registration {
 public:
  explicit Registration(const hfs_retention_policy_v2& policy) noexcept;
  ~Registration();
  Registration(const Registration&) = delete;
  Registration& operator=(const Registration&) = delete;
  [[nodiscard]] hfs_retention_status_v2 status() const noexcept;
  [[nodiscard]] bool registered() const noexcept;
 private:
  hfs_retention_handle_v2 handle_{};
  hfs_retention_status_v2 status_{HFS_RETENTION_INVALID_ARGUMENT};
};

}  // namespace harnessfs::extensions::retention
