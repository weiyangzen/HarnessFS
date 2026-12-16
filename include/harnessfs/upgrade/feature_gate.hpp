#pragma once

#include <harnessfs/upgrade/package_manifest.hpp>

#include <harnessfs/format/codec.hpp>
#include <harnessfs/format/quorum_cert_v21.hpp>
#include <harnessfs/format/v2.hpp>
#include <harnessfs/platform/ports/port_types.hpp>
#include <harnessfs/platform/ports/raft_log_port.hpp>

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::upgrade {

inline constexpr std::uint16_t kHfscCommitFormatFeatureOpcode =
    static_cast<std::uint16_t>(format::RaftCommandKindV2::commit_format_feature);
inline constexpr std::uint16_t kHfscWave6FeatureActivationCasOpcode = 0x0083U;

struct WireVersionRange {
  format::SchemaVersion oldest{};
  format::SchemaVersion newest{};
  friend constexpr bool operator==(const WireVersionRange&, const WireVersionRange&) = default;
};

struct WireNegotiationResult {
  bool compatible{false};
  format::SchemaVersion selected{};
  std::uint64_t mutually_supported_features{};
  friend constexpr bool operator==(const WireNegotiationResult&, const WireNegotiationResult&) = default;
};

[[nodiscard]] WireVersionRange supported_wire_range(Version software_version) noexcept;
[[nodiscard]] WireNegotiationResult negotiate_wire_version(
    WireVersionRange local_range, std::uint64_t local_features,
    WireVersionRange peer_range, std::uint64_t peer_features) noexcept;
[[nodiscard]] WireNegotiationResult negotiate_peer_wire(
    Version local_sw, std::uint64_t local_features, Version peer_sw, std::uint64_t peer_features) noexcept;
[[nodiscard]] Version minimum_version_for_features(std::uint64_t feature_mask) noexcept;
[[nodiscard]] bool is_valid_version_for_features(Version version, std::uint64_t feature_mask) noexcept;

[[nodiscard]] format::FormatError check_node_record_admission(
    Version node_version, std::uint64_t node_supported_mask,
    std::uint64_t cluster_committed_mask, std::uint64_t record_required_features) noexcept;
[[nodiscard]] format::FormatError check_snapshot_install_admission(
    std::uint64_t joining_node_supported_mask, std::uint64_t snapshot_required_features) noexcept;
[[nodiscard]] format::FormatError check_gc_proof_version_law(
    std::uint64_t committed_mask, format::SchemaVersion hfgp_version) noexcept;

struct VoterCapabilityAdvertisement {
  std::string node_identity{};
  std::uint64_t raft_node_id{};
  Version software_version{};
  std::uint64_t supported_mask{};
  bool voter{true};
  bool storage{true};
  bool online{true};
  friend bool operator==(const VoterCapabilityAdvertisement&, const VoterCapabilityAdvertisement&) = default;
};

enum class FeatureActivationPhase : std::uint8_t {
  idle = 0,
  activation_preparing = 1,
  draining_pending_v20_erases = 2,
  activation_committed = 3,
};

[[nodiscard]] std::string_view to_string(FeatureActivationPhase phase) noexcept;

struct FeatureActivationState {
  FeatureActivationPhase phase{FeatureActivationPhase::idle};
  std::uint64_t committed_mask{0};
  std::uint64_t target_mask{0};
  std::uint64_t activation_epoch{1};
  std::uint32_t pending_v20_erases{0};
  std::vector<std::string> fenced_offline_targets{};
  friend bool operator==(const FeatureActivationState&, const FeatureActivationState&) = default;
};

struct FeatureActivationCasPayload {
  std::uint64_t expected_committed_mask{};
  std::uint64_t new_committed_mask{};
  std::uint64_t activation_epoch{};
  std::uint32_t pending_v20_erases_remaining{};
  std::vector<std::string> fenced_offline_targets{};
  friend bool operator==(const FeatureActivationCasPayload&, const FeatureActivationCasPayload&) = default;
};

[[nodiscard]] Result<format::Bytes> encode_feature_activation_cas(const FeatureActivationCasPayload& payload);
[[nodiscard]] Result<FeatureActivationCasPayload> decode_feature_activation_cas(std::span<const format::Byte> bytes);

class FeatureActivationBarrier final {
 public:
  explicit FeatureActivationBarrier(FeatureActivationState initial = {}) noexcept;

  [[nodiscard]] const FeatureActivationState& state() const noexcept { return state_; }
  void restore_state(FeatureActivationState restored) noexcept { state_ = std::move(restored); }

  [[nodiscard]] static Result<std::uint64_t> compute_negotiated_mask(
      std::span<const VoterCapabilityAdvertisement> members);
  [[nodiscard]] bool can_downgrade_to(Version target_version) const noexcept;

  [[nodiscard]] Result<FeatureActivationState> prepare_activation(
      std::uint64_t delta_bits, std::span<const VoterCapabilityAdvertisement> members,
      std::uint32_t queued_v20_erases = 0, std::vector<std::string> offline_nonvoter_targets = {});
  [[nodiscard]] Result<FeatureActivationState> begin_v20_erase_drain();
  [[nodiscard]] Result<FeatureActivationState> update_pending_v20_erases(std::uint32_t remaining_erases);
  [[nodiscard]] Result<FeatureActivationState> abort_uncommitted_activation();
  [[nodiscard]] Result<FeatureActivationState> commit_activation(
      platform::ports::RaftLogPort& raft, const platform::ports::AuthorityScope& scope,
      const format::Uuid& client_uuid, std::uint64_t session_epoch, std::uint64_t request_sequence);

 private:
  FeatureActivationState state_{};
};

}  // namespace harnessfs::upgrade
