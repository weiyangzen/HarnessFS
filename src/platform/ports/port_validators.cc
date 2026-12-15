#include <harnessfs/platform/ports/capability_auth_port.hpp>
#include <harnessfs/platform/ports/erasure_codec_port.hpp>
#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>
#include <harnessfs/platform/ports/placement_resolver_port.hpp>
#include <harnessfs/platform/ports/raft_log_port.hpp>

#include <algorithm>
#include <functional>
#include <mutex>
#include <new>
#include <set>
#include <string_view>

namespace harnessfs::platform::ports {

std::string_view to_string(KeyRole role) noexcept {
  switch (role) {
    case KeyRole::consensus_voter:
      return "consensus_voter";
    case KeyRole::capability_issuer:
      return "capability_issuer";
    case KeyRole::node_receipt:
      return "node_receipt";
    case KeyRole::mtls_transport:
      return "mtls_transport";
    case KeyRole::developer_ci:
      return "developer_ci";
  }
  return "unknown";
}

std::size_t KeyRoleRegistry::DigestHash::operator()(
    const Digest256& d) const noexcept {
  return std::hash<std::string_view>{}(
      std::string_view(reinterpret_cast<const char*>(d.data()), d.size()));
}

Status validate_key_role_binding(const ScopedKeyDescriptor& descriptor,
                                 KeyRole expected_role) noexcept {
  if (!is_valid_key_role(descriptor.role) ||
      !is_valid_key_role(expected_role)) {
    return Status::failure(PortErrc::invalid_argument, "bad key role");
  }
  if (cluster::is_all_zero(descriptor.key_id) ||
      cluster::is_all_zero(descriptor.public_key) ||
      descriptor.key_epoch == 0 ||
      cluster::is_all_zero(descriptor.scope.cluster_uuid)) {
    return Status::failure(PortErrc::invalid_argument, "bad key desc");
  }
  if (descriptor.role != expected_role) {
    return Status::failure(PortErrc::key_role_violation, "role mismatch",
                           static_cast<std::uint64_t>(descriptor.role));
  }
  return Status::success();
}

Status KeyRoleRegistry::register_key(const ScopedKeyDescriptor& descriptor) {
  if (const auto status =
          validate_key_role_binding(descriptor, descriptor.role);
      !status.ok()) {
    return status;
  }
  std::unique_lock lock(mutex_);
  if (const auto it = by_key_id_.find(descriptor.key_id);
      it != by_key_id_.end()) {
    if (it->second.descriptor.role != descriptor.role) {
      return Status::failure(PortErrc::key_role_violation,
                             "key_id bound to conflicting role");
    }
    if (it->second.revoked) {
      return Status::failure(PortErrc::revoked_key,
                             "key_id has been revoked");
    }
    if (it->second.descriptor.public_key != descriptor.public_key) {
      return Status::failure(PortErrc::key_role_violation,
                             "key_id bound to conflicting public key");
    }
    const auto& cur_scope = it->second.descriptor.scope;
    const auto& new_scope = descriptor.scope;
    if (cur_scope.cluster_uuid != new_scope.cluster_uuid ||
        cur_scope.cell_uuid != new_scope.cell_uuid ||
        cur_scope.authority_scope_id != new_scope.authority_scope_id) {
      return Status::failure(PortErrc::conflict,
                             "cannot mutate AuthorityScope on key_id update");
    }
    if (descriptor.key_epoch < it->second.descriptor.key_epoch) {
      return Status::failure(PortErrc::stale_epoch,
                             "cannot downgrade registered key epoch");
    }
    it->second.descriptor = descriptor;
    return Status::success();
  }
  if (const auto pk_it = by_public_key_.find(descriptor.public_key);
      pk_it != by_public_key_.end()) {
    if (pk_it->second.role != descriptor.role) {
      return Status::failure(PortErrc::key_role_violation,
                             "public key already bound to another key role",
                             static_cast<std::uint64_t>(pk_it->second.role));
    }
    if (pk_it->second.revoked) {
      return Status::failure(PortErrc::revoked_key,
                             "public key has been revoked");
    }
    return Status::failure(PortErrc::already_exists,
                           "public key already registered under another key_id");
  }
  auto [it, inserted] =
      by_key_id_.emplace(descriptor.key_id, KeyEntry{descriptor, false});
  (void)inserted;
  try {
    by_public_key_.emplace(descriptor.public_key,
                           PublicKeyBinding{descriptor.role, false});
  } catch (...) {
    by_key_id_.erase(it);
    throw;
  }
  return Status::success();
}

Status KeyRoleRegistry::verify_role(const Digest256& key_id,
                                    KeyRole expected_role) const {
  if (!is_valid_key_role(expected_role) || cluster::is_all_zero(key_id)) {
    return Status::failure(PortErrc::invalid_argument,
                           "invalid key_id or expected role");
  }
  std::shared_lock lock(mutex_);
  const auto it = by_key_id_.find(key_id);
  if (it == by_key_id_.end()) {
    return Status::failure(PortErrc::not_found, "key_id not registered");
  }
  if (it->second.revoked) {
    return Status::failure(PortErrc::revoked_key, "key_id has been revoked");
  }
  if (it->second.descriptor.role != expected_role) {
    return Status::failure(PortErrc::key_role_violation,
                           "registered key_id belongs to a different role",
                           static_cast<std::uint64_t>(it->second.descriptor.role));
  }
  return Status::success();
}

Status KeyRoleRegistry::verify_public_key_role(
    const Ed25519PublicKey& public_key, KeyRole expected_role) const {
  if (!is_valid_key_role(expected_role) || cluster::is_all_zero(public_key)) {
    return Status::failure(PortErrc::invalid_argument,
                           "invalid public key or expected role");
  }
  std::shared_lock lock(mutex_);
  const auto it = by_public_key_.find(public_key);
  if (it == by_public_key_.end()) {
    return Status::failure(PortErrc::not_found, "public key not registered");
  }
  if (it->second.revoked) {
    return Status::failure(PortErrc::revoked_key,
                           "public key has been revoked");
  }
  if (it->second.role != expected_role) {
    return Status::failure(PortErrc::key_role_violation,
                           "public key belongs to a different key role",
                           static_cast<std::uint64_t>(it->second.role));
  }
  return Status::success();
}

Status KeyRoleRegistry::revoke_key(const Digest256& key_id) {
  std::unique_lock lock(mutex_);
  const auto it = by_key_id_.find(key_id);
  if (it == by_key_id_.end()) {
    return Status::failure(PortErrc::not_found, "key_id not found");
  }
  if (it->second.revoked) {
    return Status::failure(PortErrc::revoked_key,
                           "key_id has already been revoked");
  }
  it->second.revoked = true;
  if (const auto pk_it =
          by_public_key_.find(it->second.descriptor.public_key);
      pk_it != by_public_key_.end()) {
    pk_it->second.revoked = true;
  }
  return Status::success();
}

void KeyRoleRegistry::clear() noexcept {
  std::unique_lock lock(mutex_);
  by_key_id_.clear();
  by_public_key_.clear();
}

Status validate_quorum_proof(const QuorumProof& proof,
                             std::uint64_t now_boottime_ns) noexcept {
  if (cluster::is_all_zero(proof.scope.cluster_uuid) || proof.term == 0 ||
      proof.commit_index == 0 || proof.voter_count == 0) {
    return Status::failure(PortErrc::invalid_argument, "bad quorum");
  }
  const std::uint16_t quorum =
      static_cast<std::uint16_t>((proof.voter_count / 2U) + 1U);
  if (proof.acks < quorum || proof.acks > proof.voter_count) {
    return Status::failure(PortErrc::quorum_unavailable, "no majority",
                           proof.acks);
  }
  if (proof.lease_deadline_boottime_ns != 0 &&
      proof.lease_deadline_boottime_ns < now_boottime_ns) {
    return Status::failure(PortErrc::stale_epoch, "lease expired");
  }
  return Status::success();
}

Status validate_codec_geometry(const CodecGeometry& geometry) noexcept {
  switch (geometry.family) {
    case CodecFamily::unspecified:
      return Status::failure(PortErrc::invalid_argument, "no codec");
    case CodecFamily::rep2:
      return (geometry.k == 1 && geometry.m == 1)
                 ? Status::success()
                 : Status::failure(PortErrc::invalid_argument, "bad rep2");
    case CodecFamily::rep3:
      return (geometry.k == 1 && geometry.m == 2)
                 ? Status::success()
                 : Status::failure(PortErrc::invalid_argument, "bad rep3");
    case CodecFamily::xor_p:
      return (geometry.k >= 2 && geometry.k <= 4 && geometry.m == 1)
                 ? Status::success()
                 : Status::failure(PortErrc::invalid_argument, "bad xor_p");
    case CodecFamily::reed_solomon_pq:
      return (geometry.k >= 2 && geometry.k <= 4 && geometry.m == 2)
                 ? Status::success()
                 : Status::failure(PortErrc::invalid_argument, "bad rs_pq");
    case CodecFamily::product_gf256: {
      if (geometry.axis_widths.empty() || geometry.axis_widths.size() > 6 ||
          geometry.axis_widths.size() != geometry.axis_parities.size()) {
        return Status::failure(PortErrc::invalid_argument, "bad gf256 axes");
      }
      for (std::size_t i = 0; i != geometry.axis_widths.size(); ++i) {
        const auto w = geometry.axis_widths[i];
        const auto p = geometry.axis_parities[i];
        if (w < 2 || w > 256 || p == 0 || p >= w) {
          return Status::failure(PortErrc::invalid_argument, "bad gf256 axis",
                                 i);
        }
      }
      return Status::success();
    }
  }
  return Status::failure(PortErrc::invalid_argument, "unknown codec");
}

namespace {

[[nodiscard]] constexpr std::uint64_t scale_ppm_u64(
    std::uint64_t value, std::uint32_t ppm) noexcept {
  const std::uint64_t q = value / kPartsPerMillion;
  const std::uint64_t r = value % kPartsPerMillion;
  return q * ppm + (r * ppm) / kPartsPerMillion;
}

}  // namespace

Status validate_placement_table_spec(const PlacementTableSpec& spec) noexcept {
  bool policy_valid = false;
  switch (spec.policy) {
    case PlacementPolicy::raid5:
      policy_valid = (spec.m == 1);
      break;
    case PlacementPolicy::raid6:
      policy_valid = (spec.m == 2);
      break;
    case PlacementPolicy::product_raid:
      policy_valid = (spec.m >= 1);
      break;
    case PlacementPolicy::unspecified:
    default:
      policy_valid = false;
      break;
  }
  if (!policy_valid || spec.k == 0 || spec.m == 0 ||
      spec.width != static_cast<std::uint16_t>(spec.k) + spec.m ||
      spec.map_generation == 0 || cluster::is_all_zero(spec.map_identity)) {
    return Status::failure(PortErrc::invalid_argument, "bad table hdr");
  }
  if ((spec.required_format_features & format::kRetiredV21FeatureBits) != 0) {
    return Status::failure(PortErrc::unsupported_feature, "retired bits");
  }
  if (spec.rows.empty()) {
    return Status::failure(PortErrc::invalid_argument, "no rows");
  }
  try {
    for (std::size_t idx = 0; idx != spec.rows.size(); ++idx) {
      const auto& row = spec.rows[idx];
      if (row.pg_index != idx || row.shard_capacity_bytes == 0 ||
          row.targets.size() != spec.width) {
        return Status::failure(PortErrc::invalid_argument, "bad row", idx);
      }
      std::set<std::string_view> seen_nodes;
      for (std::size_t s = 0; s != row.targets.size(); ++s) {
        const auto& t = row.targets[s];
        if (t.shard_index != s || t.node_identity.empty() ||
            t.device_identity.empty()) {
          return Status::failure(PortErrc::invalid_argument, "bad target", idx);
        }
        if (!seen_nodes.insert(t.node_identity).second) {
          return Status::failure(PortErrc::conflict, "dup node", idx);
        }
      }
    }
  } catch (const std::bad_alloc&) {
    return Status::failure(PortErrc::overloaded);
  }
  return Status::success();
}

Status verify_failure_domain_isolation(
    const FailureDomainCheckRequest& request) noexcept {
  if (request.targets.empty() || request.required_fault_tolerance == 0) {
    return Status::failure(PortErrc::invalid_argument, "bad domain req");
  }
  if (request.targets.size() <= request.required_fault_tolerance) {
    return Status::failure(PortErrc::insufficient_shards, "few targets");
  }
  try {
    std::set<std::string_view> nodes;
    std::set<Digest256> domains;
    bool has_domain_digests = true;
    for (const auto& t : request.targets) {
      if (t.node_identity.empty() || t.device_identity.empty()) {
        return Status::failure(PortErrc::invalid_argument, "bad target");
      }
      if (!nodes.insert(t.node_identity).second) {
        return Status::failure(PortErrc::conflict, "dup node");
      }
      if (cluster::is_all_zero(t.domain_path_digest)) {
        has_domain_digests = false;
      } else if (!domains.insert(t.domain_path_digest).second) {
        return Status::failure(PortErrc::conflict, "dup domain");
      }
    }
    (void)has_domain_digests;
  } catch (const std::bad_alloc&) {
    return Status::failure(PortErrc::overloaded);
  }
  return Status::success();
}

Status validate_repair_throttle_config(
    const RepairThrottleConfig& config) noexcept {
  if (config.foreground_p99_admission_threshold_nanoseconds == 0 ||
      config.minimum_latency_samples == 0) {
    return Status::failure(PortErrc::invalid_argument, "bad threshold");
  }
  if (config.recovery_parts_per_million == 0 ||
      config.recovery_parts_per_million >=
          config.backoff_guard_parts_per_million ||
      config.backoff_guard_parts_per_million >= kPartsPerMillion) {
    return Status::failure(PortErrc::invalid_argument, "bad watermarks");
  }
  if (config.minimum_repair_share_parts_per_million == 0 ||
      config.minimum_repair_share_parts_per_million >
          config.initial_repair_share_parts_per_million ||
      config.initial_repair_share_parts_per_million >
          config.maximum_repair_share_parts_per_million ||
      config.maximum_repair_share_parts_per_million > kPartsPerMillion) {
    return Status::failure(PortErrc::invalid_argument, "bad share");
  }
  if (config.multiplicative_decrease_parts_per_million == 0 ||
      config.multiplicative_decrease_parts_per_million >= kPartsPerMillion ||
      config.additive_increase_parts_per_million == 0 ||
      config.safe_windows_before_increase == 0) {
    return Status::failure(PortErrc::invalid_argument, "bad aimd");
  }
  return Status::success();
}

Result<RepairThrottleDecision> evaluate_repair_throttle_guard(
    const RepairThrottleConfig& config, const LatencyQuantiles& foreground,
    std::uint32_t current_share_ppm, std::uint64_t sequence) noexcept {
  if (const auto status = validate_repair_throttle_config(config);
      !status.ok()) {
    return Result<RepairThrottleDecision>::failure(status.error());
  }
  if (foreground.p50_nanoseconds > foreground.p95_nanoseconds ||
      foreground.p95_nanoseconds > foreground.p99_nanoseconds) {
    return Result<RepairThrottleDecision>::failure(
        PortErrc::invalid_argument, "bad quantiles");
  }
  const std::uint64_t backoff_ns = scale_ppm_u64(
      config.foreground_p99_admission_threshold_nanoseconds,
      config.backoff_guard_parts_per_million);
  const std::uint64_t recovery_ns = scale_ppm_u64(
      config.foreground_p99_admission_threshold_nanoseconds,
      config.recovery_parts_per_million);

  RepairThrottleDecision d{};
  d.sequence = sequence;
  d.previous_share_parts_per_million = current_share_ppm;
  d.foreground_p99_nanoseconds = foreground.p99_nanoseconds;
  d.backoff_guard_nanoseconds = backoff_ns;
  d.recovery_watermark_nanoseconds = recovery_ns;
  d.admission_threshold_nanoseconds =
      config.foreground_p99_admission_threshold_nanoseconds;

  if (foreground.sample_count < config.minimum_latency_samples) {
    d.state = RepairThrottleState::no_signal;
    d.repair_share_parts_per_million = 0;
    d.repair_allowed = false;
    return Result<RepairThrottleDecision>::success(d);
  }
  if (foreground.p99_nanoseconds >=
      config.foreground_p99_admission_threshold_nanoseconds) {
    d.state = RepairThrottleState::admission_stop;
    d.repair_share_parts_per_million = 0;
    d.admission_stops_total = 1;
    d.repair_allowed = false;
    return Result<RepairThrottleDecision>::success(d);
  }
  const std::uint32_t clamped_share = std::clamp(
      current_share_ppm == 0 ? config.initial_repair_share_parts_per_million
                             : current_share_ppm,
      config.minimum_repair_share_parts_per_million,
      config.maximum_repair_share_parts_per_million);
  if (foreground.p99_nanoseconds >= backoff_ns) {
    const std::uint64_t scaled =
        (static_cast<std::uint64_t>(clamped_share) *
         config.multiplicative_decrease_parts_per_million) /
        kPartsPerMillion;
    d.state = RepairThrottleState::backing_off;
    d.repair_share_parts_per_million = static_cast<std::uint32_t>(std::max<std::uint64_t>(
        scaled, config.minimum_repair_share_parts_per_million));
    d.backoff_events_total = 1;
    d.pre_admission_backoff_events_total = 1;
    d.pre_admission_backoff = true;
    d.repair_allowed = true;
    return Result<RepairThrottleDecision>::success(d);
  }
  if (foreground.p99_nanoseconds <= recovery_ns) {
    const std::uint64_t grown =
        static_cast<std::uint64_t>(clamped_share) +
        config.additive_increase_parts_per_million;
    d.state = grown > clamped_share &&
                      clamped_share < config.maximum_repair_share_parts_per_million
                  ? RepairThrottleState::recovering
                  : RepairThrottleState::steady;
    d.repair_share_parts_per_million = static_cast<std::uint32_t>(
        std::min<std::uint64_t>(grown, config.maximum_repair_share_parts_per_million));
    d.repair_allowed = true;
    return Result<RepairThrottleDecision>::success(d);
  }
  d.state = RepairThrottleState::holding;
  d.repair_share_parts_per_million = clamped_share;
  d.repair_allowed = true;
  return Result<RepairThrottleDecision>::success(d);
}

}  // namespace harnessfs::platform::ports
