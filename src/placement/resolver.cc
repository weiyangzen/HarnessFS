#include <harnessfs/placement/resolver.hpp>

#include <harnessfs/platform/cluster/types.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <mutex>
#include <new>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::placement {
namespace {

namespace ports = platform::ports;

constexpr std::string_view kPgRouteDomain{"HFS-PG-ROUTE-v2\0", 16};
constexpr std::string_view kNodeDomainPrefix{"HFS-NODE-DOMAIN-v2\0", 19};
constexpr std::string_view kFailureDomainPrefix{"HFS-FAILURE-DOMAIN-v2\0", 22};

std::string uuid_hex(const format::Uuid& id) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out(id.size() * 2, '\0');
  for (std::size_t i = 0; i != id.size(); ++i) {
    out[i * 2] = kHex[id[i] >> 4U];
    out[i * 2 + 1] = kHex[id[i] & 0x0fU];
  }
  return out;
}

ports::Digest256 domain_digest(std::string_view prefix,
                               std::span<const ports::Byte> data) {
  platform::crypto::Blake3Hasher hasher;
  hasher.update(prefix);
  hasher.update(data);
  return hasher.finalize();
}

std::uint64_t read_le64(std::span<const ports::Byte, 8> b) noexcept {
  std::uint64_t out = 0;
  for (std::size_t i = 0; i != 8; ++i) out |= static_cast<std::uint64_t>(b[i]) << (i * 8U);
  return out;
}

bool add_overflows(std::uint64_t left, std::uint64_t right) noexcept {
  return right > std::numeric_limits<std::uint64_t>::max() - left;
}

struct FlatDeviceIndex {
  static constexpr std::uint32_t kEmpty =
      std::numeric_limits<std::uint32_t>::max();
  std::vector<std::uint32_t> slots;
  std::size_t mask{};
  const std::vector<ports::PlacementDeviceLoad>* devices{};

  void init(const std::vector<ports::PlacementDeviceLoad>& devs) {
    devices = &devs;
    std::size_t cap = 16;
    while (cap < devs.size() * 2) {
      cap <<= 1U;
    }
    slots.assign(cap, kEmpty);
    mask = cap - 1;
    std::hash<std::string_view> hasher;
    for (std::uint32_t i = 0; i != static_cast<std::uint32_t>(devs.size());
         ++i) {
      std::size_t pos = hasher(std::string_view(devs[i].device_id)) & mask;
      while (slots[pos] != kEmpty) {
        pos = (pos + 1) & mask;
      }
      slots[pos] = i;
    }
  }

  [[nodiscard]] std::uint32_t find(std::string_view id) const noexcept {
    std::size_t pos = std::hash<std::string_view>{}(id) & mask;
    while (slots[pos] != kEmpty) {
      const auto idx = slots[pos];
      if ((*devices)[idx].device_id == id) {
        return idx;
      }
      pos = (pos + 1) & mask;
    }
    return kEmpty;
  }
};

}  // namespace

ports::Result<ports::PlacementDecision> PlacementResolver::lookup_pg(
    const ports::PlacementTableView& table, std::uint32_t pg_index,
    std::uint64_t map_generation, const ports::Digest256& map_identity) const {
  if (map_generation == 0 || platform::cluster::is_all_zero(map_identity)) {
    return ports::Result<ports::PlacementDecision>::failure(
        ports::PortErrc::invalid_argument, "invalid map generation or identity");
  }
  if (table.map_generation != map_generation || table.map_identity != map_identity) {
    return ports::Result<ports::PlacementDecision>::failure(
        ports::PortErrc::stale_epoch, "placement table generation/identity mismatch");
  }
  if (pg_index >= table.rows.size() || table.rows[pg_index].pg_index != pg_index) {
    return ports::Result<ports::PlacementDecision>::failure(
        ports::PortErrc::not_found, "placement group not found", pg_index);
  }
  const auto& row = table.rows[pg_index];
  return ports::Result<ports::PlacementDecision>::success(
      {true, row.pg_index, table.map_generation, table.map_identity,
       row.shard_capacity_bytes, row.targets});
}

ports::Result<ports::PlacementDecision> PlacementResolver::lookup_pg(
    std::uint32_t pg_index, std::uint64_t map_generation,
    const ports::Digest256& map_identity) const {
  if (map_generation == 0 || platform::cluster::is_all_zero(map_identity)) {
    return ports::Result<ports::PlacementDecision>::failure(
        ports::PortErrc::invalid_argument, "invalid map generation or identity");
  }
  std::shared_ptr<const InstalledState> state;
  {
    std::shared_lock lock(mutex_);
    state = active_;
  }
  if (!state) {
    return ports::Result<ports::PlacementDecision>::failure(
        ports::PortErrc::not_found, "no active placement table installed");
  }
  return lookup_pg({state->spec.map_generation, state->spec.map_identity, state->spec.rows},
                   pg_index, map_generation, map_identity);
}

ports::Result<std::vector<ports::PlacementTarget>>
PlacementResolver::resolve_object_targets(const ports::Digest256& object_id,
                                          std::uint64_t epoch) const {
  if (platform::cluster::is_all_zero(object_id)) {
    return ports::Result<std::vector<ports::PlacementTarget>>::failure(
        ports::PortErrc::invalid_argument, "all-zero object_id");
  }
  std::shared_ptr<const InstalledState> state;
  {
    std::shared_lock lock(mutex_);
    state = active_;
  }
  if (!state || state->spec.rows.empty() || state->total_weight == 0) {
    return ports::Result<std::vector<ports::PlacementTarget>>::failure(
        ports::PortErrc::not_found, "no active placement table installed");
  }
  if (epoch != 0 && epoch != state->spec.map_generation) {
    return ports::Result<std::vector<ports::PlacementTarget>>::failure(
        ports::PortErrc::stale_epoch, "placement epoch mismatch",
        state->spec.map_generation);
  }
  platform::crypto::Blake3Hasher hasher;
  hasher.update(kPgRouteDomain);
  hasher.update(object_id);
  hasher.update_le64(state->spec.map_generation);
  const auto digest = hasher.finalize();
  const auto slot = read_le64(std::span<const ports::Byte, 8>(digest.data(), 8)) %
                    state->total_weight;
  const auto it = std::upper_bound(state->prefix_weights.begin(),
                                   state->prefix_weights.end(), slot);
  const auto pg_index = static_cast<std::size_t>(it - state->prefix_weights.begin());
  if (pg_index >= state->spec.rows.size()) {
    return ports::Result<std::vector<ports::PlacementTarget>>::failure(
        ports::PortErrc::internal_error, "pg routing index out of range");
  }
  return ports::Result<std::vector<ports::PlacementTarget>>::success(
      state->spec.rows[pg_index].targets);
}

ports::Status PlacementResolver::validate_table(
    const ports::PlacementTableSpec& spec) const {
  const bool policy_valid =
      (spec.policy == ports::PlacementPolicy::raid5 && spec.m == 1) ||
      (spec.policy == ports::PlacementPolicy::raid6 && spec.m == 2) ||
      (spec.policy == ports::PlacementPolicy::product_raid && spec.m >= 1);
  if (!policy_valid || spec.k == 0 || spec.m == 0 ||
      spec.width != static_cast<std::uint16_t>(spec.k) + spec.m ||
      spec.map_generation == 0 || platform::cluster::is_all_zero(spec.map_identity)) {
    return ports::Status::failure(ports::PortErrc::invalid_argument, "bad table hdr");
  }
  if ((spec.required_format_features & format::kRetiredV21FeatureBits) != 0) {
    return ports::Status::failure(ports::PortErrc::unsupported_feature, "retired bits");
  }
  if (spec.rows.empty()) {
    return ports::Status::failure(ports::PortErrc::invalid_argument, "no rows");
  }
  try {
    std::vector<std::string_view> row_nodes;
    if (spec.width > 16) row_nodes.reserve(spec.width);
    for (std::size_t idx = 0; idx != spec.rows.size(); ++idx) {
      const auto& row = spec.rows[idx];
      if (row.pg_index != idx || row.shard_capacity_bytes == 0 ||
          row.targets.size() != spec.width) {
        return ports::Status::failure(ports::PortErrc::invalid_argument, "bad row", idx);
      }
      if (spec.width <= 16) {
        for (std::size_t s = 0; s != row.targets.size(); ++s) {
          const auto& t = row.targets[s];
          if (t.shard_index != s || t.node_identity.empty() || t.device_identity.empty()) {
            return ports::Status::failure(ports::PortErrc::invalid_argument, "bad target", idx);
          }
          for (std::size_t p = 0; p != s; ++p) {
            if (row.targets[p].node_identity == t.node_identity) {
              return ports::Status::failure(ports::PortErrc::conflict, "dup node", idx);
            }
          }
        }
      } else {
        row_nodes.clear();
        for (std::size_t s = 0; s != row.targets.size(); ++s) {
          const auto& t = row.targets[s];
          if (t.shard_index != s || t.node_identity.empty() || t.device_identity.empty()) {
            return ports::Status::failure(ports::PortErrc::invalid_argument, "bad target", idx);
          }
          row_nodes.push_back(t.node_identity);
        }
        std::sort(row_nodes.begin(), row_nodes.end());
        for (std::size_t s = 1; s != row_nodes.size(); ++s) {
          if (row_nodes[s - 1] == row_nodes[s]) {
            return ports::Status::failure(ports::PortErrc::conflict, "dup node", idx);
          }
        }
      }
    }
    if (!spec.nodes.empty() || !spec.devices.empty()) {
      if (spec.nodes.size() < spec.width || spec.devices.size() < spec.nodes.size()) {
        return ports::Status::failure(ports::PortErrc::invalid_argument, "inconsistent loads");
      }
      for (std::size_t i = 0; i != spec.nodes.size(); ++i) {
        if (spec.nodes[i].node_id.empty() || spec.nodes[i].capacity_bytes == 0 ||
            spec.nodes[i].assigned_bytes > spec.nodes[i].capacity_bytes ||
            (i != 0 && spec.nodes[i - 1].node_id >= spec.nodes[i].node_id)) {
          return ports::Status::failure(ports::PortErrc::invalid_argument, "bad node load", i);
        }
      }
      std::vector<std::uint64_t> node_cap(spec.nodes.size(), 0);
      std::vector<std::uint64_t> node_assigned(spec.nodes.size(), 0);
      std::vector<std::uint32_t> device_node_idx(spec.devices.size(), 0);
      std::vector<std::string_view> dev_ids;
      dev_ids.reserve(spec.devices.size());
      std::size_t n_idx = 0;
      for (std::size_t d = 0; d != spec.devices.size(); ++d) {
        const auto& dev = spec.devices[d];
        if (dev.node_id.empty() || dev.device_id.empty() || dev.capacity_bytes == 0 ||
            dev.assigned_bytes > dev.capacity_bytes) {
          return ports::Status::failure(ports::PortErrc::invalid_argument, "bad device load", d);
        }
        if (d != 0 && (spec.devices[d - 1].node_id > dev.node_id ||
                       (spec.devices[d - 1].node_id == dev.node_id &&
                        spec.devices[d - 1].device_id >= dev.device_id))) {
          return ports::Status::failure(ports::PortErrc::invalid_argument, "unsorted device", d);
        }
        while (n_idx < spec.nodes.size() && spec.nodes[n_idx].node_id < dev.node_id) ++n_idx;
        if (n_idx == spec.nodes.size() || spec.nodes[n_idx].node_id != dev.node_id) {
          return ports::Status::failure(ports::PortErrc::invalid_argument, "unknown node_id", d);
        }
        if (add_overflows(node_cap[n_idx], dev.capacity_bytes) ||
            add_overflows(node_assigned[n_idx], dev.assigned_bytes)) {
          return ports::Status::failure(ports::PortErrc::invalid_argument, "load overflow", d);
        }
        node_cap[n_idx] += dev.capacity_bytes;
        node_assigned[n_idx] += dev.assigned_bytes;
        device_node_idx[d] = static_cast<std::uint32_t>(n_idx);
        dev_ids.push_back(dev.device_id);
      }
      std::sort(dev_ids.begin(), dev_ids.end());
      for (std::size_t d = 1; d != dev_ids.size(); ++d) {
        if (dev_ids[d - 1] == dev_ids[d]) {
          return ports::Status::failure(ports::PortErrc::conflict, "dup device_id", d);
        }
      }
      for (std::size_t i = 0; i != spec.nodes.size(); ++i) {
        if (node_cap[i] != spec.nodes[i].capacity_bytes ||
            node_assigned[i] != spec.nodes[i].assigned_bytes) {
          return ports::Status::failure(ports::PortErrc::invalid_argument, "sum mismatch", i);
        }
      }
      FlatDeviceIndex device_index;
      device_index.init(spec.devices);
      std::vector<std::uint64_t> observed_dev(spec.devices.size(), 0);
      std::vector<std::uint64_t> observed_node(spec.nodes.size(), 0);
      for (std::size_t idx = 0; idx != spec.rows.size(); ++idx) {
        const auto& row = spec.rows[idx];
        for (const auto& t : row.targets) {
          const auto d_idx = device_index.find(t.device_identity);
          if (d_idx == FlatDeviceIndex::kEmpty ||
              spec.devices[d_idx].node_id != t.node_identity) {
            return ports::Status::failure(ports::PortErrc::invalid_argument,
                                          "unknown row target", idx);
          }
          const auto node_i = device_node_idx[d_idx];
          if (add_overflows(observed_dev[d_idx], row.shard_capacity_bytes) ||
              add_overflows(observed_node[node_i], row.shard_capacity_bytes)) {
            return ports::Status::failure(ports::PortErrc::invalid_argument,
                                          "row load overflow", idx);
          }
          observed_dev[d_idx] += row.shard_capacity_bytes;
          observed_node[node_i] += row.shard_capacity_bytes;
        }
      }
      for (std::size_t d = 0; d != spec.devices.size(); ++d) {
        if (observed_dev[d] != spec.devices[d].assigned_bytes) {
          return ports::Status::failure(ports::PortErrc::invalid_argument,
                                        "device assigned mismatch", d);
        }
      }
      for (std::size_t i = 0; i != spec.nodes.size(); ++i) {
        if (observed_node[i] != spec.nodes[i].assigned_bytes) {
          return ports::Status::failure(ports::PortErrc::invalid_argument,
                                        "node assigned mismatch", i);
        }
      }
    }
  } catch (const std::bad_alloc&) {
    return ports::Status::failure(ports::PortErrc::overloaded);
  }
  return ports::Status::success();
}

ports::Status PlacementResolver::verify_domain_isolation(
    const ports::FailureDomainCheckRequest& request) const {
  if (request.targets.empty() || request.required_fault_tolerance == 0) {
    return ports::Status::failure(ports::PortErrc::invalid_argument, "bad domain req");
  }
  if (request.targets.size() <= request.required_fault_tolerance) {
    return ports::Status::failure(ports::PortErrc::insufficient_shards, "few targets");
  }
  for (std::size_t i = 0; i != request.targets.size(); ++i) {
    const auto& t = request.targets[i];
    if (t.node_identity.empty() || t.device_identity.empty()) {
      return ports::Status::failure(ports::PortErrc::invalid_argument, "bad target");
    }
    const bool has_dom = !platform::cluster::is_all_zero(t.domain_path_digest);
    for (std::size_t j = 0; j != i; ++j) {
      if (request.targets[j].node_identity == t.node_identity) {
        return ports::Status::failure(ports::PortErrc::conflict, "dup node");
      }
      if (has_dom && request.targets[j].domain_path_digest == t.domain_path_digest) {
        return ports::Status::failure(ports::PortErrc::conflict, "dup domain");
      }
    }
  }
  return ports::Status::success();
}

ports::Status PlacementResolver::install_table(ports::PlacementTableSpec spec) {
  if (const auto status = validate_table(spec); !status.ok()) return status;
  auto next = std::make_shared<InstalledState>();
  next->prefix_weights.reserve(spec.rows.size());
  std::uint64_t total = 0;
  for (const auto& row : spec.rows) {
    if (add_overflows(total, row.shard_capacity_bytes)) {
      return ports::Status::failure(ports::PortErrc::invalid_argument, "weight overflow");
    }
    total += row.shard_capacity_bytes;
    next->prefix_weights.push_back(total);
  }
  next->total_weight = total;
  next->spec = std::move(spec);

  std::unique_lock lock(mutex_);
  if (active_ && next->spec.map_generation <= active_->spec.map_generation) {
    return ports::Status::failure(ports::PortErrc::stale_epoch,
                                  "non-increasing map_generation",
                                  active_->spec.map_generation);
  }
  active_ = std::move(next);
  return ports::Status::success();
}

ports::Result<ports::PlacementTableSpec> PlacementResolver::to_table_spec(
    const PlacementTable& table, std::uint64_t map_generation,
    const ports::Digest256& map_identity, std::uint64_t required_format_features) {
  if (!validate(table) || map_generation == 0 ||
      platform::cluster::is_all_zero(map_identity)) {
    return ports::Result<ports::PlacementTableSpec>::failure(
        ports::PortErrc::invalid_argument, "invalid placement table or identity");
  }
  ports::PlacementTableSpec spec;
  spec.schema_version = table.schema_version;
  spec.policy = table.policy == Policy::raid5 ? ports::PlacementPolicy::raid5
                                              : ports::PlacementPolicy::raid6;
  spec.k = table.geometry.k;
  spec.m = table.geometry.m;
  spec.width = table.geometry.width;
  spec.map_generation = map_generation;
  spec.map_identity = map_identity;
  spec.required_format_features = required_format_features;

  std::vector<ports::Digest256> node_domains;
  node_domains.reserve(table.nodes.size());
  spec.nodes.reserve(table.nodes.size());
  for (const auto& node : table.nodes) {
    spec.nodes.push_back({node.node_id, node.capacity_bytes, node.assigned_bytes});
    node_domains.push_back(domain_digest(
        kNodeDomainPrefix,
        std::span<const ports::Byte>(
            reinterpret_cast<const ports::Byte*>(node.node_id.data()),
            node.node_id.size())));
  }
  spec.devices.reserve(table.devices.size());
  for (const auto& dev : table.devices) {
    spec.devices.push_back({dev.node_id, dev.device_id, dev.capacity_bytes, dev.assigned_bytes});
  }
  spec.rows.reserve(table.rows.size());
  for (const auto& row : table.rows) {
    ports::PlacementGroupRow out_row{row.pg_index, row.shard_capacity_bytes, {}};
    out_row.targets.reserve(row.shards.size());
    for (const auto& shard : row.shards) {
      const auto it = std::lower_bound(
          table.nodes.begin(), table.nodes.end(), shard.node_id,
          [](const NodeLoad& n, std::string_view id) { return n.node_id < id; });
      if (it == table.nodes.end() || it->node_id != shard.node_id) {
        return ports::Result<ports::PlacementTableSpec>::failure(
            ports::PortErrc::invalid_argument, "unknown shard node_id in table");
      }
      const auto n_idx = static_cast<std::size_t>(it - table.nodes.begin());
      out_row.targets.push_back(
          {shard.shard_index, shard.node_id, shard.device_id, node_domains[n_idx]});
    }
    spec.rows.push_back(std::move(out_row));
  }
  return ports::Result<ports::PlacementTableSpec>::success(std::move(spec));
}

ports::Status PlacementResolver::install_compiled(
    const PlacementTable& table, std::uint64_t map_generation,
    const ports::Digest256& map_identity, std::uint64_t required_format_features) {
  auto spec = to_table_spec(table, map_generation, map_identity, required_format_features);
  return spec ? install_table(std::move(spec).value())
              : ports::Status::failure(spec.error());
}

ports::Status PlacementResolver::install_verified_placement_map(
    const format::PlacementMap& map,
    std::span<const format::Byte, 32> signer_public_key, Policy policy,
    std::uint64_t supported_features) {
  if ((map.required_format_features & ~supported_features) != 0) {
    return ports::Status::failure(ports::PortErrc::unsupported_feature,
                                  "unsupported placement map feature bits");
  }
  if (!format::verify_placement_map_signature(map, signer_public_key)) {
    return ports::Status::failure(ports::PortErrc::unauthenticated,
                                  "placement map signature verification failed");
  }
  if (const auto gen = active_generation(); gen != 0 && map.placement_epoch <= gen) {
    return ports::Status::failure(ports::PortErrc::stale_epoch,
                                  "non-increasing placement_epoch", gen);
  }
  const auto identity = format::placement_map_signing_digest(map);
  if (!identity) {
    return ports::Status::failure(ports::PortErrc::invalid_argument, "invalid map digest");
  }
  CompileRequest req;
  req.policy = policy;
  std::vector<std::pair<std::string, ports::Digest256>> domain_by_node;
  for (const auto& entry : map.entries) {
    if (entry.state != format::PlacementState::eligible) continue;
    auto node_id = uuid_hex(entry.node_uuid);
    auto dev_id = uuid_hex(entry.device_uuid);
    auto dom = domain_digest(kFailureDomainPrefix, entry.failure_domain_uuid);
    if (req.nodes.empty() || req.nodes.back().id != node_id) {
      req.nodes.push_back({node_id, {}});
      domain_by_node.emplace_back(std::move(node_id), dom);
    }
    req.nodes.back().devices.push_back({std::move(dev_id), entry.capacity_bytes});
  }
  const auto compiled = compile(req);
  if (!compiled) {
    const auto code = (compiled.error == PlanErrc::too_few_nodes ||
                       compiled.error == PlanErrc::policy_unavailable)
                          ? ports::PortErrc::insufficient_shards
                          : ports::PortErrc::invalid_argument;
    return ports::Status::failure(code, to_string(compiled.error));
  }
  auto spec = to_table_spec(compiled.table, map.placement_epoch,
                            identity.value(), map.required_format_features);
  if (!spec) return ports::Status::failure(spec.error());
  auto out_spec = std::move(spec).value();
  std::sort(domain_by_node.begin(), domain_by_node.end(),
            [](const auto& a, const auto& b) { return a.first < b.first; });
  for (auto& row : out_spec.rows) {
    for (auto& target : row.targets) {
      const auto it = std::lower_bound(
          domain_by_node.begin(), domain_by_node.end(), target.node_identity,
          [](const auto& item, std::string_view key) { return item.first < key; });
      if (it != domain_by_node.end() && it->first == target.node_identity) {
        target.domain_path_digest = it->second;
      }
    }
  }
  return install_table(std::move(out_spec));
}

std::uint64_t PlacementResolver::active_generation() const noexcept {
  std::shared_lock lock(mutex_);
  return active_ ? active_->spec.map_generation : 0;
}

}  // namespace harnessfs::placement
