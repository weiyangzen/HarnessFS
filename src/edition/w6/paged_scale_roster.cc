#include <harnessfs/edition/w6/paged_scale_roster.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/types.hpp>

#include <algorithm>
#include <functional>
#include <limits>
#include <new>
#include <string_view>

namespace harnessfs::edition::w6 {
namespace {

inline constexpr std::string_view kFederationDirV22Domain =
    format::w6::domain_tag("HFS-FED-DIR-ROOT-v2.2");

template <class Arr>
bool is_zero_bytes(const Arr& bytes) noexcept {
  return std::all_of(bytes.begin(), bytes.end(), [](Byte b) { return b == 0U; });
}

void append_u8(Bytes& out, std::uint8_t v) { out.push_back(v); }
void append_le32(Bytes& out, std::uint32_t v) {
  for (unsigned shift = 0; shift < 32U; shift += 8U) out.push_back(static_cast<Byte>((v >> shift) & 0xFFU));
}
void append_le64(Bytes& out, std::uint64_t v) {
  for (unsigned shift = 0; shift < 64U; shift += 8U) out.push_back(static_cast<Byte>((v >> shift) & 0xFFU));
}
template <std::size_t N>
void append_fixed(Bytes& out, const std::array<Byte, N>& arr) {
  out.insert(out.end(), arr.begin(), arr.end());
}

RosterDeviceEntryV22 synthesize_sparse_device(
    const Uuid& cluster_uuid, const CellUuid& cell_uuid, std::uint64_t roster_epoch,
    std::uint64_t storage_nodes, std::uint64_t device_id) noexcept {
  RosterDeviceEntryV22 entry{};
  entry.cell_scoped_device_id = device_id;
  entry.cell_scoped_node_id = storage_nodes > 0 ? (device_id % storage_nodes) + 1ULL : 1ULL;
  entry.key_epoch = roster_epoch;
  entry.capacity_bytes = 4ULL * 1024ULL * 1024ULL * 1024ULL * 1024ULL;
  entry.free_bytes = 3ULL * 1024ULL * 1024ULL * 1024ULL * 1024ULL;

  platform::crypto::Blake3Hasher h;
  h.update("HFS-SYNTH-ROSTER-DEV-v2.2");
  h.update(cluster_uuid);
  h.update(cell_uuid);
  h.update_le64(device_id);
  const Digest256 dig = h.finalize();
  std::copy_n(dig.begin(), 16U, entry.device_uuid.begin());
  std::copy_n(dig.begin() + 16U, 16U, entry.device_incarnation.begin());
  entry.domain_path_digest = dig;
  return entry;
}

Bytes encode_device_leaf_page(std::uint64_t chunk_index, std::uint64_t total_scoped_devices,
                              std::span<const RosterDeviceEntryV22> chunk) {
  Bytes buf;
  buf.reserve(32U + chunk.size() * 113U);
  append_u8(buf, static_cast<std::uint8_t>(RosterPageKind::device_page));
  append_le64(buf, chunk_index);
  append_le64(buf, total_scoped_devices);
  append_le32(buf, static_cast<std::uint32_t>(chunk.size()));
  for (const auto& dev : chunk) {
    append_le64(buf, dev.cell_scoped_device_id);
    append_le64(buf, dev.cell_scoped_node_id);
    append_fixed(buf, dev.device_uuid);
    append_fixed(buf, dev.device_incarnation);
    append_le64(buf, dev.key_epoch);
    append_fixed(buf, dev.domain_path_digest);
    append_le64(buf, dev.scoped_object_count);
    append_le64(buf, dev.capacity_bytes);
    append_le64(buf, dev.free_bytes);
    append_u8(buf, dev.fenced ? 1U : 0U);
  }
  return buf;
}

Bytes encode_internal_roster_page(RosterPageKind kind, std::uint64_t primary_count,
                                  std::uint64_t secondary_count, std::span<const Digest256> children) {
  Bytes buf;
  buf.reserve(24U + children.size() * 32U);
  append_u8(buf, static_cast<std::uint8_t>(kind));
  append_le64(buf, primary_count);
  append_le64(buf, secondary_count);
  append_le32(buf, static_cast<std::uint32_t>(children.size()));
  for (const auto& child : children) append_fixed(buf, child);
  return buf;
}

AuthenticatedRosterDeltaV22 make_roster_delta(const PagedScaleRosterV22& prev,
                                              const PagedScaleRosterV22& next) noexcept {
  return AuthenticatedRosterDeltaV22{
      .cell_uuid = prev.cell_uuid(),
      .old_roster_epoch = prev.roster_epoch(),
      .new_roster_epoch = next.roster_epoch(),
      .old_storage_nodes = prev.storage_nodes(),
      .new_storage_nodes = next.storage_nodes(),
      .old_scoped_devices = prev.scoped_devices(),
      .new_scoped_devices = next.scoped_devices(),
      .old_scoped_objects = prev.scoped_objects(),
      .new_scoped_objects = next.scoped_objects(),
      .old_membership_root = prev.membership_root(),
      .new_membership_root = next.membership_root()};
}

}  // namespace

Result<CheckedU128> CheckedU128::add(CheckedU128 a, CheckedU128 b) noexcept {
  const std::uint64_t lo = a.lo + b.lo;
  const std::uint64_t carry = (lo < a.lo) ? 1ULL : 0ULL;
  if (a.hi > std::numeric_limits<std::uint64_t>::max() - b.hi)
    return Result<CheckedU128>::failure(PortErrc::invalid_argument, "128-bit unsigned addition overflow");
  const std::uint64_t hi_sum = a.hi + b.hi;
  if (hi_sum > std::numeric_limits<std::uint64_t>::max() - carry)
    return Result<CheckedU128>::failure(PortErrc::invalid_argument, "128-bit unsigned carry overflow");
  return Result<CheckedU128>::success(CheckedU128{lo, hi_sum + carry});
}

Result<std::uint64_t> CheckedU128::to_u64() const noexcept {
  if (hi != 0ULL)
    return Result<std::uint64_t>::failure(PortErrc::invalid_argument, "128-bit aggregate exceeds uint64_t range");
  return Result<std::uint64_t>::success(lo);
}

Result<std::uint64_t> checked_add_u64(std::uint64_t a, std::uint64_t b) noexcept {
  if (a > std::numeric_limits<std::uint64_t>::max() - b)
    return Result<std::uint64_t>::failure(PortErrc::invalid_argument, "uint64_t addition overflow");
  return Result<std::uint64_t>::success(a + b);
}

Result<std::uint64_t> checked_sub_u64(std::uint64_t a, std::uint64_t b) noexcept {
  if (a < b) return Result<std::uint64_t>::failure(PortErrc::invalid_argument, "uint64_t subtraction underflow");
  return Result<std::uint64_t>::success(a - b);
}

Result<std::uint64_t> checked_mul_u64(std::uint64_t a, std::uint64_t b) noexcept {
  return CheckedU128::mul64(a, b).to_u64();
}

Result<std::uint64_t> checked_aggregate_sum_u64(std::span<const std::uint64_t> terms) noexcept {
  std::uint64_t acc = 0ULL;
  for (const std::uint64_t term : terms) {
    auto next = checked_add_u64(acc, term);
    if (!next) return next;
    acc = next.value();
  }
  return Result<std::uint64_t>::success(acc);
}

Result<std::uint64_t> checked_federated_scale_u64(std::uint64_t federated_cells_m,
                                                  std::uint64_t nodes_per_cell) noexcept {
  if (federated_cells_m == 0ULL || nodes_per_cell == 0ULL)
    return Result<std::uint64_t>::failure(PortErrc::invalid_argument, "zero cell or per-cell node count");
  return checked_mul_u64(federated_cells_m, nodes_per_cell);
}

Result<AggregateClusterScaleV22> compute_aggregate_cluster_scale(
    const Uuid& cluster_uuid, std::uint64_t directory_epoch,
    std::span<const ScopedCellScaleSummaryV22> cells) {
  if (is_zero_bytes(cluster_uuid) || directory_epoch == 0ULL || cells.empty())
    return Result<AggregateClusterScaleV22>::failure(PortErrc::invalid_argument, "invalid cluster directory args");

  AggregateClusterScaleV22 out{};
  out.federated_cells = static_cast<std::uint64_t>(cells.size());

  platform::crypto::Blake3Hasher dir_hasher;
  dir_hasher.update(kFederationDirV22Domain);
  dir_hasher.update(cluster_uuid);
  dir_hasher.update_le64(directory_epoch);
  dir_hasher.update_le64(out.federated_cells);

  for (std::size_t i = 0; i != cells.size(); ++i) {
    const auto& c = cells[i];
    if (is_zero_bytes(c.cell_uuid) || c.roster_epoch == 0ULL || c.storage_nodes == 0ULL ||
        c.scoped_devices == 0ULL || is_zero_bytes(c.cell_membership_root))
      return Result<AggregateClusterScaleV22>::failure(PortErrc::invalid_argument, "invalid cell summary");
    for (std::size_t j = 0; j != i; ++j)
      if (cells[j].cell_uuid == c.cell_uuid)
        return Result<AggregateClusterScaleV22>::failure(PortErrc::conflict, "duplicate cell_uuid");

    auto nodes_sum = checked_add_u64(out.total_storage_nodes, c.storage_nodes);
    if (!nodes_sum) return Result<AggregateClusterScaleV22>::failure(nodes_sum.error());
    out.total_storage_nodes = nodes_sum.value();

    auto dev_sum = checked_add_u64(out.total_devices, c.scoped_devices);
    if (!dev_sum) return Result<AggregateClusterScaleV22>::failure(dev_sum.error());
    out.total_devices = dev_sum.value();

    auto obj_u128 = CheckedU128::add(out.total_objects_u128, CheckedU128::from_u64(c.scoped_objects));
    if (!obj_u128) return Result<AggregateClusterScaleV22>::failure(obj_u128.error());
    out.total_objects_u128 = obj_u128.value();
    auto obj_u64 = out.total_objects_u128.to_u64();
    if (!obj_u64) return Result<AggregateClusterScaleV22>::failure(obj_u64.error());
    out.total_objects = obj_u64.value();

    dir_hasher.update(c.cell_uuid);
    dir_hasher.update_le64(c.roster_epoch);
    dir_hasher.update_le64(c.storage_nodes);
    dir_hasher.update_le64(c.scoped_devices);
    dir_hasher.update_le64(c.scoped_objects);
    dir_hasher.update(c.cell_membership_root);
  }
  out.federation_directory_root = dir_hasher.finalize();
  return Result<AggregateClusterScaleV22>::success(out);
}

std::size_t PagedScaleRosterV22::DigestHash::operator()(const Digest256& d) const noexcept {
  return std::hash<std::string_view>{}(std::string_view(reinterpret_cast<const char*>(d.data()), d.size()));
}

Result<PagedScaleRosterV22> PagedScaleRosterV22::create(
    const Config& config, std::span<const RosterDeviceEntryV22> explicit_devices) {
  try {
    if (is_zero_bytes(config.cluster_uuid) || is_zero_bytes(config.cell_uuid) ||
        config.federated_cell_count == 0ULL || config.roster_epoch == 0ULL)
      return Result<PagedScaleRosterV22>::failure(PortErrc::invalid_argument, "invalid roster config");

    PagedScaleRosterV22 roster;
    roster.cluster_uuid_ = config.cluster_uuid;
    roster.cell_uuid_ = config.cell_uuid;
    roster.federated_cell_count_ = config.federated_cell_count;
    roster.roster_epoch_ = config.roster_epoch;

    std::uint64_t explicit_obj_sum = 0ULL;
    std::uint64_t max_device_span = config.baseline_scoped_devices;
    std::uint64_t max_node_id = config.baseline_storage_nodes;

    for (const auto& dev : explicit_devices) {
      if (dev.cell_scoped_node_id == 0ULL || is_zero_bytes(dev.device_uuid) ||
          is_zero_bytes(dev.device_incarnation) || dev.key_epoch == 0ULL ||
          is_zero_bytes(dev.domain_path_digest) || dev.free_bytes > dev.capacity_bytes)
        return Result<PagedScaleRosterV22>::failure(PortErrc::invalid_argument, "invalid explicit device");

      auto needed_devices = checked_add_u64(dev.cell_scoped_device_id, 1ULL);
      if (!needed_devices)
        return Result<PagedScaleRosterV22>::failure(PortErrc::invalid_argument, "device_id UINT64_MAX overflow");
      if (config.baseline_scoped_devices != 0ULL && dev.cell_scoped_device_id >= config.baseline_scoped_devices)
        return Result<PagedScaleRosterV22>::failure(PortErrc::invalid_argument, "device_id >= baseline_scoped_devices");

      max_device_span = std::max(max_device_span, needed_devices.value());
      max_node_id = std::max(max_node_id, dev.cell_scoped_node_id);

      auto obj_sum = checked_add_u64(explicit_obj_sum, dev.scoped_object_count);
      if (!obj_sum) return Result<PagedScaleRosterV22>::failure(obj_sum.error());
      explicit_obj_sum = obj_sum.value();

      if (!roster.explicit_devices_.emplace(dev.cell_scoped_device_id, dev).second)
        return Result<PagedScaleRosterV22>::failure(PortErrc::conflict, "duplicate cell_scoped_device_id");
    }

    roster.storage_nodes_ = max_node_id;
    roster.scoped_devices_ = max_device_span;
    if (roster.storage_nodes_ == 0ULL || roster.scoped_devices_ == 0ULL)
      return Result<PagedScaleRosterV22>::failure(PortErrc::invalid_argument, "zero storage nodes or devices");
    if (config.baseline_scoped_objects != 0ULL && explicit_obj_sum > config.baseline_scoped_objects)
      return Result<PagedScaleRosterV22>::failure(PortErrc::invalid_argument, "objects exceed baseline");
    roster.scoped_objects_ = std::max(config.baseline_scoped_objects, explicit_obj_sum);

    if (const auto st = roster.rebuild_authenticated_pages(); !st.ok())
      return Result<PagedScaleRosterV22>::failure(st.error());
    return Result<PagedScaleRosterV22>::success(std::move(roster));
  } catch (const std::bad_alloc&) {
    return Result<PagedScaleRosterV22>::failure(PortErrc::overloaded, "roster allocation failed");
  }
}

Status PagedScaleRosterV22::rebuild_authenticated_pages() {
  pages_by_digest_.clear();
  max_page_bytes_ = 0U;

  auto store_page = [&](Bytes page) -> Result<Digest256> {
    if (page.empty() || page.size() > kRosterPageMaxBytes)
      return Result<Digest256>::failure(PortErrc::invalid_argument, "roster page exceeded 64 KiB cap");
    max_page_bytes_ = std::max(max_page_bytes_, page.size());
    const Digest256 dig = format::w6::compute_hfs_roster_page_digest(page);
    pages_by_digest_[dig] = std::move(page);
    return Result<Digest256>::success(dig);
  };

  std::vector<Digest256> leaf_page_digests;
  std::vector<RosterDeviceEntryV22> chunk;
  chunk.reserve(kRosterPageMaxFanout);
  std::uint64_t chunk_index = 0ULL;

  for (const auto& [id, dev] : explicit_devices_) {
    (void)id;
    chunk.push_back(dev);
    if (chunk.size() == kRosterPageMaxFanout) {
      auto leaf_res = store_page(encode_device_leaf_page(chunk_index++, scoped_devices_, chunk));
      if (!leaf_res) return Status::failure(leaf_res.error());
      leaf_page_digests.push_back(leaf_res.value());
      chunk.clear();
    }
  }
  if (chunk.empty() && leaf_page_digests.empty()) {
    auto leaf_res = store_page(encode_device_leaf_page(0ULL, scoped_devices_, {}));
    if (!leaf_res) return Status::failure(leaf_res.error());
    leaf_page_digests.push_back(leaf_res.value());
  } else if (!chunk.empty()) {
    auto leaf_res = store_page(encode_device_leaf_page(chunk_index, scoped_devices_, chunk));
    if (!leaf_res) return Status::failure(leaf_res.error());
    leaf_page_digests.push_back(leaf_res.value());
  }
  device_page_digest_ = leaf_page_digests.front();

  std::vector<Digest256> current_level = std::move(leaf_page_digests);
  do {
    std::vector<Digest256> next_level;
    for (std::size_t off = 0; off < current_level.size(); off += kRosterPageMaxFanout) {
      const std::size_t count = std::min(kRosterPageMaxFanout, current_level.size() - off);
      auto node_res = store_page(encode_internal_roster_page(
          RosterPageKind::node_page, storage_nodes_, scoped_devices_,
          std::span<const Digest256>(current_level.data() + off, count)));
      if (!node_res) return Status::failure(node_res.error());
      next_level.push_back(node_res.value());
    }
    current_level = std::move(next_level);
  } while (current_level.size() > 1U);
  node_page_digest_ = current_level.front();

  const std::array<Digest256, 1> domain_children{node_page_digest_};
  auto domain_res = store_page(encode_internal_roster_page(
      RosterPageKind::domain_page, storage_nodes_, scoped_objects_, domain_children));
  if (!domain_res) return Status::failure(domain_res.error());
  domain_page_digest_ = domain_res.value();

  const std::array<Digest256, 1> root_children{domain_page_digest_};
  auto root_res = store_page(encode_internal_roster_page(
      RosterPageKind::cell_roster_root, federated_cell_count_, roster_epoch_, root_children));
  if (!root_res) return Status::failure(root_res.error());
  root_page_digest_ = root_res.value();

  membership_root_ = format::w6::compute_hfs_membership_root(cell_uuid_, roster_epoch_, root_page_digest_);
  return Status::success();
}

Result<std::pair<RosterDeviceEntryV22, RosterLookupTelemetry>>
PagedScaleRosterV22::lookup_device(std::uint64_t cell_scoped_device_id,
                                   bool allow_warm_digest_cache) const {
  using Out = std::pair<RosterDeviceEntryV22, RosterLookupTelemetry>;
  if (cell_scoped_device_id >= scoped_devices_)
    return Result<Out>::failure(PortErrc::not_found, "cell_scoped_device_id out of roster range");

  for (const auto& expected_dig : {root_page_digest_, domain_page_digest_, node_page_digest_, device_page_digest_}) {
    const auto it = pages_by_digest_.find(expected_dig);
    if (it == pages_by_digest_.end())
      return Result<Out>::failure(PortErrc::corrupt_data, "missing authenticated roster page");
    if (!platform::crypto::constant_time_equal(expected_dig, format::w6::compute_hfs_roster_page_digest(it->second)))
      return Result<Out>::failure(PortErrc::checksum_mismatch, "roster page digest mismatch");
  }
  const Digest256 expected_root =
      format::w6::compute_hfs_membership_root(cell_uuid_, roster_epoch_, root_page_digest_);
  if (!platform::crypto::constant_time_equal(expected_root, membership_root_))
    return Result<Out>::failure(PortErrc::checksum_mismatch, "membership_root verification failed");

  const std::uint8_t cold_hops = platform::ports::w6::compute_cold_roster_page_hops(federated_cell_count_);
  const RosterLookupTelemetry telemetry{
      .cold_uncached_page_hops = cold_hops,
      .warm_cached_page_hops = allow_warm_digest_cache ? static_cast<std::uint8_t>(2U) : cold_hops,
      .federated_cell_count = federated_cell_count_,
      .cell_scoped_device_count = scoped_devices_,
      .membership_root = membership_root_};

  if (const auto it = explicit_devices_.find(cell_scoped_device_id); it != explicit_devices_.end())
    return Result<Out>::success(std::make_pair(it->second, telemetry));
  return Result<Out>::success(std::make_pair(
      synthesize_sparse_device(cluster_uuid_, cell_uuid_, roster_epoch_, storage_nodes_, cell_scoped_device_id),
      telemetry));
}

Result<std::pair<PagedScaleRosterV22, AuthenticatedRosterDeltaV22>>
PagedScaleRosterV22::apply_one_for_one_replacement(
    std::uint64_t replaced_device_id, const RosterDeviceEntryV22& replacement_device,
    std::uint64_t next_roster_epoch) const {
  using Out = std::pair<PagedScaleRosterV22, AuthenticatedRosterDeltaV22>;
  try {
    if (next_roster_epoch <= roster_epoch_ || replaced_device_id >= scoped_devices_ ||
        replacement_device.cell_scoped_device_id != replaced_device_id || replacement_device.fenced)
      return Result<Out>::failure(PortErrc::invalid_argument, "invalid 1-for-1 replacement args");

    RosterDeviceEntryV22 prior =
        synthesize_sparse_device(cluster_uuid_, cell_uuid_, roster_epoch_, storage_nodes_, replaced_device_id);
    if (const auto it = explicit_devices_.find(replaced_device_id); it != explicit_devices_.end()) {
      if (!it->second.fenced)
        return Result<Out>::failure(PortErrc::permission_denied, "replaced explicit device must be fenced");
      prior = it->second;
    }
    if (prior.device_incarnation == replacement_device.device_incarnation)
      return Result<Out>::failure(PortErrc::conflict, "replacement device requires fresh device_incarnation");

    std::uint64_t next_objects = scoped_objects_;
    if (replacement_device.scoped_object_count >= prior.scoped_object_count) {
      auto added = checked_add_u64(next_objects, replacement_device.scoped_object_count - prior.scoped_object_count);
      if (!added) return Result<Out>::failure(added.error());
      next_objects = added.value();
    } else {
      auto sub = checked_sub_u64(next_objects, prior.scoped_object_count - replacement_device.scoped_object_count);
      if (!sub) return Result<Out>::failure(sub.error());
      next_objects = sub.value();
    }

    std::vector<RosterDeviceEntryV22> updated;
    updated.reserve(explicit_devices_.size() + 1U);
    bool replaced_found = false;
    for (const auto& [id, dev] : explicit_devices_) {
      updated.push_back(id == replaced_device_id ? (replaced_found = true, replacement_device) : dev);
    }
    if (!replaced_found) updated.push_back(replacement_device);

    auto next_roster = create(
        {cluster_uuid_, cell_uuid_, federated_cell_count_, next_roster_epoch, storage_nodes_, scoped_devices_,
         next_objects},
        updated);
    if (!next_roster) return Result<Out>::failure(next_roster.error());
    const auto delta = make_roster_delta(*this, next_roster.value());
    return Result<Out>::success(std::make_pair(std::move(next_roster.value()), delta));
  } catch (const std::bad_alloc&) {
    return Result<Out>::failure(PortErrc::overloaded, "replacement allocation failed");
  }
}

Result<std::pair<PagedScaleRosterV22, AuthenticatedRosterDeltaV22>>
PagedScaleRosterV22::apply_device_addition(
    const RosterDeviceEntryV22& added_device, std::uint64_t added_storage_nodes,
    std::uint64_t next_roster_epoch) const {
  using Out = std::pair<PagedScaleRosterV22, AuthenticatedRosterDeltaV22>;
  try {
    if (next_roster_epoch <= roster_epoch_ || added_device.cell_scoped_device_id < scoped_devices_)
      return Result<Out>::failure(PortErrc::invalid_argument, "addition requires advancing epoch and new id");

    auto next_nodes = checked_add_u64(storage_nodes_, added_storage_nodes);
    if (!next_nodes) return Result<Out>::failure(next_nodes.error());
    auto next_devs = checked_add_u64(added_device.cell_scoped_device_id, 1ULL);
    if (!next_devs) return Result<Out>::failure(next_devs.error());
    auto next_objs = checked_add_u64(scoped_objects_, added_device.scoped_object_count);
    if (!next_objs) return Result<Out>::failure(next_objs.error());

    std::vector<RosterDeviceEntryV22> updated;
    updated.reserve(explicit_devices_.size() + 1U);
    for (const auto& [id, dev] : explicit_devices_) {
      (void)id;
      updated.push_back(dev);
    }
    updated.push_back(added_device);

    auto next_roster = create(
        {cluster_uuid_, cell_uuid_, federated_cell_count_, next_roster_epoch,
         std::max(next_nodes.value(), added_device.cell_scoped_node_id), next_devs.value(), next_objs.value()},
        updated);
    if (!next_roster) return Result<Out>::failure(next_roster.error());
    const auto delta = make_roster_delta(*this, next_roster.value());
    return Result<Out>::success(std::make_pair(std::move(next_roster.value()), delta));
  } catch (const std::bad_alloc&) {
    return Result<Out>::failure(PortErrc::overloaded, "addition allocation failed");
  }
}

Result<std::pair<PagedScaleRosterV22, AuthenticatedRosterDeltaV22>>
PagedScaleRosterV22::apply_device_removal(
    std::uint64_t removed_device_id, std::uint64_t removed_storage_nodes,
    std::uint64_t next_roster_epoch) const {
  using Out = std::pair<PagedScaleRosterV22, AuthenticatedRosterDeltaV22>;
  try {
    if (next_roster_epoch <= roster_epoch_ || scoped_devices_ <= 1ULL || removed_device_id != scoped_devices_ - 1ULL)
      return Result<Out>::failure(PortErrc::invalid_argument, "shrink requires tail removal and advancing epoch");

    auto next_nodes = checked_sub_u64(storage_nodes_, removed_storage_nodes);
    if (!next_nodes || next_nodes.value() == 0ULL)
      return Result<Out>::failure(PortErrc::invalid_argument, "cannot shrink storage nodes to zero");

    std::uint64_t removed_objs = 0ULL;
    std::vector<RosterDeviceEntryV22> updated;
    for (const auto& [id, dev] : explicit_devices_) {
      if (id == removed_device_id) {
        removed_objs = dev.scoped_object_count;
      } else {
        if (dev.cell_scoped_node_id > next_nodes.value())
          return Result<Out>::failure(PortErrc::invalid_argument, "remaining device references shrunk node_id");
        updated.push_back(dev);
      }
    }
    auto next_objs = checked_sub_u64(scoped_objects_, removed_objs);
    if (!next_objs) return Result<Out>::failure(next_objs.error());

    auto next_roster = create(
        {cluster_uuid_, cell_uuid_, federated_cell_count_, next_roster_epoch, next_nodes.value(),
         scoped_devices_ - 1ULL, next_objs.value()},
        updated);
    if (!next_roster) return Result<Out>::failure(next_roster.error());
    const auto delta = make_roster_delta(*this, next_roster.value());
    return Result<Out>::success(std::make_pair(std::move(next_roster.value()), delta));
  } catch (const std::bad_alloc&) {
    return Result<Out>::failure(PortErrc::overloaded, "removal allocation failed");
  }
}

ScopedCellScaleSummaryV22 PagedScaleRosterV22::cell_summary() const noexcept {
  return {cell_uuid_, roster_epoch_, storage_nodes_, scoped_devices_, scoped_objects_, membership_root_};
}

Status verify_roster_transition_roots(const AuthenticatedRosterDeltaV22& delta,
                                      const Digest256& expected_old_root) noexcept {
  if (is_zero_bytes(delta.cell_uuid) || is_zero_bytes(delta.old_membership_root) ||
      is_zero_bytes(delta.new_membership_root) || is_zero_bytes(expected_old_root) ||
      delta.old_roster_epoch == 0ULL || delta.new_roster_epoch <= delta.old_roster_epoch)
    return Status::failure(PortErrc::invalid_argument, "invalid roster transition epochs or zero roots");
  if (!platform::crypto::constant_time_equal(delta.old_membership_root, expected_old_root))
    return Status::failure(PortErrc::stale_epoch, "old_membership_root mismatches committed baseline");
  if (platform::crypto::constant_time_equal(delta.old_membership_root, delta.new_membership_root))
    return Status::failure(PortErrc::conflict, "advancing roster epoch produced identical root");
  return Status::success();
}

}  // namespace harnessfs::edition::w6
