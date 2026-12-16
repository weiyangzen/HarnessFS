#include <harnessfs/raid/federation/paged_hierarchical_roster.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/raid/geometry/checked_math.hpp>

#include <algorithm>
#include <array>
#include <string>
#include <utility>

namespace harnessfs::raid::federation {

namespace {

using platform::ports::PortErrc;
using platform::ports::Result;
using platform::ports::w6::ProductShardPlacementTargetV22;
using platform::ports::w6::RosterLookupTelemetry;
using platform::ports::w6::kMaxRosterPageBytes;
using platform::ports::w6::kMaxRosterPageFanout;

constexpr std::array<Byte, 4> kRosterPageMagic{'H', 'F', 'R', 'P'};

std::uint8_t compute_directory_depth(std::uint64_t cell_count_m) noexcept {
  const std::uint8_t cold =
      platform::ports::w6::compute_cold_roster_page_hops(cell_count_m);
  return static_cast<std::uint8_t>(cold - 4U);
}

Uuid derive_deterministic_uuid(std::uint64_t a, std::uint64_t b,
                               Byte tag) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update("HFS-ROSTER-UUID-v2.2");
  h.update_le64(a);
  h.update_le64(b);
  const std::array<Byte, 1> tb{tag};
  h.update(tb);
  const Digest256 d = h.finalize();
  Uuid u{};
  std::copy_n(d.begin(), u.size(), u.begin());
  return u;
}

Digest256 derive_domain_digest(std::uint16_t dom_slot,
                               std::uint64_t node_id) noexcept {
  const std::string dom = "dom-" + std::to_string(dom_slot);
  const std::string nd = std::to_string(node_id);
  const std::array<std::pair<std::string_view, std::string_view>, 2> kvs{
      {{"domain", dom}, {"node", nd}}};
  return format::w6::compute_hfs_domain_path_digest(kvs);
}

struct NodePageRecord {
  std::uint64_t cell_scoped_device_id{0ULL};
  ProductShardPlacementTargetV22 target{};
};

Bytes encode_node_page(std::uint64_t node_id,
                       std::span<const NodePageRecord> records) {
  format::Writer w(32U + records.size() * 144U);
  w.fixed(kRosterPageMagic);
  w.u8(static_cast<Byte>(RosterPageKind::node_page));
  w.u8(2U);
  w.u16(static_cast<std::uint16_t>(records.size()));
  w.u64(node_id);
  for (const auto& r : records) {
    w.u64(r.cell_scoped_device_id);
    w.u32(r.target.flat_index);
    for (const auto c : r.target.axis_coordinates) w.u16(c);
    w.u64(r.target.node_id);
    w.fixed(r.target.device_uuid);
    w.fixed(r.target.device_incarnation);
    w.u64(r.target.key_epoch);
    w.fixed(r.target.domain_path_digest);
    w.u64(r.target.capacity_bytes);
    w.u64(r.target.free_bytes);
  }
  return std::move(w).take();
}

Result<std::pair<std::uint64_t, std::vector<NodePageRecord>>> decode_node_page(
    std::span<const Byte> page) {
  using Out = std::pair<std::uint64_t, std::vector<NodePageRecord>>;
  format::detail::Reader rd(page);
  std::array<Byte, 4> magic{};
  Byte kind{}, ver{};
  std::uint16_t count{};
  std::uint64_t node_id{};
  if (!rd.fixed(magic) || magic != kRosterPageMagic || !rd.u8(kind) ||
      kind != static_cast<Byte>(RosterPageKind::node_page) || !rd.u8(ver) ||
      ver != 2U || !rd.u16(count) || count == 0U ||
      count > kMaxRosterPageFanout || !rd.u64(node_id)) {
    return Result<Out>::failure(PortErrc::corrupt_data, "corrupt NodePage");
  }
  std::vector<NodePageRecord> out(count);
  for (std::uint16_t i = 0U; i != count; ++i) {
    auto& r = out[i];
    if (!rd.u64(r.cell_scoped_device_id) || !rd.u32(r.target.flat_index)) {
      return Result<Out>::failure(PortErrc::corrupt_data,
                                  "truncated NodePage record");
    }
    for (auto& c : r.target.axis_coordinates) {
      if (!rd.u16(c)) {
        return Result<Out>::failure(PortErrc::corrupt_data,
                                    "truncated NodePage coord");
      }
    }
    if (!rd.u64(r.target.node_id) || !rd.fixed(r.target.device_uuid) ||
        !rd.fixed(r.target.device_incarnation) || !rd.u64(r.target.key_epoch) ||
        !rd.fixed(r.target.domain_path_digest) ||
        !rd.u64(r.target.capacity_bytes) || !rd.u64(r.target.free_bytes)) {
      return Result<Out>::failure(PortErrc::corrupt_data,
                                  "truncated NodePage fields");
    }
  }
  if (rd.remaining() != 0U) {
    return Result<Out>::failure(PortErrc::corrupt_data,
                                "trailing bytes in NodePage");
  }
  return Result<Out>::success({node_id, std::move(out)});
}

Bytes encode_domain_page(std::uint16_t domain_slot,
                         std::span<const Digest256> node_page_digests) {
  format::Writer w(16U + node_page_digests.size() * 32U);
  w.fixed(kRosterPageMagic);
  w.u8(static_cast<Byte>(RosterPageKind::domain_page));
  w.u8(2U);
  w.u16(domain_slot);
  w.u16(static_cast<std::uint16_t>(node_page_digests.size()));
  for (const auto& d : node_page_digests) w.fixed(d);
  return std::move(w).take();
}

Result<std::vector<Digest256>> decode_domain_page(std::span<const Byte> page) {
  format::detail::Reader rd(page);
  std::array<Byte, 4> magic{};
  Byte kind{}, ver{};
  std::uint16_t dom_slot{}, count{};
  if (!rd.fixed(magic) || magic != kRosterPageMagic || !rd.u8(kind) ||
      kind != static_cast<Byte>(RosterPageKind::domain_page) || !rd.u8(ver) ||
      ver != 2U || !rd.u16(dom_slot) || !rd.u16(count) || count == 0U ||
      count > kMaxRosterPageFanout) {
    return Result<std::vector<Digest256>>::failure(PortErrc::corrupt_data,
                                                   "corrupt DomainPage");
  }
  std::vector<Digest256> out(count);
  for (std::uint16_t i = 0U; i != count; ++i) {
    if (!rd.fixed(out[i])) {
      return Result<std::vector<Digest256>>::failure(PortErrc::corrupt_data,
                                                     "truncated DomainPage");
    }
  }
  if (rd.remaining() != 0U) {
    return Result<std::vector<Digest256>>::failure(PortErrc::corrupt_data,
                                                   "trailing DomainPage bytes");
  }
  return Result<std::vector<Digest256>>::success(std::move(out));
}

struct DecodedCellRootPage {
  Uuid cell_uuid{};
  std::uint64_t cell_roster_epoch{0ULL};
  std::uint64_t cell_device_count{0ULL};
  std::uint16_t nodes_per_domain{0U};
  std::uint16_t devices_per_node{0U};
  std::uint64_t base_device_id{0ULL};
  std::vector<Digest256> domain_page_digests{};
  std::map<std::uint64_t, std::pair<std::uint16_t, std::uint16_t>>
      custom_slots{};
};

Bytes encode_cell_roster_root_page(const DecodedCellRootPage& c) {
  format::Writer w(80U + c.domain_page_digests.size() * 32U +
                   c.custom_slots.size() * 12U);
  w.fixed(kRosterPageMagic);
  w.u8(static_cast<Byte>(RosterPageKind::cell_roster_root));
  w.u8(2U);
  w.u16(static_cast<std::uint16_t>(c.domain_page_digests.size()));
  w.fixed(c.cell_uuid);
  w.u64(c.cell_roster_epoch);
  w.u64(c.cell_device_count);
  w.u16(c.nodes_per_domain);
  w.u16(c.devices_per_node);
  w.u64(c.base_device_id);
  for (const auto& d : c.domain_page_digests) w.fixed(d);
  w.u16(static_cast<std::uint16_t>(c.custom_slots.size()));
  for (const auto& [dev_id, slot_pair] : c.custom_slots) {
    w.u64(dev_id);
    w.u16(slot_pair.first);
    w.u16(slot_pair.second);
  }
  return std::move(w).take();
}

Result<DecodedCellRootPage> decode_cell_roster_root_page(
    std::span<const Byte> page) {
  format::detail::Reader rd(page);
  std::array<Byte, 4> magic{};
  Byte kind{}, ver{};
  std::uint16_t dom_count{}, custom_count{};
  DecodedCellRootPage out{};
  if (!rd.fixed(magic) || magic != kRosterPageMagic || !rd.u8(kind) ||
      kind != static_cast<Byte>(RosterPageKind::cell_roster_root) ||
      !rd.u8(ver) || ver != 2U || !rd.u16(dom_count) || dom_count == 0U ||
      dom_count > kMaxRosterPageFanout || !rd.fixed(out.cell_uuid) ||
      !rd.u64(out.cell_roster_epoch) || !rd.u64(out.cell_device_count) ||
      !rd.u16(out.nodes_per_domain) || !rd.u16(out.devices_per_node) ||
      !rd.u64(out.base_device_id)) {
    return Result<DecodedCellRootPage>::failure(PortErrc::corrupt_data,
                                                "corrupt CellRosterRootPage");
  }
  out.domain_page_digests.resize(dom_count);
  for (std::uint16_t i = 0U; i != dom_count; ++i) {
    if (!rd.fixed(out.domain_page_digests[i])) {
      return Result<DecodedCellRootPage>::failure(
          PortErrc::corrupt_data, "truncated CellRosterRootPage");
    }
  }
  if (!rd.u16(custom_count) || custom_count > kMaxRosterPageFanout) {
    return Result<DecodedCellRootPage>::failure(
        PortErrc::corrupt_data, "invalid CellRosterRootPage custom_count");
  }
  for (std::uint16_t i = 0U; i != custom_count; ++i) {
    std::uint64_t dev_id{};
    std::uint16_t ds{}, ns{};
    if (!rd.u64(dev_id) || !rd.u16(ds) || !rd.u16(ns)) {
      return Result<DecodedCellRootPage>::failure(
          PortErrc::corrupt_data, "truncated CellRosterRootPage custom entry");
    }
    out.custom_slots[dev_id] = {ds, ns};
  }
  if (rd.remaining() != 0U) {
    return Result<DecodedCellRootPage>::failure(
        PortErrc::corrupt_data, "trailing CellRosterRootPage bytes");
  }
  return Result<DecodedCellRootPage>::success(std::move(out));
}

Bytes encode_cell_directory_page(std::uint8_t level,
                                 std::span<const Digest256> child_digests) {
  format::Writer w(16U + child_digests.size() * 32U);
  w.fixed(kRosterPageMagic);
  w.u8(static_cast<Byte>(RosterPageKind::cell_directory));
  w.u8(level);
  w.u16(static_cast<std::uint16_t>(child_digests.size()));
  for (const auto& d : child_digests) w.fixed(d);
  return std::move(w).take();
}

Result<std::pair<std::uint8_t, std::vector<Digest256>>>
decode_cell_directory_page(std::span<const Byte> page) {
  using Out = std::pair<std::uint8_t, std::vector<Digest256>>;
  format::detail::Reader rd(page);
  std::array<Byte, 4> magic{};
  Byte kind{}, level{};
  std::uint16_t count{};
  if (!rd.fixed(magic) || magic != kRosterPageMagic || !rd.u8(kind) ||
      kind != static_cast<Byte>(RosterPageKind::cell_directory) ||
      !rd.u8(level) || !rd.u16(count) || count == 0U ||
      count > kMaxRosterPageFanout) {
    return Result<Out>::failure(PortErrc::corrupt_data,
                                "corrupt CellDirectoryPage");
  }
  std::vector<Digest256> out(count);
  for (std::uint16_t i = 0U; i != count; ++i) {
    if (!rd.fixed(out[i])) {
      return Result<Out>::failure(PortErrc::corrupt_data,
                                  "truncated CellDirectoryPage");
    }
  }
  if (rd.remaining() != 0U) {
    return Result<Out>::failure(PortErrc::corrupt_data,
                                "trailing CellDirectoryPage bytes");
  }
  return Result<Out>::success({level, std::move(out)});
}

struct DecodedFederationRootPage {
  Uuid cluster_uuid{};
  std::uint64_t federation_roster_epoch{0ULL};
  std::uint64_t federated_cell_count{0ULL};
  std::uint64_t total_device_count{0ULL};
  std::uint8_t directory_depth{0U};
  Digest256 top_child_page_digest{};
};

Bytes encode_federation_root_page(const DecodedFederationRootPage& f) {
  format::Writer w(80U);
  w.fixed(kRosterPageMagic);
  w.u8(static_cast<Byte>(RosterPageKind::federation_root));
  w.u8(f.directory_depth);
  w.u16(0U);
  w.fixed(f.cluster_uuid);
  w.u64(f.federation_roster_epoch);
  w.u64(f.federated_cell_count);
  w.u64(f.total_device_count);
  w.fixed(f.top_child_page_digest);
  return std::move(w).take();
}

Result<DecodedFederationRootPage> decode_federation_root_page(
    std::span<const Byte> page) {
  format::detail::Reader rd(page);
  std::array<Byte, 4> magic{};
  Byte kind{};
  std::uint16_t rsv{};
  DecodedFederationRootPage out{};
  if (!rd.fixed(magic) || magic != kRosterPageMagic || !rd.u8(kind) ||
      kind != static_cast<Byte>(RosterPageKind::federation_root) ||
      !rd.u8(out.directory_depth) || !rd.u16(rsv) || rsv != 0U ||
      !rd.fixed(out.cluster_uuid) || !rd.u64(out.federation_roster_epoch) ||
      !rd.u64(out.federated_cell_count) || !rd.u64(out.total_device_count) ||
      !rd.fixed(out.top_child_page_digest) || rd.remaining() != 0U) {
    return Result<DecodedFederationRootPage>::failure(
        PortErrc::corrupt_data, "corrupt FederationRootPage");
  }
  return Result<DecodedFederationRootPage>::success(out);
}

std::optional<std::pair<std::uint16_t, std::uint16_t>> resolve_device_slots(
    std::uint16_t domain_count, std::uint16_t nodes_per_domain,
    std::uint16_t devices_per_node, std::uint64_t base_device_id,
    const std::map<std::uint64_t, std::pair<std::uint16_t, std::uint16_t>>&
        custom_slots,
    std::uint64_t cell_scoped_device_id) {
  const auto cit = custom_slots.find(cell_scoped_device_id);
  if (cit != custom_slots.end()) return cit->second;

  const std::uint64_t per_dom =
      static_cast<std::uint64_t>(nodes_per_domain) * devices_per_node;
  const std::uint64_t regular_span = per_dom * domain_count;
  if (per_dom == 0ULL || cell_scoped_device_id < base_device_id ||
      (cell_scoped_device_id - base_device_id) >= regular_span) {
    return std::nullopt;
  }
  const std::uint64_t rel = cell_scoped_device_id - base_device_id;
  const auto dom_slot = static_cast<std::uint16_t>(rel / per_dom);
  const auto node_slot =
      static_cast<std::uint16_t>((rel % per_dom) / devices_per_node);
  return std::pair<std::uint16_t, std::uint16_t>{dom_slot, node_slot};
}

}  // namespace

Result<Digest256> CowPagedHierarchicalRosterV22::store_verified_page(
    Bytes page_bytes) {
  if (page_bytes.empty() || page_bytes.size() > kMaxRosterPageBytes) {
    return Result<Digest256>::failure(
        PortErrc::no_space, "roster binary page exceeds 64 KiB page cap");
  }
  const Digest256 dig = format::w6::compute_hfs_roster_page_digest(page_bytes);
  max_page_bytes_seen_ = std::max(max_page_bytes_seen_, page_bytes.size());
  page_store_.emplace(dig, std::move(page_bytes));
  return Result<Digest256>::success(dig);
}

Result<Bytes> CowPagedHierarchicalRosterV22::fetch_and_verify_page(
    const Digest256& page_digest) const {
  const auto it = page_store_.find(page_digest);
  if (it == page_store_.end()) {
    return Result<Bytes>::failure(PortErrc::not_found,
                                  "roster page digest not found in page store");
  }
  if (it->second.size() > kMaxRosterPageBytes ||
      format::w6::compute_hfs_roster_page_digest(it->second) != page_digest) {
    return Result<Bytes>::failure(
        PortErrc::checksum_mismatch,
        "roster page failed BLAKE3 integrity or 64 KiB cap check");
  }
  return Result<Bytes>::success(it->second);
}

Result<Digest256> CowPagedHierarchicalRosterV22::build_federated_roster(
    const Uuid& cluster_uuid, std::uint64_t federation_roster_epoch,
    std::span<const RosterCellTemplateSpec> cells,
    bool share_homogeneous_domain_pages) {
  if (format::detail::all_zero(cluster_uuid) ||
      federation_roster_epoch == 0ULL || cells.empty()) {
    return Result<Digest256>::failure(
        PortErrc::invalid_argument, "invalid federated roster build arguments");
  }

  std::lock_guard<std::mutex> lock(mu_);

  std::vector<Digest256> cell_root_digests;
  cell_root_digests.reserve(cells.size());
  std::uint64_t total_devices = 0ULL;

  // Optional template cache for homogeneous subtree sharing across 1M-device
  // multi-cell rosters (each cell still mints its own unique CellRosterRootPage!).
  using ShapeKey =
      std::tuple<std::uint16_t, std::uint16_t, std::uint16_t, std::uint64_t,
                 std::uint64_t>;
  std::map<ShapeKey, std::vector<Digest256>> shared_domains_by_shape;

  for (std::size_t ci = 0U; ci != cells.size(); ++ci) {
    const auto& spec = cells[ci];
    if (format::detail::all_zero(spec.cell_uuid) ||
        spec.cell_roster_epoch == 0ULL || spec.domain_count == 0U ||
        spec.domain_count > kMaxRosterPageFanout ||
        spec.nodes_per_domain == 0U ||
        spec.nodes_per_domain > kMaxRosterPageFanout ||
        spec.devices_per_node == 0U ||
        spec.devices_per_node > kMaxRosterPageFanout) {
      return Result<Digest256>::failure(
          PortErrc::invalid_argument,
          "cell spec violates non-zero or <= 256 fanout constraint");
    }

    const std::uint64_t cell_devs =
        static_cast<std::uint64_t>(spec.domain_count) * spec.nodes_per_domain *
        spec.devices_per_node;
    const auto next_tot = geometry::checked_add_u64(total_devices, cell_devs);
    if (!next_tot) {
      return Result<Digest256>::failure(PortErrc::invalid_argument,
                                        "total_devices u64 overflow");
    }
    total_devices = *next_tot;

    std::vector<Digest256> dom_digests;
    const ShapeKey skey{spec.domain_count, spec.nodes_per_domain,
                        spec.devices_per_node, spec.base_node_id,
                        spec.base_cell_scoped_device_id};
    const auto sit = shared_domains_by_shape.find(skey);
    if (share_homogeneous_domain_pages && sit != shared_domains_by_shape.end()) {
      dom_digests = sit->second;
    } else {
      dom_digests.resize(spec.domain_count);
      std::uint32_t flat_cursor = 0U;
      std::uint64_t dev_id_cursor = spec.base_cell_scoped_device_id;

      for (std::uint16_t d = 0U; d != spec.domain_count; ++d) {
        std::vector<Digest256> node_digests(spec.nodes_per_domain);
        for (std::uint16_t n = 0U; n != spec.nodes_per_domain; ++n) {
          const std::uint64_t node_id =
              spec.base_node_id +
              static_cast<std::uint64_t>(d) * spec.nodes_per_domain + n;
          const Digest256 dom_path = derive_domain_digest(d, node_id);

          std::vector<NodePageRecord> recs(spec.devices_per_node);
          for (std::uint16_t k = 0U; k != spec.devices_per_node; ++k) {
            NodePageRecord r{};
            r.cell_scoped_device_id = dev_id_cursor++;
            r.target.flat_index = flat_cursor++;
            r.target.axis_coordinates = {d, n, k, 0U, 0U, 0U};
            r.target.node_id = node_id;
            r.target.device_uuid = derive_deterministic_uuid(
                share_homogeneous_domain_pages ? 0ULL : ci,
                r.cell_scoped_device_id, 0x11U);
            r.target.device_incarnation = derive_deterministic_uuid(
                share_homogeneous_domain_pages ? 0ULL : ci,
                r.cell_scoped_device_id, 0x22U);
            r.target.key_epoch = 1ULL;
            r.target.domain_path_digest = dom_path;
            r.target.capacity_bytes = 8ULL << 40U;
            r.target.free_bytes = 6ULL << 40U;
            recs[k] = r;
          }
          const auto np_dig =
              store_verified_page(encode_node_page(node_id, recs));
          if (!np_dig) return np_dig;
          node_digests[n] = np_dig.value();
        }
        const auto dp_dig =
            store_verified_page(encode_domain_page(d, node_digests));
        if (!dp_dig) return dp_dig;
        dom_digests[d] = dp_dig.value();
      }
      if (share_homogeneous_domain_pages) {
        shared_domains_by_shape.emplace(skey, dom_digests);
      }
    }

    DecodedCellRootPage croot{};
    croot.cell_uuid = spec.cell_uuid;
    croot.cell_roster_epoch = spec.cell_roster_epoch;
    croot.cell_device_count = cell_devs;
    croot.nodes_per_domain = spec.nodes_per_domain;
    croot.devices_per_node = spec.devices_per_node;
    croot.base_device_id = spec.base_cell_scoped_device_id;
    croot.domain_page_digests = std::move(dom_digests);

    const auto cr_dig =
        store_verified_page(encode_cell_roster_root_page(croot));
    if (!cr_dig) return cr_dig;
    cell_root_digests.push_back(cr_dig.value());
  }

  // Build bottom-up fanout-256 CellDirectory tree of exact depth ceil(log_256(max(1, M))).
  const std::uint8_t depth = compute_directory_depth(cells.size());
  std::vector<Digest256> cur_level = std::move(cell_root_digests);
  for (std::uint8_t lvl = 0U; lvl != depth; ++lvl) {
    std::vector<Digest256> next_level;
    next_level.reserve((cur_level.size() + kMaxRosterPageFanout - 1U) /
                       kMaxRosterPageFanout);
    for (std::size_t off = 0U; off < cur_level.size();
         off += kMaxRosterPageFanout) {
      const std::size_t chunk =
          std::min<std::size_t>(kMaxRosterPageFanout, cur_level.size() - off);
      const auto dir_dig = store_verified_page(encode_cell_directory_page(
          lvl, std::span<const Digest256>(cur_level.data() + off, chunk)));
      if (!dir_dig) return dir_dig;
      next_level.push_back(dir_dig.value());
    }
    cur_level = std::move(next_level);
  }

  if (cur_level.size() != 1U) {
    return Result<Digest256>::failure(
        PortErrc::corrupt_data,
        "internal error: CellDirectory tree did not converge to single root");
  }

  DecodedFederationRootPage froot{};
  froot.cluster_uuid = cluster_uuid;
  froot.federation_roster_epoch = federation_roster_epoch;
  froot.federated_cell_count = cells.size();
  froot.total_device_count = total_devices;
  froot.directory_depth = depth;
  froot.top_child_page_digest = cur_level.front();
  return store_verified_page(encode_federation_root_page(froot));
}

Result<Digest256> CowPagedHierarchicalRosterV22::cow_upsert_device(
    const Digest256& base_federation_root_digest,
    std::uint64_t new_federation_roster_epoch, std::uint64_t cell_index,
    std::uint16_t domain_slot, std::uint16_t node_slot,
    std::uint64_t cell_scoped_device_id,
    const ProductShardPlacementTargetV22& new_target) {
  std::lock_guard<std::mutex> lock(mu_);

  const auto froot_bytes = fetch_and_verify_page(base_federation_root_digest);
  if (!froot_bytes) return Result<Digest256>::failure(froot_bytes.error());
  const auto froot_res = decode_federation_root_page(froot_bytes.value());
  if (!froot_res) return Result<Digest256>::failure(froot_res.error());
  auto froot = froot_res.value();

  if (new_federation_roster_epoch <= froot.federation_roster_epoch ||
      cell_index >= froot.federated_cell_count) {
    return Result<Digest256>::failure(
        PortErrc::invalid_argument,
        "CoW roster update requires bumped epoch and valid cell_index");
  }

  // Descend CellDirectory path [depth-1 .. 0], recording pages + child indices.
  struct DirFrame {
    std::uint8_t level{};
    std::vector<Digest256> children{};
    std::size_t chosen_slot{};
  };
  std::vector<DirFrame> dir_path;
  Digest256 cur_dig = froot.top_child_page_digest;
  for (std::uint8_t step = 0U; step != froot.directory_depth; ++step) {
    const std::uint8_t lvl =
        static_cast<std::uint8_t>(froot.directory_depth - 1U - step);
    const std::uint64_t shift = static_cast<std::uint64_t>(lvl) * 8ULL;
    const auto slot = static_cast<std::size_t>((cell_index >> shift) & 0xFFULL);

    const auto dbytes = fetch_and_verify_page(cur_dig);
    if (!dbytes) return Result<Digest256>::failure(dbytes.error());
    const auto ddec = decode_cell_directory_page(dbytes.value());
    if (!ddec || ddec.value().first != lvl ||
        slot >= ddec.value().second.size()) {
      return Result<Digest256>::failure(PortErrc::corrupt_data,
                                        "invalid CellDirectory path on CoW");
    }
    cur_dig = ddec.value().second[slot];
    dir_path.push_back(DirFrame{lvl, ddec.value().second, slot});
  }

  // Decode CellRosterRoot -> DomainPage -> NodePage.
  const auto cbytes = fetch_and_verify_page(cur_dig);
  if (!cbytes) return Result<Digest256>::failure(cbytes.error());
  const auto cdec = decode_cell_roster_root_page(cbytes.value());
  if (!cdec) return Result<Digest256>::failure(cdec.error());
  auto croot = cdec.value();

  if (domain_slot >= croot.domain_page_digests.size()) {
    return Result<Digest256>::failure(PortErrc::invalid_argument,
                                      "domain_slot out of range on CoW");
  }
  const auto dom_bytes =
      fetch_and_verify_page(croot.domain_page_digests[domain_slot]);
  if (!dom_bytes) return Result<Digest256>::failure(dom_bytes.error());
  const auto dom_dec = decode_domain_page(dom_bytes.value());
  if (!dom_dec || node_slot >= dom_dec.value().size()) {
    return Result<Digest256>::failure(PortErrc::invalid_argument,
                                      "node_slot out of range on CoW");
  }
  auto node_digests = dom_dec.value();

  const auto np_bytes = fetch_and_verify_page(node_digests[node_slot]);
  if (!np_bytes) return Result<Digest256>::failure(np_bytes.error());
  const auto np_dec = decode_node_page(np_bytes.value());
  if (!np_dec) return Result<Digest256>::failure(np_dec.error());
  auto recs = np_dec.value().second;

  bool replaced = false;
  for (auto& r : recs) {
    if (r.cell_scoped_device_id == cell_scoped_device_id) {
      r.target = new_target;
      replaced = true;
      break;
    }
  }
  if (!replaced) {
    if (recs.size() >= kMaxRosterPageFanout) {
      return Result<Digest256>::failure(PortErrc::no_space,
                                        "NodePage reached fanout 256 cap");
    }
    recs.push_back(NodePageRecord{cell_scoped_device_id, new_target});
    croot.cell_device_count += 1ULL;
    froot.total_device_count += 1ULL;
    croot.custom_slots[cell_scoped_device_id] = {domain_slot, node_slot};
  }
  croot.cell_roster_epoch += 1ULL;

  // Copy-on-Write bottom-up re-mint ONLY along the modified spine!
  const auto new_np =
      store_verified_page(encode_node_page(new_target.node_id, recs));
  if (!new_np) return new_np;
  node_digests[node_slot] = new_np.value();

  const auto new_dp =
      store_verified_page(encode_domain_page(domain_slot, node_digests));
  if (!new_dp) return new_dp;
  croot.domain_page_digests[domain_slot] = new_dp.value();

  const auto new_cr =
      store_verified_page(encode_cell_roster_root_page(croot));
  if (!new_cr) return new_cr;

  Digest256 child_up = new_cr.value();
  for (auto it = dir_path.rbegin(); it != dir_path.rend(); ++it) {
    it->children[it->chosen_slot] = child_up;
    const auto new_dir = store_verified_page(
        encode_cell_directory_page(it->level, it->children));
    if (!new_dir) return new_dir;
    child_up = new_dir.value();
  }

  froot.federation_roster_epoch = new_federation_roster_epoch;
  froot.top_child_page_digest = child_up;
  return store_verified_page(encode_federation_root_page(froot));
}

Result<PagedRosterLookupResult> CowPagedHierarchicalRosterV22::lookup_device(
    const Digest256& federation_root_digest, std::uint64_t cell_index,
    std::uint64_t cell_scoped_device_id, bool allow_warm_digest_cache) const {
  std::lock_guard<std::mutex> lock(mu_);

  std::uint8_t pages_read = 0U;
  WarmCellDirectoryEntry dir_entry{};
  bool used_warm_cache = false;

  const auto cache_key = std::make_pair(federation_root_digest, cell_index);
  if (allow_warm_digest_cache) {
    const auto wit = warm_dir_cache_.find(cache_key);
    if (wit != warm_dir_cache_.end()) {
      dir_entry = wit->second;
      used_warm_cache = true;
    }
  }

  if (!used_warm_cache) {
    // Hop 1: FederationRootPage
    const auto fbytes = fetch_and_verify_page(federation_root_digest);
    if (!fbytes) return Result<PagedRosterLookupResult>::failure(fbytes.error());
    ++pages_read;
    const auto fdec = decode_federation_root_page(fbytes.value());
    if (!fdec) return Result<PagedRosterLookupResult>::failure(fdec.error());
    const auto& froot = fdec.value();
    if (cell_index >= froot.federated_cell_count) {
      return Result<PagedRosterLookupResult>::failure(
          PortErrc::not_found, "cell_index >= federated_cell_count");
    }

    // Hops 2 .. 1 + ceil(log_256(max(1, M))): CellDirectoryPages
    Digest256 cur_dig = froot.top_child_page_digest;
    for (std::uint8_t step = 0U; step != froot.directory_depth; ++step) {
      const std::uint8_t lvl =
          static_cast<std::uint8_t>(froot.directory_depth - 1U - step);
      const std::uint64_t shift = static_cast<std::uint64_t>(lvl) * 8ULL;
      const auto slot =
          static_cast<std::size_t>((cell_index >> shift) & 0xFFULL);
      const auto dbytes = fetch_and_verify_page(cur_dig);
      if (!dbytes) {
        return Result<PagedRosterLookupResult>::failure(dbytes.error());
      }
      ++pages_read;
      const auto ddec = decode_cell_directory_page(dbytes.value());
      if (!ddec || ddec.value().first != lvl ||
          slot >= ddec.value().second.size()) {
        return Result<PagedRosterLookupResult>::failure(
            PortErrc::corrupt_data, "corrupt CellDirectoryPage during lookup");
      }
      cur_dig = ddec.value().second[slot];
    }

    // Next Hop: CellRosterRootPage
    const auto cbytes = fetch_and_verify_page(cur_dig);
    if (!cbytes) return Result<PagedRosterLookupResult>::failure(cbytes.error());
    ++pages_read;
    const auto cdec = decode_cell_roster_root_page(cbytes.value());
    if (!cdec) return Result<PagedRosterLookupResult>::failure(cdec.error());
    const auto& croot = cdec.value();

    dir_entry.cell_uuid = croot.cell_uuid;
    dir_entry.cell_roster_epoch = croot.cell_roster_epoch;
    dir_entry.federated_cell_count = froot.federated_cell_count;
    dir_entry.cell_device_count = croot.cell_device_count;
    dir_entry.nodes_per_domain = croot.nodes_per_domain;
    dir_entry.devices_per_node = croot.devices_per_node;
    dir_entry.base_device_id = croot.base_device_id;
    dir_entry.membership_root = format::w6::compute_hfs_membership_root(
        croot.cell_uuid, croot.cell_roster_epoch, cur_dig);
    dir_entry.domain_page_digests = croot.domain_page_digests;
    dir_entry.custom_device_slots = croot.custom_slots;

    if (allow_warm_digest_cache) {
      warm_dir_cache_[cache_key] = dir_entry;
    }
  }

  const auto slots = resolve_device_slots(
      static_cast<std::uint16_t>(dir_entry.domain_page_digests.size()),
      dir_entry.nodes_per_domain, dir_entry.devices_per_node,
      dir_entry.base_device_id, dir_entry.custom_device_slots,
      cell_scoped_device_id);
  if (!slots || slots->first >= dir_entry.domain_page_digests.size()) {
    return Result<PagedRosterLookupResult>::failure(
        PortErrc::not_found, "cell_scoped_device_id not found in cell roster");
  }

  // DomainPage Hop (Warm hop 1 / Cold hop 3 + depth)
  const auto dom_bytes =
      fetch_and_verify_page(dir_entry.domain_page_digests[slots->first]);
  if (!dom_bytes) {
    return Result<PagedRosterLookupResult>::failure(dom_bytes.error());
  }
  ++pages_read;
  const auto dom_dec = decode_domain_page(dom_bytes.value());
  if (!dom_dec || slots->second >= dom_dec.value().size()) {
    return Result<PagedRosterLookupResult>::failure(
        PortErrc::corrupt_data, "node_slot out of DomainPage range");
  }

  // NodePage Hop (Warm hop 2 / Cold hop 4 + depth)
  const auto np_bytes = fetch_and_verify_page(dom_dec.value()[slots->second]);
  if (!np_bytes) {
    return Result<PagedRosterLookupResult>::failure(np_bytes.error());
  }
  ++pages_read;
  const auto np_dec = decode_node_page(np_bytes.value());
  if (!np_dec) return Result<PagedRosterLookupResult>::failure(np_dec.error());

  for (const auto& rec : np_dec.value().second) {
    if (rec.cell_scoped_device_id == cell_scoped_device_id) {
      const std::uint8_t expected_cold =
          platform::ports::w6::compute_cold_roster_page_hops(
              dir_entry.federated_cell_count);
      PagedRosterLookupResult out{};
      out.target = rec.target;
      out.telemetry.cold_uncached_page_hops = expected_cold;
      out.telemetry.warm_cached_page_hops = pages_read;
      out.telemetry.federated_cell_count = dir_entry.federated_cell_count;
      out.telemetry.cell_scoped_device_count = dir_entry.cell_device_count;
      out.telemetry.membership_root = dir_entry.membership_root;
      out.actual_binary_pages_read = pages_read;
      return Result<PagedRosterLookupResult>::success(out);
    }
  }
  return Result<PagedRosterLookupResult>::failure(
      PortErrc::not_found, "device record missing from NodePage");
}

void CowPagedHierarchicalRosterV22::clear_warm_directory_cache() const {
  std::lock_guard<std::mutex> lock(mu_);
  warm_dir_cache_.clear();
}

std::size_t CowPagedHierarchicalRosterV22::stored_page_count() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return page_store_.size();
}

std::size_t CowPagedHierarchicalRosterV22::max_stored_page_bytes()
    const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return max_page_bytes_seen_;
}

}  // namespace harnessfs::raid::federation
