#include <harnessfs/raid/placement/domain_occupancy_verifier.hpp>

#include <algorithm>
#include <array>
#include <map>
#include <numeric>
#include <set>
#include <utility>

namespace harnessfs::raid::placement {

namespace {

constexpr std::uint32_t kMaxPackingDfsSteps = 200000U;

std::uint32_t ceil_div_u32(std::uint32_t a, std::uint32_t b) noexcept {
  if (b == 0U || a == 0U) return 0U;
  return (a / b) + ((a % b != 0U) ? 1U : 0U);
}

bool can_pack_no_split_dfs(std::span<const std::uint32_t> items_desc,
                           std::size_t idx, std::vector<std::uint32_t>& rem_caps,
                           std::uint32_t& steps) {
  if (idx == items_desc.size()) return true;
  ++steps;
  if (steps > kMaxPackingDfsSteps) return false;

  const std::uint32_t sz = items_desc[idx];
  std::vector<std::uint32_t> seen_rem;
  seen_rem.reserve(rem_caps.size());

  for (std::size_t b = 0U; b != rem_caps.size(); ++b) {
    const std::uint32_t rc = rem_caps[b];
    if (rc >= sz &&
        std::find(seen_rem.begin(), seen_rem.end(), rc) == seen_rem.end()) {
      seen_rem.push_back(rc);
      rem_caps[b] -= sz;
      if (can_pack_no_split_dfs(items_desc, idx + 1U, rem_caps, steps)) {
        return true;
      }
      rem_caps[b] += sz;
    }
  }
  return false;
}

std::uint32_t cell_max_take(const std::vector<std::uint32_t>& cell_bins,
                            std::uint32_t max_slices_per_cell) noexcept {
  if (cell_bins.empty()) return 0U;
  if (max_slices_per_cell == 1U) {
    return *std::max_element(cell_bins.begin(), cell_bins.end());
  }
  std::uint32_t top1 = 0U;
  std::uint32_t top2 = 0U;
  for (const std::uint32_t rc : cell_bins) {
    if (rc >= top1) {
      top2 = top1;
      top1 = rc;
    } else if (rc > top2) {
      top2 = rc;
    }
  }
  return top1 + top2;
}

std::optional<std::vector<std::pair<std::size_t, std::uint32_t>>>
take_from_single_cell(const std::vector<std::uint32_t>& cell_bins,
                      std::uint32_t slice_cap,
                      std::uint32_t max_slices_per_cell, std::uint32_t need) {
  if (need == 0U) {
    return std::vector<std::pair<std::size_t, std::uint32_t>>{};
  }
  std::size_t best_i = cell_bins.size();
  std::uint32_t best_rem = slice_cap + 1U;
  for (std::size_t i = 0U; i != cell_bins.size(); ++i) {
    if (cell_bins[i] >= need && cell_bins[i] < best_rem) {
      best_rem = cell_bins[i];
      best_i = i;
    }
  }
  if (best_i < cell_bins.size()) {
    return std::vector<std::pair<std::size_t, std::uint32_t>>{{best_i, need}};
  }
  if (max_slices_per_cell == 1U) return std::nullopt;

  std::vector<std::pair<std::uint32_t, std::size_t>> ranked;
  for (std::size_t i = 0U; i != cell_bins.size(); ++i) {
    if (cell_bins[i] > 0U) ranked.emplace_back(cell_bins[i], i);
  }
  std::sort(ranked.begin(), ranked.end(),
            [](const auto& a, const auto& b) { return a.first > b.first; });
  if (ranked.size() < 2U || ranked[0].first + ranked[1].first < need) {
    return std::nullopt;
  }
  const std::uint32_t t0 = std::min(need, ranked[0].first);
  const std::uint32_t t1 = need - t0;
  return std::vector<std::pair<std::size_t, std::uint32_t>>{
      {ranked[0].second, t0}, {ranked[1].second, t1}};
}

bool try_multicell_greedy(std::span<const std::uint32_t> items_desc,
                          std::uint32_t cells, std::uint32_t num_slices,
                          std::uint32_t slice_cap,
                          std::uint32_t max_slices_per_cell, bool balanced) {
  std::vector<std::vector<std::uint32_t>> rem(
      cells, std::vector<std::uint32_t>(num_slices, slice_cap));
  for (const std::uint32_t sz : items_desc) {
    std::uint32_t need = sz;
    std::vector<std::uint32_t> order(cells);
    std::iota(order.begin(), order.end(), 0U);
    std::sort(order.begin(), order.end(),
              [&](std::uint32_t a, std::uint32_t b) {
                const auto ma = cell_max_take(rem[a], max_slices_per_cell);
                const auto mb = cell_max_take(rem[b], max_slices_per_cell);
                if (ma != mb) return ma > mb;
                const auto sa = std::accumulate(rem[a].begin(), rem[a].end(), 0ULL);
                const auto sb = std::accumulate(rem[b].begin(), rem[b].end(), 0ULL);
                return sa > sb;
              });
    if (balanced) {
      std::vector<std::uint32_t> active;
      for (const auto m : order) {
        if (cell_max_take(rem[m], max_slices_per_cell) > 0U) active.push_back(m);
      }
      for (std::size_t idx = 0U; idx != active.size() && need > 0U; ++idx) {
        const std::uint32_t m = active[idx];
        const std::uint32_t cap_m = cell_max_take(rem[m], max_slices_per_cell);
        std::uint64_t rem_after = 0ULL;
        for (std::size_t j = idx + 1U; j < active.size(); ++j) {
          rem_after += cell_max_take(rem[active[j]], max_slices_per_cell);
        }
        const std::uint32_t min_here =
            (static_cast<std::uint64_t>(need) > rem_after)
                ? static_cast<std::uint32_t>(need - rem_after)
                : 0U;
        const std::uint32_t share = ceil_div_u32(
            need, static_cast<std::uint32_t>(active.size() - idx));
        const std::uint32_t take =
            std::min({cap_m, std::max(min_here, share), need});
        if (take == 0U) continue;
        const auto plan = take_from_single_cell(rem[m], slice_cap,
                                                max_slices_per_cell, take);
        if (!plan) return false;
        for (const auto& [bi, amt] : *plan) rem[m][bi] -= amt;
        need -= take;
      }
    } else {
      for (const auto m : order) {
        if (need == 0U) break;
        const std::uint32_t cap_m = cell_max_take(rem[m], max_slices_per_cell);
        const std::uint32_t take = std::min(cap_m, need);
        if (take == 0U) continue;
        const auto plan = take_from_single_cell(rem[m], slice_cap,
                                                max_slices_per_cell, take);
        if (!plan) return false;
        for (const auto& [bi, amt] : *plan) rem[m][bi] -= amt;
        need -= take;
      }
    }
    if (need != 0U) return false;
  }
  return true;
}

bool place_item_multicell_dfs(
    std::span<const std::uint32_t> items_desc, std::size_t item_idx,
    std::uint32_t cell_idx, std::uint32_t need, std::uint32_t cells,
    std::uint32_t num_slices, std::uint32_t max_slices_per_cell,
    std::vector<std::vector<std::uint32_t>>& rem, std::uint32_t& steps) {
  ++steps;
  if (steps > kMaxPackingDfsSteps) return false;
  if (need == 0U) {
    if (item_idx + 1U == items_desc.size()) return true;
    return place_item_multicell_dfs(items_desc, item_idx + 1U, 0U,
                                    items_desc[item_idx + 1U], cells,
                                    num_slices, max_slices_per_cell, rem, steps);
  }
  if (cell_idx == cells) return false;

  std::uint64_t max_rem_total = 0ULL;
  for (std::uint32_t m = cell_idx; m != cells; ++m) {
    max_rem_total += cell_max_take(rem[m], max_slices_per_cell);
  }
  if (max_rem_total < need) return false;

  const std::uint32_t cap_here = cell_max_take(rem[cell_idx], max_slices_per_cell);
  const std::uint64_t max_after = max_rem_total - cap_here;
  const std::uint32_t lo =
      (static_cast<std::uint64_t>(need) > max_after)
          ? static_cast<std::uint32_t>(need - max_after)
          : 0U;
  const std::uint32_t hi = std::min(need, cap_here);

  auto& bins_m = rem[cell_idx];
  for (std::uint32_t take = hi;; --take) {
    if (take == 0U) {
      if (place_item_multicell_dfs(items_desc, item_idx, cell_idx + 1U, need,
                                   cells, num_slices, max_slices_per_cell, rem,
                                   steps)) {
        return true;
      }
    } else {
      std::vector<std::uint32_t> seen_rc1;
      for (std::uint32_t b = 0U; b != num_slices; ++b) {
        const std::uint32_t rc = bins_m[b];
        if (rc >= take &&
            std::find(seen_rc1.begin(), seen_rc1.end(), rc) == seen_rc1.end()) {
          seen_rc1.push_back(rc);
          bins_m[b] -= take;
          if (place_item_multicell_dfs(items_desc, item_idx, cell_idx + 1U,
                                       need - take, cells, num_slices,
                                       max_slices_per_cell, rem, steps)) {
            return true;
          }
          bins_m[b] += take;
        }
      }
      if (max_slices_per_cell >= 2U) {
        std::set<std::pair<std::uint32_t, std::uint32_t>> seen_pairs;
        for (std::uint32_t b1 = 0U; b1 != num_slices; ++b1) {
          if (bins_m[b1] == 0U) continue;
          for (std::uint32_t b2 = b1 + 1U; b2 != num_slices; ++b2) {
            if (bins_m[b2] == 0U || bins_m[b1] + bins_m[b2] < take) continue;
            const auto sig = std::minmax(bins_m[b1], bins_m[b2]);
            if (!seen_pairs.insert(sig).second) continue;
            const std::uint32_t a = std::min(take, bins_m[b1]);
            const std::uint32_t b_amt = take - a;
            if (b_amt > 0U && b_amt <= bins_m[b2]) {
              bins_m[b1] -= a;
              bins_m[b2] -= b_amt;
              if (place_item_multicell_dfs(items_desc, item_idx, cell_idx + 1U,
                                           need - take, cells, num_slices,
                                           max_slices_per_cell, rem, steps)) {
                return true;
              }
              bins_m[b1] += a;
              bins_m[b2] += b_amt;
            }
          }
        }
      }
    }
    if (take == lo) break;
  }
  return false;
}

std::uint16_t balanced_top_f_slice_loss(std::uint16_t total_items,
                                        std::uint16_t domain_count_q,
                                        std::uint16_t f) noexcept {
  if (f == 0U) return 0U;
  if (domain_count_q == 0U || f >= domain_count_q) return total_items;
  const std::uint16_t base = total_items / domain_count_q;
  const std::uint16_t extra = total_items % domain_count_q;
  const std::uint16_t big_taken = std::min(f, extra);
  const std::uint16_t small_taken = static_cast<std::uint16_t>(f - big_taken);
  return static_cast<std::uint16_t>(big_taken * (base + 1U) +
                                    small_taken * base);
}

bool check_single_voter_group_quorum(
    geometry::EditionKind edition,
    std::span<const RaftVoterDomainLocation> voters,
    std::span<const DomainFailureRequirement> domain_reqs,
    std::uint16_t required_arbitrary_voter_losses) {
  const std::size_t v = voters.size();
  if (edition == geometry::EditionKind::community) {
    if (v != 3U) return false;
  } else {
    if (v != 3U && v != 5U) return false;
  }

  std::set<std::uint64_t> distinct_ids;
  for (const auto& loc : voters) {
    if (loc.voter_node_id == 0ULL || !distinct_ids.insert(loc.voter_node_id).second) {
      return false;
    }
  }

  const std::size_t quorum_needed = (v / 2U) + 1U;
  if (required_arbitrary_voter_losses > v ||
      (v - required_arbitrary_voter_losses) < quorum_needed) {
    return false;
  }

  for (const auto& dreq : domain_reqs) {
    if (dreq.required_failures_f == 0U) continue;

    // 1. Check actual voter domain concentration across occupied voter domains!
    std::map<std::string, std::uint32_t> counts;
    bool all_have_domain_label = true;
    for (const auto& loc : voters) {
      const std::string dv = loc.domain_value(dreq.kind);
      if (dv.empty()) {
        all_have_domain_label = false;
        break;
      }
      counts[dv] += 1U;
    }

    if (all_have_domain_label) {
      std::vector<std::uint32_t> occ;
      occ.reserve(counts.size());
      for (const auto& [_, c] : counts) occ.push_back(c);
      std::sort(occ.begin(), occ.end(), std::greater<std::uint32_t>());

      // If dreq specifies occupied domain count q and f > q, quorum fails.
      std::size_t occupied_q = dreq.domain_count_q;
      if (!dreq.actual_node_occupancy.empty()) {
        occupied_q = static_cast<std::size_t>(std::count_if(
            dreq.actual_node_occupancy.begin(),
            dreq.actual_node_occupancy.end(),
            [](std::uint32_t x) { return x > 0U; }));
      }
      if (occupied_q != 0U && dreq.required_failures_f > occupied_q) {
        return false;
      }

      const std::size_t take =
          std::min<std::size_t>(dreq.required_failures_f, occ.size());
      std::size_t lost = 0U;
      for (std::size_t i = 0U; i != take; ++i) lost += occ[i];
      if (v < lost || (v - lost) < quorum_needed) return false;
    } else {
      // Fallback balanced lower-bound check when voter domain strings omitted.
      std::uint16_t occupied_q = dreq.domain_count_q;
      if (!dreq.actual_node_occupancy.empty()) {
        occupied_q = static_cast<std::uint16_t>(std::count_if(
            dreq.actual_node_occupancy.begin(),
            dreq.actual_node_occupancy.end(),
            [](std::uint32_t x) { return x > 0U; }));
      }
      if (occupied_q == 0U || dreq.required_failures_f > occupied_q) {
        return false;
      }
      const std::uint16_t lost = balanced_top_f_slice_loss(
          static_cast<std::uint16_t>(v), occupied_q, dreq.required_failures_f);
      if (v < lost || (v - lost) < quorum_needed) return false;
    }
  }
  return true;
}

}  // namespace

std::string_view to_domain_kind_name(FaultDomainAxisKind kind) noexcept {
  switch (kind) {
    case FaultDomainAxisKind::node:
      return "node";
    case FaultDomainAxisKind::rack:
      return "rack";
    case FaultDomainAxisKind::power:
      return "power";
    case FaultDomainAxisKind::az:
      return "az";
    case FaultDomainAxisKind::tor:
      return "tor";
  }
  return "unknown";
}

std::string PhysicalDeviceInventoryEntry::domain_value(
    FaultDomainAxisKind kind) const {
  switch (kind) {
    case FaultDomainAxisKind::node:
      return "node-" + std::to_string(node_id);
    case FaultDomainAxisKind::rack:
      return rack_id;
    case FaultDomainAxisKind::power:
      return power_id;
    case FaultDomainAxisKind::az:
      return az_id;
    case FaultDomainAxisKind::tor:
      return tor_id;
  }
  return {};
}

Digest256 PhysicalDeviceInventoryEntry::canonical_domain_path_digest() const {
  std::vector<std::pair<std::string, std::string>> kvs;
  if (!az_id.empty()) kvs.emplace_back("az", az_id);
  kvs.emplace_back("node", std::to_string(node_id));
  if (!power_id.empty()) kvs.emplace_back("power", power_id);
  if (!rack_id.empty()) kvs.emplace_back("rack", rack_id);
  if (!tor_id.empty()) kvs.emplace_back("tor", tor_id);
  std::sort(kvs.begin(), kvs.end());

  std::vector<std::pair<std::string_view, std::string_view>> views;
  views.reserve(kvs.size());
  for (const auto& [k, v] : kvs) views.emplace_back(k, v);
  return format::w6::compute_hfs_domain_path_digest(views);
}

std::string RaftVoterDomainLocation::domain_value(
    FaultDomainAxisKind kind) const {
  switch (kind) {
    case FaultDomainAxisKind::node:
      return "node-" + std::to_string(voter_node_id);
    case FaultDomainAxisKind::rack:
      return rack_id;
    case FaultDomainAxisKind::power:
      return power_id;
    case FaultDomainAxisKind::az:
      return az_id;
    case FaultDomainAxisKind::tor:
      return tor_id;
  }
  return {};
}

TopologyRejectionCode verify_whole_domain_slice_losses(
    const geometry::ProductGeometryDescriptor& geometry,
    std::span<const std::uint16_t> lost_slices_per_axis) noexcept {
  const std::uint8_t d = geometry.dimensions();
  if (lost_slices_per_axis.size() != d) {
    return TopologyRejectionCode::e_needs_input;
  }
  for (std::uint8_t i = 0U; i != d; ++i) {
    const auto& ax = geometry.axis(i);
    if (ax.width_s <= ax.parity_p) {
      return TopologyRejectionCode::e_empty_axis;
    }
    if (lost_slices_per_axis[i] > ax.width_s) {
      return TopologyRejectionCode::e_needs_input;
    }
    if (lost_slices_per_axis[i] > ax.parity_p) {
      return TopologyRejectionCode::e_domain_overload;
    }
  }
  return TopologyRejectionCode::none;
}

TopologyRejectionCode verify_axis_slice_occupancy_bound(
    const platform::ports::w6::AxisDomainOccupancyCheck& check) noexcept {
  return platform::ports::w6::verify_actual_domain_occupancy_bound(check);
}

bool can_pack_domains_no_split(std::span<const std::uint32_t> items_desc,
                               std::uint32_t num_bins, std::uint32_t bin_cap) {
  if (items_desc.empty()) return true;
  if (num_bins == 0U || bin_cap == 0U) return false;

  std::vector<std::uint32_t> sorted(items_desc.begin(), items_desc.end());
  std::sort(sorted.begin(), sorted.end(), std::greater<std::uint32_t>());
  if (sorted.front() > bin_cap) return false;

  std::uint64_t sum = 0ULL;
  bool all_equal_cap = true;
  for (const auto x : sorted) {
    sum += x;
    if (x != bin_cap) all_equal_cap = false;
  }
  if (sum > static_cast<std::uint64_t>(num_bins) * bin_cap) return false;
  if (all_equal_cap) return sorted.size() <= num_bins;

  std::vector<std::uint32_t> rem_caps(num_bins, bin_cap);
  std::uint32_t steps = 0U;
  return can_pack_no_split_dfs(sorted, 0U, rem_caps, steps);
}

std::vector<std::uint32_t> trim_spares_waterlevel(
    std::span<const std::uint32_t> positive_occupancy,
    std::uint32_t spare_nodes) {
  std::vector<std::uint32_t> active;
  for (const auto v : positive_occupancy) {
    if (v > 0U) active.push_back(v);
  }
  std::sort(active.begin(), active.end(), std::greater<std::uint32_t>());

  std::uint32_t rem = spare_nodes;
  while (rem > 0U && !active.empty() && active.front() > 0U) {
    const std::uint32_t max_v = active.front();
    std::size_t k = 0U;
    while (k < active.size() && active[k] == max_v) ++k;
    const std::uint32_t next_v = (k < active.size()) ? active[k] : 0U;
    const std::uint32_t diff = max_v - next_v;
    const std::uint64_t span = static_cast<std::uint64_t>(k) * diff;
    if (rem >= span) {
      for (std::size_t i = 0U; i != k; ++i) active[i] = next_v;
      rem -= static_cast<std::uint32_t>(span);
    } else {
      const std::uint32_t q = rem / static_cast<std::uint32_t>(k);
      const std::uint32_t r = rem % static_cast<std::uint32_t>(k);
      for (std::size_t i = 0U; i != k; ++i) {
        active[i] -= q + ((i < r) ? 1U : 0U);
      }
      rem = 0U;
    }
  }

  std::vector<std::uint32_t> out;
  for (const auto v : active) {
    if (v > 0U) out.push_back(v);
  }
  return out;
}

bool can_pack_domains_multicell_exact(
    std::span<const std::uint32_t> items_desc, std::uint32_t cells,
    std::uint32_t num_slices, std::uint32_t slice_cap,
    std::uint32_t max_slices_per_cell) {
  if (items_desc.empty()) return true;
  if (max_slices_per_cell < 1U || cells < 1U || num_slices < 1U ||
      slice_cap < 1U) {
    return false;
  }

  std::vector<std::uint32_t> sorted;
  std::uint64_t total = 0ULL;
  for (const auto v : items_desc) {
    if (v > 0U) {
      sorted.push_back(v);
      total += v;
    }
  }
  if (sorted.empty()) return true;
  std::sort(sorted.begin(), sorted.end(), std::greater<std::uint32_t>());

  if (sorted.front() >
      static_cast<std::uint64_t>(cells) * max_slices_per_cell * slice_cap) {
    return false;
  }
  if (total > static_cast<std::uint64_t>(cells) * num_slices * slice_cap) {
    return false;
  }
  if (cells == 1U && max_slices_per_cell == 1U) {
    return can_pack_domains_no_split(sorted, num_slices, slice_cap);
  }
  if (try_multicell_greedy(sorted, cells, num_slices, slice_cap,
                           max_slices_per_cell, true) ||
      try_multicell_greedy(sorted, cells, num_slices, slice_cap,
                           max_slices_per_cell, false)) {
    return true;
  }

  std::vector<std::vector<std::uint32_t>> rem(
      cells, std::vector<std::uint32_t>(num_slices, slice_cap));
  std::uint32_t steps = 0U;
  return place_item_multicell_dfs(sorted, 0U, 0U, sorted[0], cells, num_slices,
                                  max_slices_per_cell, rem, steps);
}

AxisActualOccupancyEvaluation evaluate_axis_actual_node_occupancy(
    std::span<const std::uint32_t> actual_node_occupancy, std::uint16_t s_ax,
    std::uint8_t p_ax, std::uint16_t required_failures_f,
    std::uint32_t cell_nodes, std::uint32_t cells, std::uint32_t spare_nodes) {
  AxisActualOccupancyEvaluation eval{};
  if (s_ax <= p_ax) {
    eval.rejection_code = TopologyRejectionCode::e_empty_axis;
    return eval;
  }
  if (cells == 0U || cell_nodes < s_ax || (cell_nodes % s_ax) != 0U) {
    eval.rejection_code = TopologyRejectionCode::e_needs_input;
    return eval;
  }

  std::vector<std::uint32_t> occ_pos;
  std::uint64_t total_nodes = 0ULL;
  for (const auto v : actual_node_occupancy) {
    if (v > 0U) {
      occ_pos.push_back(v);
      total_nodes += v;
    }
  }
  std::sort(occ_pos.begin(), occ_pos.end(), std::greater<std::uint32_t>());
  const std::uint64_t expected_total =
      static_cast<std::uint64_t>(cell_nodes) * cells + spare_nodes;
  if (occ_pos.empty() || total_nodes != expected_total) {
    eval.rejection_code = TopologyRejectionCode::e_needs_input;
    return eval;
  }

  const std::uint32_t nodes_per_slice = std::max(1U, cell_nodes / s_ax);
  const std::vector<std::uint32_t> active_occ =
      (spare_nodes > 0U) ? trim_spares_waterlevel(occ_pos, spare_nodes)
                         : occ_pos;
  for (const auto c : active_occ) {
    eval.per_cell_projection.push_back((cells > 1U) ? ceil_div_u32(c, cells)
                                                    : c);
  }

  if (required_failures_f == 0U) {
    eval.survives = true;
    return eval;
  }
  if (required_failures_f > occ_pos.size()) {
    eval.worst_lost_slices = s_ax;
    eval.rejection_code = TopologyRejectionCode::e_domain_overload;
    return eval;
  }

  auto sum_top_proj = [&](std::size_t cnt) -> std::uint32_t {
    const std::size_t n = std::min(cnt, eval.per_cell_projection.size());
    std::uint32_t acc = 0U;
    for (std::size_t i = 0U; i != n; ++i) acc += eval.per_cell_projection[i];
    return acc;
  };

  if (p_ax == 1U) {
    if (required_failures_f >= 2U) {
      if (s_ax >= 2U && active_occ.size() >= 2U) {
        eval.worst_lost_slices = static_cast<std::uint16_t>(std::min<std::uint32_t>(
            s_ax, std::max(2U, ceil_div_u32(sum_top_proj(required_failures_f),
                                            nodes_per_slice))));
        eval.rejection_code = TopologyRejectionCode::e_domain_overload;
        return eval;
      }
      eval.survives = true;
      eval.worst_lost_slices = std::min<std::uint16_t>(s_ax, required_failures_f);
      return eval;
    }
    const bool ok_pack = can_pack_domains_multicell_exact(
        active_occ, cells, s_ax, nodes_per_slice, 1U);
    eval.survives = ok_pack;
    eval.worst_lost_slices = ok_pack
                                 ? 1U
                                 : static_cast<std::uint16_t>(std::min<std::uint32_t>(
                                       s_ax, std::max(2U, ceil_div_u32(sum_top_proj(1U),
                                                                       nodes_per_slice))));
    eval.rejection_code =
        ok_pack ? TopologyRejectionCode::none
                : TopologyRejectionCode::e_domain_overload;
    return eval;
  }

  // p_ax == 2 (RAID-6)
  if (required_failures_f == 1U) {
    const bool ok_pack = can_pack_domains_multicell_exact(
        active_occ, cells, s_ax, nodes_per_slice, 2U);
    eval.survives = ok_pack;
    const std::uint32_t raw_slices =
        ceil_div_u32(sum_top_proj(1U), nodes_per_slice);
    eval.worst_lost_slices = static_cast<std::uint16_t>(
        ok_pack ? std::min(2U, std::max(1U, raw_slices))
                : std::min<std::uint32_t>(s_ax, std::max(3U, raw_slices)));
    eval.rejection_code =
        ok_pack ? TopologyRejectionCode::none
                : TopologyRejectionCode::e_domain_overload;
    return eval;
  }
  if (required_failures_f == 2U) {
    if (s_ax <= 2U) {
      eval.survives = true;
      eval.worst_lost_slices = s_ax;
      return eval;
    }
    const bool ok_pack = can_pack_domains_multicell_exact(
        active_occ, cells, s_ax, nodes_per_slice, 1U);
    eval.survives = ok_pack;
    eval.worst_lost_slices =
        ok_pack ? 2U
                : static_cast<std::uint16_t>(std::min<std::uint32_t>(
                      s_ax, std::max(3U, ceil_div_u32(sum_top_proj(2U),
                                                      nodes_per_slice))));
    eval.rejection_code =
        ok_pack ? TopologyRejectionCode::none
                : TopologyRejectionCode::e_domain_overload;
    return eval;
  }

  if (s_ax <= 2U) {
    eval.survives = true;
    eval.worst_lost_slices = s_ax;
    return eval;
  }
  eval.worst_lost_slices = static_cast<std::uint16_t>(std::min<std::uint32_t>(
      s_ax, std::max(3U, ceil_div_u32(sum_top_proj(required_failures_f),
                                      nodes_per_slice))));
  eval.rejection_code = TopologyRejectionCode::e_domain_overload;
  return eval;
}

DomainSurvivalAuditResult verify_geometry_domain_requirements(
    const geometry::ProductGeometryDescriptor& geometry,
    std::span<const DomainFailureRequirement> domain_reqs,
    std::uint32_t cell_nodes, std::uint32_t cells, std::uint32_t spare_nodes) {
  DomainSurvivalAuditResult res{};
  if (domain_reqs.empty()) {
    res.survives = true;
    return res;
  }
  const std::uint8_t d = geometry.dimensions();
  if (domain_reqs.size() > d) {
    res.rejection_code = TopologyRejectionCode::e_domain_overload;
    res.detail = "orthogonal domain requirement count exceeds geometry dimensions";
    return res;
  }

  std::vector<std::uint8_t> axes(d);
  std::iota(axes.begin(), axes.end(), static_cast<std::uint8_t>(0U));

  std::vector<AxisDomainAssignmentProof> last_failure;
  TopologyRejectionCode fail_code = TopologyRejectionCode::e_domain_overload;

  do {
    bool all_ok = true;
    std::vector<AxisDomainAssignmentProof> mapping;
    mapping.reserve(domain_reqs.size());

    for (std::size_t r = 0U; r != domain_reqs.size(); ++r) {
      const auto& dreq = domain_reqs[r];
      const std::uint8_t ax_idx = axes[r];
      const auto& ax = geometry.axis(ax_idx);

      AxisDomainAssignmentProof proof{};
      proof.domain_kind = dreq.kind;
      proof.assigned_axis = ax_idx;
      proof.axis_width_s_i = ax.width_s;
      proof.axis_parity_p_i = ax.parity_p;
      proof.required_failures_f = dreq.required_failures_f;

      if (!dreq.actual_node_occupancy.empty()) {
        const auto ev = evaluate_axis_actual_node_occupancy(
            dreq.actual_node_occupancy, ax.width_s, ax.parity_p,
            dreq.required_failures_f, cell_nodes, cells, spare_nodes);
        if (ev.rejection_code == TopologyRejectionCode::e_needs_input ||
            ev.rejection_code == TopologyRejectionCode::e_empty_axis) {
          res.rejection_code = ev.rejection_code;
          res.detail = "invalid actual_node_occupancy or empty axis";
          return res;
        }
        proof.worst_lost_slices = ev.worst_lost_slices;
        proof.survives = ev.survives;
      } else {
        if (dreq.required_failures_f > 0U && dreq.domain_count_q == 0U) {
          res.rejection_code = TopologyRejectionCode::e_needs_input;
          res.detail = "domain_count_q or actual_node_occupancy required when f > 0";
          return res;
        }
        if (dreq.required_failures_f > dreq.domain_count_q &&
            dreq.required_failures_f > 0U) {
          proof.worst_lost_slices = ax.width_s;
          proof.survives = false;
        } else {
          proof.worst_lost_slices = balanced_top_f_slice_loss(
              ax.width_s, dreq.domain_count_q, dreq.required_failures_f);
          proof.survives = (proof.worst_lost_slices <= ax.parity_p);
        }
      }

      if (!proof.survives) all_ok = false;
      mapping.push_back(proof);
    }

    if (all_ok) {
      res.survives = true;
      res.rejection_code = TopologyRejectionCode::none;
      res.axis_assignments = std::move(mapping);
      return res;
    }
    last_failure = std::move(mapping);
  } while (std::next_permutation(axes.begin(), axes.end()));

  res.survives = false;
  res.rejection_code = fail_code;
  res.axis_assignments = std::move(last_failure);
  res.detail = "domain failure requirement exceeds axis parity bound";
  return res;
}

TopologyRejectionCode verify_stripe_anti_colocation(
    std::span<const platform::ports::w6::ProductShardPlacementTargetV22> targets,
    bool enforce_distinct_hosts) noexcept {
  if (targets.empty()) return TopologyRejectionCode::e_needs_input;
  for (std::size_t i = 0U; i != targets.size(); ++i) {
    if (targets[i].node_id == 0ULL ||
        format::detail::all_zero(targets[i].device_uuid)) {
      return TopologyRejectionCode::e_needs_input;
    }
    for (std::size_t j = i + 1U; j != targets.size(); ++j) {
      if (targets[i].device_uuid == targets[j].device_uuid) {
        return TopologyRejectionCode::e_node_colocation;
      }
      if (enforce_distinct_hosts && targets[i].node_id == targets[j].node_id) {
        return TopologyRejectionCode::e_node_colocation;
      }
    }
  }
  return TopologyRejectionCode::none;
}

TopologyRejectionCode detect_correlated_domain_alias(
    std::span<const PhysicalDeviceInventoryEntry> devices,
    bool check_rack_tor_alias, bool check_rack_power_alias) {
  if (devices.empty()) return TopologyRejectionCode::none;

  auto is_aliased_pair = [&](FaultDomainAxisKind a,
                             FaultDomainAxisKind b) -> bool {
    std::set<std::string> dom_a;
    std::set<std::string> dom_b;
    std::map<std::string, std::set<std::string>> b_to_a;
    std::map<std::string, std::set<std::string>> a_to_b;
    for (const auto& dev : devices) {
      const std::string va = dev.domain_value(a);
      const std::string vb = dev.domain_value(b);
      if (va.empty() || vb.empty()) continue;
      dom_a.insert(va);
      dom_b.insert(vb);
      b_to_a[vb].insert(va);
      a_to_b[va].insert(vb);
    }
    if (dom_a.size() < 2U || dom_b.empty()) return false;
    // Shared infrastructure: a single ToR/PDU feeds multiple racks (e.g. 1 ToR
    // spanning >= 2 racks), OR 1:1 exclusive rack<->ToR/PDU alias where every
    // rack maps to an exclusive ToR/PDU and vice-versa.
    if (a == FaultDomainAxisKind::rack && b == FaultDomainAxisKind::tor) {
      for (const auto& [_, racks] : b_to_a) {
        if (racks.size() > 1U) return true;
      }
    }
    bool one_to_one = (dom_a.size() == dom_b.size());
    for (const auto& [_, bs] : a_to_b) {
      if (bs.size() != 1U) one_to_one = false;
    }
    for (const auto& [_, as] : b_to_a) {
      if (as.size() != 1U) one_to_one = false;
    }
    return one_to_one;
  };

  if (check_rack_tor_alias &&
      is_aliased_pair(FaultDomainAxisKind::rack, FaultDomainAxisKind::tor)) {
    return TopologyRejectionCode::e_domain_alias;
  }
  if (check_rack_power_alias &&
      is_aliased_pair(FaultDomainAxisKind::rack, FaultDomainAxisKind::power)) {
    return TopologyRejectionCode::e_domain_alias;
  }
  return TopologyRejectionCode::none;
}

TopologyRejectionCode verify_raft_voter_quorum_survival(
    geometry::EditionKind edition,
    std::span<const RaftVoterDomainLocation> old_voters,
    std::span<const RaftVoterDomainLocation> joint_new_voters,
    std::span<const DomainFailureRequirement> domain_reqs,
    std::uint16_t required_arbitrary_voter_losses) {
  if (!check_single_voter_group_quorum(edition, old_voters, domain_reqs,
                                       required_arbitrary_voter_losses)) {
    return TopologyRejectionCode::e_quorum_unavailable;
  }
  if (!joint_new_voters.empty() &&
      !check_single_voter_group_quorum(edition, joint_new_voters, domain_reqs,
                                       required_arbitrary_voter_losses)) {
    return TopologyRejectionCode::e_quorum_unavailable;
  }
  return TopologyRejectionCode::none;
}

TopologyRejectionCode verify_1d_stripe_and_quorum_survival(
    geometry::EditionKind edition, std::uint16_t stripe_width_s,
    std::uint8_t parity_p,
    std::span<const DomainFailureRequirement> domain_reqs,
    std::span<const RaftVoterDomainLocation> old_voters,
    std::span<const RaftVoterDomainLocation> joint_new_voters,
    std::uint32_t spare_nodes) {
  if (edition == geometry::EditionKind::community) {
    if (stripe_width_s > 4U) return TopologyRejectionCode::e_edition_limit;
    if (stripe_width_s < 2U || parity_p != 1U) {
      return TopologyRejectionCode::e_needs_input;
    }
  }
  if (stripe_width_s <= parity_p) return TopologyRejectionCode::e_empty_axis;

  if (domain_reqs.size() > 1U) {
    return TopologyRejectionCode::e_domain_overload;
  }
  for (const auto& dreq : domain_reqs) {
    if (!dreq.actual_node_occupancy.empty()) {
      const auto ev = evaluate_axis_actual_node_occupancy(
          dreq.actual_node_occupancy, stripe_width_s, parity_p,
          dreq.required_failures_f, stripe_width_s, 1U, spare_nodes);
      if (!ev.survives) return ev.rejection_code;
    } else if (dreq.required_failures_f > 0U) {
      if (dreq.domain_count_q == 0U) return TopologyRejectionCode::e_needs_input;
      if (dreq.required_failures_f > dreq.domain_count_q) {
        return TopologyRejectionCode::e_domain_overload;
      }
      const std::uint16_t lost = balanced_top_f_slice_loss(
          stripe_width_s, dreq.domain_count_q, dreq.required_failures_f);
      if (lost > parity_p) return TopologyRejectionCode::e_domain_overload;
    }
  }

  return verify_raft_voter_quorum_survival(edition, old_voters,
                                           joint_new_voters, domain_reqs);
}

platform::ports::Result<repair::MaskRecoverabilityReport>
evaluate_scenario_against_deployed_decoder(
    const geometry::ProductGeometryDescriptor& geometry,
    std::span<const PhysicalDeviceInventoryEntry> devices_by_flat_index,
    const FailureScenarioSpec& scenario,
    const repair::DeployedDecoderProfile& deployed_profile) {
  using platform::ports::PortErrc;
  using platform::ports::Result;

  const std::uint32_t n_c = geometry.total_positions();
  if (devices_by_flat_index.size() != n_c) {
    return Result<repair::MaskRecoverabilityReport>::failure(
        PortErrc::invalid_argument, "devices_by_flat_index count != N_c");
  }

  auto contains_str = [](const std::vector<std::string>& vec,
                         const std::string& val) {
    return !val.empty() &&
           std::find(vec.begin(), vec.end(), val) != vec.end();
  };

  std::vector<std::uint8_t> surviving(n_c, 1U);
  for (std::uint32_t f = 0U; f != n_c; ++f) {
    const auto& dev = devices_by_flat_index[f];
    const bool failed =
        contains_str(scenario.failed_az_ids, dev.az_id) ||
        contains_str(scenario.failed_rack_ids, dev.rack_id) ||
        contains_str(scenario.failed_power_ids, dev.power_id) ||
        contains_str(scenario.failed_tor_ids, dev.tor_id) ||
        (std::find(scenario.failed_node_ids.begin(),
                   scenario.failed_node_ids.end(),
                   dev.node_id) != scenario.failed_node_ids.end()) ||
        (std::find(scenario.failed_flat_indices.begin(),
                   scenario.failed_flat_indices.end(),
                   f) != scenario.failed_flat_indices.end());
    if (failed) surviving[f] = 0U;
  }

  repair::PeelingAndResidualDecoder decoder(deployed_profile);
  return decoder.evaluate_mask_recoverability(geometry, surviving);
}

}  // namespace harnessfs::raid::placement
