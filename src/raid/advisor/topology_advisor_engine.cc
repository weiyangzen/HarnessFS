#include <harnessfs/raid/advisor/topology_advisor_engine.hpp>

#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/platform/crypto/sha256.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <numeric>
#include <set>
#include <sstream>

namespace harnessfs::raid::advisor {

namespace {

using platform::ports::PortErrc;
using platform::ports::Result;
using platform::ports::w6::TopologyAdvisorQueryV22;
using platform::ports::w6::TopologyAdvisorRecommendationV22;
using platform::ports::w6::TopologyRejectionCode;
using platform::ports::w6::TopologySwitchPlanAdviceV22;
using J = AdvisorJsonValue;

constexpr std::string_view kAdmissibleShardTupleStr =
    "(4096, 16384, 65536, 262144, 1048576, 4194304, 16777216)";

std::string to_lower_ascii(std::string_view s) {
  std::string r(s);
  for (char& c : r) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return r;
}

std::string bytes_to_hex(std::span<const std::uint8_t> data) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(data.size() * 2U);
  for (std::uint8_t b : data) { out.push_back(kHex[b >> 4U]); out.push_back(kHex[b & 0x0FU]); }
  return out;
}

bool is_hex_of_len(std::string_view s, std::size_t len) noexcept {
  if (s.size() != len) return false;
  for (char c : s) {
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
  }
  return true;
}

bool hex_decode(std::string_view hex, std::vector<std::uint8_t>& out) {
  auto hv = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    return (c >= 'A' && c <= 'F') ? (10 + (c - 'A')) : -1;
  };
  if ((hex.size() & 1U) != 0U) return false;
  out.resize(hex.size() / 2U);
  for (std::size_t i = 0U; i != out.size(); ++i) {
    const int hi = hv(hex[2U * i]), lo = hv(hex[2U * i + 1U]);
    if (hi < 0 || lo < 0) return false;
    out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
  }
  return true;
}

bool decode_base64(std::string_view b64, std::vector<std::uint8_t>& out) {
  static constexpr std::array<int8_t, 128> kMap = [] {
    std::array<int8_t, 128> m{};
    m.fill(-1);
    for (int i = 0; i < 26; ++i) { m['A' + i] = static_cast<int8_t>(i); m['a' + i] = static_cast<int8_t>(26 + i); }
    for (int i = 0; i < 10; ++i) m['0' + i] = static_cast<int8_t>(52 + i);
    m['+'] = 62; m['/'] = 63;
    return m;
  }();
  out.clear();
  std::uint32_t acc = 0U;
  int bits = 0;
  for (char ch : b64) {
    if (std::isspace(static_cast<unsigned char>(ch))) continue;
    if (ch == '=') break;
    const unsigned char uc = static_cast<unsigned char>(ch);
    if (uc >= 128U || kMap[uc] < 0) return false;
    acc = (acc << 6U) | static_cast<std::uint32_t>(kMap[uc]);
    bits += 6;
    if (bits >= 8) { bits -= 8; out.push_back(static_cast<std::uint8_t>((acc >> bits) & 0xFFU)); }
  }
  return true;
}

bool parse_ed25519_public_key_pem(std::string_view pem, platform::crypto::Ed25519PublicKey& pub_out) {
  static constexpr std::string_view kBegin = "-----BEGIN PUBLIC KEY-----", kEnd = "-----END PUBLIC KEY-----";
  const std::size_t bpos = pem.find(kBegin), epos = pem.find(kEnd);
  if (bpos == std::string_view::npos || epos == std::string_view::npos || epos <= bpos + kBegin.size()) return false;
  std::vector<std::uint8_t> der;
  if (!decode_base64(pem.substr(bpos + kBegin.size(), epos - (bpos + kBegin.size())), der)) return false;
  static constexpr std::array<std::uint8_t, 12> kSpki = {
      0x30U, 0x2AU, 0x30U, 0x05U, 0x06U, 0x03U, 0x2BU, 0x65U, 0x70U, 0x03U, 0x21U, 0x00U};
  if (der.size() != 44U || !std::equal(kSpki.begin(), kSpki.end(), der.begin())) return false;
  std::copy_n(der.begin() + 12, 32U, pub_out.begin());
  return true;
}

bool read_file_bytes(const std::filesystem::path& p, std::string& out) {
  std::ifstream ifs(p, std::ios::binary);
  if (!ifs.is_open()) return false;
  std::ostringstream oss; oss << ifs.rdbuf();
  if (!ifs.good() && !ifs.eof()) return false;
  out = oss.str();
  return true;
}

bool is_power_of_two_u64(std::uint64_t n) noexcept { return n > 0ULL && (n & (n - 1ULL)) == 0ULL; }
int exact_log2_u64(std::uint64_t n) noexcept { int k = 0; while (n > 1ULL) { n >>= 1ULL; ++k; } return k; }
int bit_length_u64(std::uint64_t n) noexcept { int b = 0; while (n > 0ULL) { n >>= 1ULL; ++b; } return b; }
std::uint64_t ceil_div_u64(std::uint64_t num, std::uint64_t den) noexcept { return (num == 0ULL || den == 0ULL) ? 0ULL : ((num - 1ULL) / den + 1ULL); }
int ceil_div_int(int num, int den) noexcept { return (num <= 0 || den <= 0) ? 0 : ((num + den - 1) / den); }
bool is_admissible_shard(std::uint64_t v) noexcept { return std::find(kAdmissibleShardBytes.begin(), kAdmissibleShardBytes.end(), v) != kAdmissibleShardBytes.end(); }

std::string_view lookup_code_desc(std::string_view code) {
  for (const auto& e : mandatory_rejection_codes()) if (e.code == code) return e.detail;
  for (const auto& e : extra_validation_codes()) if (e.code == code) return e.detail;
  return "";
}

J make_rej(std::string code, std::string detail) { return J::obj({{"code", std::move(code)}, {"detail", std::move(detail)}}); }

using GeomKey = std::vector<std::pair<int, int>>;

GeomKey canonical_geom_key(const std::vector<int>& sides, const std::vector<int>& parities) {
  GeomKey key; key.reserve(sides.size());
  for (std::size_t i = 0U; i != sides.size(); ++i) key.emplace_back(sides[i], parities[i]);
  std::sort(key.begin(), key.end(), [](const auto& a, const auto& b) { return a.first != b.first ? a.first > b.first : a.second < b.second; });
  return key;
}

const std::set<GeomKey>& initial_qualification_targets() {
  static const std::set<GeomKey> kTargets = [] {
    std::set<GeomKey> s;
    const std::vector<std::pair<std::vector<int>, std::vector<int>>> raw = {
        {{2}, {1}}, {{3}, {1}}, {{4}, {1}}, {{8}, {1}}, {{8}, {2}},
        {{4, 4}, {1, 1}}, {{4, 4}, {1, 2}}, {{4, 4}, {2, 2}},
        {{8, 4}, {1, 1}}, {{8, 4}, {1, 2}}, {{8, 4}, {2, 1}},
        {{8, 8}, {1, 1}}, {{8, 8}, {1, 2}}, {{8, 8}, {2, 2}}, {{4, 4, 4}, {1, 1, 1}},
        {{16, 8}, {1, 1}}, {{16, 8}, {2, 1}}, {{16, 16}, {1, 1}}, {{16, 16}, {1, 2}},
        {{16, 16}, {2, 2}}, {{8, 8, 8}, {1, 1, 1}}, {{8, 8, 8}, {1, 1, 2}},
    };
    for (const auto& [si, pa] : raw) s.insert(canonical_geom_key(si, pa));
    return s;
  }();
  return kTargets;
}

std::vector<std::vector<int>> unordered_compositions(int total, int parts, int lo = 1, int hi = 8) {
  std::vector<std::vector<int>> out;
  std::vector<int> acc;
  auto rec = [&](auto& self, int rem, int left, int max_v) -> void {
    if (left == 1) {
      if (lo <= rem && rem <= std::min(hi, max_v)) { acc.push_back(rem); out.push_back(acc); acc.pop_back(); }
      return;
    }
    const int upper = std::min({hi, max_v, rem - (left - 1) * lo});
    const int lower = std::max(lo, ceil_div_int(rem, left));
    for (int v = upper; v >= lower; --v) { acc.push_back(v); self(self, rem - v, left - 1, v); acc.pop_back(); }
  };
  rec(rec, total, parts, hi);
  return out;
}

std::vector<std::pair<int, int>> compressed_balanced_slice_counts(int slices, int domains) {
  if (domains <= 0) return {{slices, 1}};
  const int base = slices / domains, rem = slices % domains;
  std::vector<std::pair<int, int>> res;
  if (rem > 0) res.emplace_back(base + 1, rem);
  if (domains - rem > 0 && base > 0) res.emplace_back(base, domains - rem);
  return res;
}

int sum_top_f_compressed(const std::vector<std::pair<int, int>>& comp, int f) {
  int total = 0, rem = f;
  for (const auto& [sz, cnt] : comp) {
    const int take = std::min(rem, cnt);
    total += sz * take; rem -= take;
    if (rem <= 0) break;
  }
  return total;
}

std::string check_signed_qualification(
    const std::vector<int>& sides, const std::vector<int>& parities, std::uint64_t shard_bytes,
    std::uint64_t cells, std::uint64_t total_nodes, std::string_view domain_layout_sig,
    const J* manifest, bool crypto_verified) {
  const GeomKey ckey = canonical_geom_key(sides, parities);
  if (manifest && manifest->is_object()) {
    if (const auto* profs = manifest->find("qualified_profiles"); profs && profs->is_array()) {
      for (const auto& prof : profs->as_array()) {
        if (!prof.is_object()) continue;
        std::vector<int> ps, pp;
        if (const auto* sv = prof.find("sides"); sv && sv->is_array())
          for (const auto& x : sv->as_array()) if (x.is_int() && x.as_int().fits_i64()) ps.push_back(static_cast<int>(x.as_int().to_i64()));
        if (const auto* pv = prof.find("parities"); pv && pv->is_array())
          for (const auto& x : pv->as_array()) if (x.is_int() && x.as_int().fits_i64()) pp.push_back(static_cast<int>(x.as_int().to_i64()));
        if (ps.size() != pp.size()) continue;
        auto get_u64 = [&](std::string_view k, std::uint64_t def) {
          const auto* v = prof.find(k);
          return (v && v->is_int() && v->as_int().fits_u64()) ? v->as_int().to_u64() : def;
        };
        const auto* dl = prof.find("domain_layout");
        const std::string p_dom = (dl && !dl->is_null()) ? dl->py_str() : "any";
        const auto* fv = prof.find("fault_cells_verified");
        const bool p_fault = (fv && fv->is_bool() && fv->as_bool());
        if (canonical_geom_key(ps, pp) == ckey && get_u64("shard_bytes", 0ULL) == shard_bytes &&
            get_u64("max_qualified_nodes", 0ULL) >= total_nodes && get_u64("max_qualified_cells", 1ULL) >= cells &&
            p_fault && (p_dom == "any" || p_dom == domain_layout_sig)) {
          return crypto_verified ? "QUALIFIED_SIGNED" : "MANIFEST_SIG_UNVERIFIED_IN_STDLIB";
        }
      }
    }
    return "MATHEMATICAL_ONLY";
  }
  return initial_qualification_targets().count(ckey) > 0U ? "UNVERIFIED_INITIAL_CANDIDATE" : "MATHEMATICAL_ONLY";
}

struct WaterlineResult { double usable_tb{0.0}, raw_tb{0.0}, stranded_tb{0.0}, fleet_eta{0.0}; };

WaterlineResult compute_waterline_efficiency(
    const std::optional<std::vector<double>>& caps_opt, std::uint64_t cell_nodes,
    std::uint64_t cells, double eta, std::uint64_t spare_nodes) {
  const std::uint64_t total_active = cells * cell_nodes, total_inv = total_active + spare_nodes;
  if (!caps_opt || caps_opt->empty()) {
    const double eff_eta = (total_inv > 0ULL) ? (eta * (static_cast<double>(total_active) / static_cast<double>(total_inv))) : eta;
    return {0.0, 0.0, 0.0, eff_eta};
  }
  std::vector<double> caps = *caps_opt;
  std::sort(caps.begin(), caps.end(), std::greater<double>());
  double total_raw = 0.0, usable_raw = 0.0;
  for (double c : caps) total_raw += c;
  const std::size_t active_n = std::min<std::size_t>(caps.size(), static_cast<std::size_t>(total_active));
  for (std::uint64_t ci = 0ULL; ci < cells; ++ci) {
    const std::size_t beg = static_cast<std::size_t>(ci * cell_nodes);
    const std::size_t end = static_cast<std::size_t>((ci + 1ULL) * cell_nodes);
    if (end > active_n) break;
    double mn = caps[beg];
    for (std::size_t i = beg + 1U; i < end; ++i) mn = std::min(mn, caps[i]);
    usable_raw += mn * static_cast<double>(cell_nodes);
  }
  const double usable_logical = usable_raw * eta;
  return {py_round(usable_logical, 4), py_round(total_raw, 4),
          py_round(std::max(0.0, total_raw - usable_raw), 4),
          total_raw > 0.0 ? (usable_logical / total_raw) : 0.0};
}

std::string compute_feature_mask(std::string_view edition, std::uint64_t cells, std::string_view workload,
                                 bool has_switch, bool is_legacy_1d) {
  std::uint32_t mask = 0x000FU;
  if (edition == "enterprise") {
    if (workload == "monorepo_forge") mask |= 0x0030U;
    if (!is_legacy_1d) { mask |= 0x0200U; if (cells > 1ULL) mask |= 0x0800U; }
    if (has_switch) mask |= 0x0600U;
  }
  char buf[16]; std::snprintf(buf, sizeof(buf), "0x%04X", mask);
  return std::string(buf);
}

std::vector<J> enumerate_cell_candidates(int cell_B, const EvalGeometryParamsV22& base_ep) {
  std::vector<J> out;
  std::set<GeomKey> seen;
  const int max_d = std::min(6, cell_B);
  for (int d = 1; d <= max_d; ++d) {
    for (const auto& bt : unordered_compositions(cell_B, d, 1, 8)) {
      std::vector<int> sides(static_cast<std::size_t>(d));
      for (int i = 0; i != d; ++i) sides[i] = 1 << bt[i];
      const unsigned total_p = 1U << static_cast<unsigned>(d);
      for (unsigned pm = 0U; pm != total_p; ++pm) {
        std::vector<int> pt(static_cast<std::size_t>(d));
        bool bad = false;
        for (int i = 0; i != d; ++i) {
          pt[i] = ((pm >> static_cast<unsigned>(d - 1 - i)) & 1U) ? 2 : 1;
          if (sides[i] <= pt[i]) bad = true;
        }
        if (bad) continue;
        const GeomKey key = canonical_geom_key(sides, pt);
        if (!seen.insert(key).second) continue;
        EvalGeometryParamsV22 ep = base_ep;
        ep.sides.clear(); ep.parities.clear();
        for (const auto& [sv, pv] : key) { ep.sides.push_back(sv); ep.parities.push_back(pv); }
        out.push_back(eval_geometry_json(ep));
      }
    }
  }
  return out;
}

double score_candidate(const J& c, std::string_view obj) {
  const double eta = c.find("effective_fleet_efficiency_eta")->as_double();
  const double f_any = c.find("f_any_guaranteed")->as_double();
  const double r_rep = c.find("r_repair_min_reads")->as_double();
  const double dim = c.find("dimensions")->as_double();
  const double sb = (c.find("qualification_status")->as_string() == "QUALIFIED_SIGNED") ? 12.0 : 0.0;
  const double rp = c.find("has_replication_axis")->as_bool() ? -8.0 : 0.0;
  const double cb = (c.find("cell_nodes")->as_int().to_u64() > kMaxDefaultCellNodes) ? -10.0 : 0.0;
  if (obj == "capacity") return 100.0 * eta + 1.5 * std::log2(f_any + 1.0) - 0.15 * r_rep + sb + rp + cb;
  if (obj == "durability") return 35.0 * std::log2(f_any + 1.0) + 45.0 * eta - 0.3 * r_rep + sb + cb;
  if (obj == "repair_locality") return 55.0 / (1.0 + r_rep) + 45.0 * eta + 12.0 * std::log2(f_any + 1.0) + sb + rp + cb;
  return 58.0 * eta + 18.0 * std::log2(f_any + 1.0) + 22.0 / (1.0 + r_rep) - 1.5 * dim + sb + rp + cb;
}

std::vector<J> pareto_frontier(const std::vector<J>& cands) {
  std::vector<J> frontier;
  for (std::size_t i = 0U; i != cands.size(); ++i) {
    const double ci0 = cands[i].find("effective_fleet_efficiency_eta")->as_double();
    const auto ci1 = cands[i].find("f_any_guaranteed")->as_int().to_i64();
    const auto ci2 = -cands[i].find("r_repair_min_reads")->as_int().to_i64();
    const auto ci3 = -cands[i].find("dimensions")->as_int().to_i64();
    bool dom = false;
    for (std::size_t j = 0U; j != cands.size(); ++j) {
      if (i == j) continue;
      const double co0 = cands[j].find("effective_fleet_efficiency_eta")->as_double();
      const auto co1 = cands[j].find("f_any_guaranteed")->as_int().to_i64();
      const auto co2 = -cands[j].find("r_repair_min_reads")->as_int().to_i64();
      const auto co3 = -cands[j].find("dimensions")->as_int().to_i64();
      if (co0 >= ci0 && co1 >= ci1 && co2 >= ci2 && co3 >= ci3 &&
          (co0 > ci0 || co1 > ci1 || co2 > ci2 || co3 > ci3)) { dom = true; break; }
    }
    if (!dom) frontier.push_back(cands[i]);
  }
  std::stable_sort(frontier.begin(), frontier.end(), [](const J& a, const J& b) {
    const double ae = a.find("effective_fleet_efficiency_eta")->as_double();
    const double be = b.find("effective_fleet_efficiency_eta")->as_double();
    if (ae != be) return ae > be;
    const auto af = a.find("f_any_guaranteed")->as_int().to_i64(), bf = b.find("f_any_guaranteed")->as_int().to_i64();
    if (af != bf) return af > bf;
    const auto ar = a.find("r_repair_min_reads")->as_int().to_i64(), br = b.find("r_repair_min_reads")->as_int().to_i64();
    if (ar != br) return ar < br;
    return a.find("dimensions")->as_int().to_i64() < b.find("dimensions")->as_int().to_i64();
  });
  return frontier;
}

// --- Exact Capacity-Bounded Bin-Packing & Multi-Cell Occupancy Verifier ---

bool can_pack_no_split(const std::vector<int>& items_desc, int num_bins, int bin_cap) {
  if (items_desc.empty()) return true;
  std::int64_t sum = 0; bool all_eq = true;
  for (int x : items_desc) { sum += x; if (x != bin_cap) all_eq = false; }
  if (items_desc[0] > bin_cap || sum > static_cast<std::int64_t>(num_bins) * bin_cap) return false;
  if (all_eq) return static_cast<int>(items_desc.size()) <= num_bins;
  std::vector<int> rem_caps(static_cast<std::size_t>(num_bins), bin_cap);
  int steps = 0;
  auto dfs = [&](auto& self, std::size_t idx) -> bool {
    if (idx == items_desc.size()) return true;
    if (++steps > 200000) return false;
    const int sz = items_desc[idx];
    std::set<int> seen_rem;
    for (int b = 0; b < num_bins; ++b) {
      if (rem_caps[b] >= sz && seen_rem.insert(rem_caps[b]).second) {
        rem_caps[b] -= sz;
        if (self(self, idx + 1U)) return true;
        rem_caps[b] += sz;
      }
    }
    return false;
  };
  return dfs(dfs, 0U);
}

std::vector<int> trim_spares_waterlevel(const std::vector<int>& occ_pos, std::uint64_t spares) {
  std::vector<int> active = occ_pos;
  std::sort(active.begin(), active.end(), std::greater<int>());
  std::uint64_t rem = spares;
  while (rem > 0ULL && !active.empty() && active[0] > 0) {
    const int max_v = active[0];
    std::size_t k = 0U;
    while (k < active.size() && active[k] == max_v) ++k;
    const int next_v = (k < active.size()) ? active[k] : 0;
    const std::uint64_t diff = static_cast<std::uint64_t>(max_v - next_v);
    if (rem >= k * diff) {
      for (std::size_t i = 0U; i < k; ++i) active[i] = next_v;
      rem -= k * diff;
    } else {
      const std::uint64_t q = rem / k, r = rem % k;
      for (std::size_t i = 0U; i < k; ++i) active[i] -= static_cast<int>(q + (i < r ? 1ULL : 0ULL));
      rem = 0ULL;
    }
  }
  std::vector<int> res;
  for (int v : active) if (v > 0) res.push_back(v);
  return res;
}

bool can_pack_multicell_exact(const std::vector<int>& items_desc, std::uint64_t cells_u64,
                              int num_slices, int slice_cap, int max_slices_per_cell) {
  if (items_desc.empty()) return true;
  if (max_slices_per_cell < 1 || cells_u64 < 1ULL || num_slices < 1 || slice_cap < 1) return false;
  std::uint64_t sum = 0ULL;
  for (int x : items_desc) sum += static_cast<std::uint64_t>(x);
  if (static_cast<std::uint64_t>(items_desc[0]) > cells_u64 * static_cast<std::uint64_t>(max_slices_per_cell) * static_cast<std::uint64_t>(slice_cap) ||
      sum > cells_u64 * static_cast<std::uint64_t>(num_slices) * static_cast<std::uint64_t>(slice_cap)) return false;
  if (cells_u64 == 1ULL && max_slices_per_cell == 1) return can_pack_no_split(items_desc, num_slices, slice_cap);
  if (cells_u64 > 65536ULL) return false;
  const std::size_t cells = static_cast<std::size_t>(cells_u64);

  auto take_from_cell = [&](const std::vector<int>& bins, int need, std::vector<std::pair<int, int>>& plan) -> bool {
    plan.clear();
    if (need <= 0) return true;
    int best_i = -1, best_rem = slice_cap + 1;
    for (int i = 0; i < num_slices; ++i) if (bins[i] >= need && bins[i] < best_rem) { best_rem = bins[i]; best_i = i; }
    if (best_i >= 0) { plan.emplace_back(best_i, need); return true; }
    if (max_slices_per_cell == 1) return false;
    std::vector<std::pair<int, int>> ranked;
    for (int i = 0; i < num_slices; ++i) if (bins[i] > 0) ranked.emplace_back(bins[i], i);
    std::sort(ranked.begin(), ranked.end(), [](const auto& a, const auto& b) { return a.first != b.first ? a.first > b.first : a.second > b.second; });
    if (ranked.size() < 2U || ranked[0].first + ranked[1].first < need) return false;
    const int t0 = std::min(need, ranked[0].first);
    plan.emplace_back(ranked[0].second, t0);
    plan.emplace_back(ranked[1].second, need - t0);
    return true;
  };
  auto cell_max_take = [&](const std::vector<int>& bins) -> int {
    int t1 = 0, t2 = 0;
    for (int rc : bins) { if (rc >= t1) { t2 = t1; t1 = rc; } else if (rc > t2) t2 = rc; }
    return max_slices_per_cell == 1 ? t1 : (t1 + t2);
  };
  auto try_greedy = [&](bool balanced) -> bool {
    std::vector<std::vector<int>> rem(cells, std::vector<int>(static_cast<std::size_t>(num_slices), slice_cap));
    std::vector<std::size_t> order(cells);
    std::vector<std::pair<int, int>> plan;
    for (int sz : items_desc) {
      int need = sz;
      std::iota(order.begin(), order.end(), 0U);
      std::vector<int> cmax(cells), csum(cells);
      for (std::size_t m = 0U; m < cells; ++m) {
        cmax[m] = cell_max_take(rem[m]);
        csum[m] = std::accumulate(rem[m].begin(), rem[m].end(), 0);
      }
      std::stable_sort(order.begin(), order.end(), [&](std::size_t a, std::size_t b) {
        return cmax[a] != cmax[b] ? cmax[a] > cmax[b] : csum[a] > csum[b];
      });
      if (balanced) {
        std::vector<std::size_t> ac;
        for (std::size_t m : order) if (cmax[m] > 0) ac.push_back(m);
        for (std::size_t ic = 0U; ic < ac.size() && need > 0; ++ic) {
          const std::size_t m = ac[ic];
          const int cap_m = cell_max_take(rem[m]);
          int rem_after = 0;
          for (std::size_t j = ic + 1U; j < ac.size(); ++j) rem_after += cell_max_take(rem[ac[j]]);
          const int take = std::min({cap_m, std::max(std::max(0, need - rem_after), ceil_div_int(need, static_cast<int>(ac.size() - ic))), need});
          if (take <= 0) continue;
          if (!take_from_cell(rem[m], take, plan)) return false;
          for (const auto& [bi, amt] : plan) rem[m][bi] -= amt;
          need -= take;
        }
      } else {
        for (std::size_t m : order) {
          if (need <= 0) break;
          const int take = std::min(cell_max_take(rem[m]), need);
          if (take <= 0) continue;
          if (!take_from_cell(rem[m], take, plan)) return false;
          for (const auto& [bi, amt] : plan) rem[m][bi] -= amt;
          need -= take;
        }
      }
      if (need != 0) return false;
    }
    return true;
  };
  if (try_greedy(true) || try_greedy(false)) return true;

  std::vector<std::vector<int>> rem(cells, std::vector<int>(static_cast<std::size_t>(num_slices), slice_cap));
  int steps = 0;
  auto place = [&](auto& self, std::size_t ii, std::size_t ci, int need) -> bool {
    if (++steps > 200000) return false;
    if (need == 0) return (ii + 1U == items_desc.size()) || self(self, ii + 1U, 0U, items_desc[ii + 1U]);
    if (ci == cells) return false;
    int max_rem = 0;
    for (std::size_t m = ci; m < cells; ++m) max_rem += cell_max_take(rem[m]);
    if (max_rem < need) return false;
    const int cap_here = cell_max_take(rem[ci]);
    const int lo = std::max(0, need - (max_rem - cap_here)), hi = std::min(need, cap_here);
    auto& bm = rem[ci];
    for (int take = hi; take >= lo; --take) {
      if (take == 0) { if (self(self, ii, ci + 1U, need)) return true; continue; }
      std::set<int> seen_rc;
      for (int b = 0; b < num_slices; ++b) {
        if (bm[b] >= take && seen_rc.insert(bm[b]).second) {
          bm[b] -= take;
          if (self(self, ii, ci + 1U, need - take)) return true;
          bm[b] += take;
        }
      }
      if (max_slices_per_cell == 2) {
        std::set<std::pair<int, int>> seen_p;
        for (int b1 = 0; b1 < num_slices; ++b1) {
          if (bm[b1] <= 0) continue;
          for (int b2 = b1 + 1; b2 < num_slices; ++b2) {
            if (bm[b2] <= 0 || bm[b1] + bm[b2] < take) continue;
            if (!seen_p.insert({std::min(bm[b1], bm[b2]), std::max(bm[b1], bm[b2])}).second) continue;
            const int a = std::min(take, bm[b1]), b_amt = take - a;
            if (b_amt > 0 && b_amt <= bm[b2]) {
              bm[b1] -= a; bm[b2] -= b_amt;
              if (self(self, ii, ci + 1U, need - take)) return true;
              bm[b1] += a; bm[b2] += b_amt;
            }
          }
        }
      }
    }
    return false;
  };
  return place(place, 0U, 0U, items_desc[0]);
}

struct DomainReqV22 { std::string name; int q{0}, f{0}; std::optional<std::vector<int>> occupancy{}; };
struct AxisOccEval { bool survives{false}; int lost_slices{0}; std::vector<int> per_cell_proj{}; };

AxisOccEval evaluate_axis_actual_occupancy(const std::vector<int>& occ, int s_ax, int p_ax, int f,
                                           std::uint64_t cell_nodes, std::uint64_t cells, std::uint64_t spare_nodes) {
  std::vector<int> occ_pos;
  for (int v : occ) if (v > 0) occ_pos.push_back(v);
  std::sort(occ_pos.begin(), occ_pos.end(), std::greater<int>());
  const int nps = std::max(1, static_cast<int>(cell_nodes / static_cast<std::uint64_t>(s_ax)));
  const auto active_occ = (spare_nodes > 0ULL) ? trim_spares_waterlevel(occ_pos, spare_nodes) : occ_pos;
  std::vector<int> proj;
  if (cells > 1ULL) {
    for (int c : active_occ) proj.push_back(static_cast<int>(ceil_div_u64(static_cast<std::uint64_t>(c), cells)));
  } else { proj = active_occ; }
  if (f <= 0) return {true, 0, proj};
  if (f > static_cast<int>(occ_pos.size())) return {false, s_ax, proj};
  auto sum_top = [&](int cnt) {
    int s = 0; for (int i = 0; i < std::min(cnt, static_cast<int>(proj.size())); ++i) s += proj[i]; return s;
  };
  const int top0 = proj.empty() ? 0 : proj[0];
  if (p_ax == 1) {
    if (f >= 2) {
      if (s_ax >= 2 && active_occ.size() >= 2U) return {false, std::min(s_ax, std::max(2, ceil_div_int(sum_top(f), nps))), proj};
      return {true, std::min(s_ax, f), proj};
    }
    const bool ok = can_pack_multicell_exact(active_occ, cells, s_ax, nps, 1);
    return {ok, ok ? 1 : std::min(s_ax, std::max(2, ceil_div_int(top0, nps))), proj};
  }
  if (f == 1) {
    const bool ok = can_pack_multicell_exact(active_occ, cells, s_ax, nps, 2);
    return {ok, ok ? std::min(2, std::max(1, ceil_div_int(top0, nps))) : std::min(s_ax, std::max(3, ceil_div_int(top0, nps))), proj};
  }
  if (f == 2) {
    if (s_ax <= 2) return {true, s_ax, proj};
    const bool ok = can_pack_multicell_exact(active_occ, cells, s_ax, nps, 1);
    return {ok, ok ? 2 : std::min(s_ax, std::max(3, ceil_div_int(sum_top(2), nps))), proj};
  }
  if (s_ax <= 2) return {true, s_ax, proj};
  return {false, std::min(s_ax, std::max(3, ceil_div_int(sum_top(f), nps))), proj};
}

struct DomainSurvivalResult { bool ok{true}; std::string err_code{}; J mapping{J::make_array()}; };

void gen_k_perms(int d, std::size_t k, std::vector<int>& cur, std::vector<bool>& used, std::vector<std::vector<int>>& out) {
  if (cur.size() == k) { out.push_back(cur); return; }
  for (int i = 0; i < d; ++i) if (!used[i]) {
    used[i] = true; cur.push_back(i); gen_k_perms(d, k, cur, used, out); cur.pop_back(); used[i] = false;
  }
}

DomainSurvivalResult check_domain_survival(
    const std::vector<int>& sides, const std::vector<int>& parities,
    const std::vector<DomainReqV22>& dreqs, std::uint64_t cell_nodes, std::uint64_t cells, std::uint64_t spares) {
  if (dreqs.empty()) return {true, "", J::make_array()};
  const int d = static_cast<int>(sides.size());
  if (static_cast<int>(dreqs.size()) > d) {
    return {false, "E_DOMAIN_OVERLOAD", J::arr({J::obj({{"reason",
        std::to_string(dreqs.size()) + " orthogonal domain requirements exceed geometry dimension d=" + std::to_string(d)}})})};
  }
  std::vector<std::vector<int>> perms; std::vector<int> cur; std::vector<bool> used(static_cast<std::size_t>(d), false);
  gen_k_perms(d, dreqs.size(), cur, used, perms);
  J best_failure = J::make_array();
  for (const auto& perm : perms) {
    bool ok = true;
    J mapping = J::make_array();
    for (std::size_t idx = 0U; idx != dreqs.size(); ++idx) {
      const auto& dr = dreqs[idx]; const int ax = perm[idx], s_ax = sides[ax], p_ax = parities[ax];
      bool survives = false; int lost = 0; std::string model; J dist = J::make_array();
      if (dr.occupancy) {
        const auto ev = evaluate_axis_actual_occupancy(*dr.occupancy, s_ax, p_ax, dr.f, cell_nodes, cells, spares);
        survives = ev.survives; lost = ev.lost_slices; model = "actual_capacity_bounded_bin_packing";
        for (int v : ev.per_cell_proj) dist.push_back(v);
      } else {
        const auto comp = compressed_balanced_slice_counts(s_ax, dr.q);
        lost = sum_top_f_compressed(comp, dr.f); survives = (lost <= p_ax); model = "balanced_lower_bound";
        for (const auto& [sz, cnt] : comp) dist.push_back(J::obj({{"slices_per_domain", sz}, {"domain_count", cnt}}));
      }
      mapping.push_back(J::obj({
          {"domain", dr.name}, {"axis", ax}, {"axis_width", s_ax}, {"axis_parity", p_ax},
          {"domain_count_q", dr.q}, {"occupancy_model", model}, {"per_cell_or_slice_distribution", std::move(dist)},
          {"required_failures_f", dr.f}, {"worst_lost_slices", lost}, {"survives", survives}}));
      if (!survives) ok = false;
    }
    if (ok) return {true, "", std::move(mapping)};
    best_failure = std::move(mapping);
  }
  return {false, "E_DOMAIN_OVERLOAD", std::move(best_failure)};
}

std::string format_py_seq(const std::vector<int>& v, bool as_tuple) {
  std::string s = as_tuple ? "(" : "[";
  for (std::size_t i = 0U; i != v.size(); ++i) { if (i > 0U) s += ", "; s += std::to_string(v[i]); }
  if (as_tuple && v.size() == 1U) s += ",";
  s += as_tuple ? ")" : "]";
  return s;
}

TopologyRejectionCode parse_rejection_code(std::string_view code) noexcept {
  if (code == "E_EMPTY_AXIS") return TopologyRejectionCode::e_empty_axis;
  if (code == "E_DOMAIN_OVERLOAD") return TopologyRejectionCode::e_domain_overload;
  if (code == "E_NODE_COLOCATION") return TopologyRejectionCode::e_node_colocation;
  if (code == "E_DOMAIN_ALIAS") return TopologyRejectionCode::e_domain_alias;
  if (code == "E_QUORUM_UNAVAILABLE") return TopologyRejectionCode::e_quorum_unavailable;
  if (code == "E_HOT_WEAKER_THAN_SLA") return TopologyRejectionCode::e_hot_weaker_than_sla;
  if (code == "E_MIGRATION_ENOSPC") return TopologyRejectionCode::e_migration_enospc;
  if (code == "E_APPEND_Q_INELIGIBLE") return TopologyRejectionCode::e_append_q_ineligible;
  if (code == "E_REPAIR_WINDOW_EXCEEDED") return TopologyRejectionCode::e_repair_window_infeasible;
  if (code == "E_STRIPE_TOO_LARGE" || code == "E_UNQUALIFIED_PROFILE") return TopologyRejectionCode::e_unvalidated_scale;
  return (code == "E_EDITION_LIMIT") ? TopologyRejectionCode::e_edition_limit : TopologyRejectionCode::e_needs_input;
}

}  // namespace

const std::vector<CodeDescriptionEntry>& mandatory_rejection_codes() {
  static const std::vector<CodeDescriptionEntry> kCodes = {
      {"E_EDITION_LIMIT", "Community edition exceeds 4 storage nodes (2..4 storage nodes only; use Enterprise for legacy 5..7 1D EC or 8..unlimited 2^K Product RAID)."},
      {"E_NOT_POWER_OF_TWO", "Requested Enterprise Product-RAID cell node count does not factor into valid 2^{b_i} power-of-two axes (minimum 8 = 2^3; use allow_legacy_1d=true for 5..7 legacy Enterprise 1D EC continuity)."},
      {"E_EMPTY_AXIS", "Axis parity p_i >= axis width s_i yields zero systematic data symbols (e.g., s_i=2, p_i=2)."},
      {"E_GF_WIDTH", "Axis width exceeds GF(2^8) component limit (s_i > 256, b_i > 8; valid k_i <= 255 for RAID-5, k_i <= 254 for RAID-6)."},
      {"E_DIMENSION_LIMIT", "Requested hypercube dimensions exceed v2.2 maximum (d > 6)."},
      {"E_DOMAIN_ALIAS", "Declared orthogonal failure domains share correlated physical infrastructure (e.g., rack + exclusive ToR switch)."},
      {"E_DOMAIN_OVERLOAD", "Required domain failure removes > p_i slices under capacity-bounded bin-packing & actual domain occupancy (e.g., 3/3/2 AZs, 5/1/1/1 racks, or [3,3,3,3,2,2] packing contention)."},
      {"E_NODE_COLOCATION", "Multiple positions of the same stripe would co-locate on the same physical host under node-failure SLA."},
      {"E_HOT_WEAKER_THAN_SLA", "Acknowledged HOT tier (including unaligned tails when r=0 without synchronous coded staging) cannot satisfy the claimed unified arbitrary-failure SLA."},
      {"E_QUORUM_UNAVAILABLE", "Required node or occupied-domain outage destroys Raft metadata quorum (surviving voters < floor(V/2) + 1) or uses an unsupported voter group size."},
      {"E_STRIPE_TOO_LARGE", "Single-cell stripe width exceeds maximum mathematical/buffering limits; federate across multiple cells (N = M * N_cell)."},
      {"E_MIGRATION_ENOSPC", "Per-device/per-domain free capacity is below exact integer C_target = ceil_div(L, D_t*B_shard)*N_t*B_shard plus HOT/repair/delta reserves."},
      {"E_APPEND_Q_INELIGIBLE", "Requested APPEND_Q or DROP_Q violates compact-stride logical-index equivalence (L <= min(D_s,D_t)*B_shard), nonzero removed-plane checks, or one of the 6 compatibility conditions; use immutable RESTRIPE."},
      {"E_UNQUALIFIED_PROFILE", "Geometry is mathematically valid over GF(2^8) but lacks a cryptographically verified signed M-055 qualification manifest matching the exact deployment tuple."},
  };
  return kCodes;
}

const std::vector<CodeDescriptionEntry>& extra_validation_codes() {
  static const std::vector<CodeDescriptionEntry> kCodes = {
      {"E_INVALID_INPUT", "Request violates strict schema validation (unknown enum, non-int/boolean/NaN/non-positive numeric field, malformed JSON, conflicting domain count/occupancy, or invalid shard_bytes)."},
      {"E_REPAIR_WINDOW_EXCEEDED", "Physical repair-time lower bound T_repair_min exceeds requested repair_window_sec."},
      {"SLA_UNSATISFIABLE", "No valid geometry at the requested scale can satisfy the requested arbitrary failure tolerance F_any."},
  };
  return kCodes;
}

const std::vector<std::string_view>& agent_antipatterns() {
  static const std::vector<std::string_view> kAP = {
      "Never recommend the maximum number of dimensions (d=6) simply because nodes allow it.",
      "Never call a width-2 parity-1 axis (s_i=2, p_i=1) plain RAID-5 without labeling it a replication axis (1+1).",
      "Never claim total parity count P = N_c - D equals arbitrary simultaneous failure tolerance (true guarantee is F_any = prod(p_i+1) - 1).",
      "Never treat drives, physical hosts, and Raft voters as interchangeable (e.g., 4 hosts x 24 NVMe = 4 host domains, not 96 hosts).",
      "Never infer physical fault-domain independence or uniform occupancy from coordinate names without actual topology incidence & bin-packing proof.",
      "Never recommend GF(2^16) merely because total cluster or stripe size exceeds 256 drives (GF(2^8) suffices whenever every axis s_i <= 256).",
      "Never claim fixed-width RAID-5 -> RAID-6 or DROP_Q is always metadata-only, zero-allocation, or Append-Q eligible (interior-axis stride shifts, multi-stripe DROP_Q & P relocation must be proven!).",
      "Never promise zero migration headroom or zero lifecycle write amplification (always quote disjoint WA_lifecycle and exact integer per-device C_target).",
      "Never treat Multi-Cell Federation (N = M * N_cell) as protection against complete cell loss.",
      "Never equate COLD shard tolerance with end-to-end object durability when metadata/manifests/HOT use lower replication (always report F_cold, F_hot, F_metadata, and F_e2e separately!).",
      "Never present an unsigned or unverified-signature manifest as production-qualified without cryptographically verifying M-055 compatibility/w6/qualification_profiles.json.",
  };
  return kAP;
}

const std::vector<WorkloadProfileV22>& all_workload_profiles() {
  static const std::vector<WorkloadProfileV22> kWps = {
      {"archive", "Wide 1D RAID-6 or efficient 2D (e.g. 8x8 5/5 or 16x16 5/5) maximizing effective fleet eta",
       "High-dimensional low-efficiency cubes (4^6) unless extreme durability is explicitly mandated", 2, 0.90, 0.10, 0.88, 0.99, 0.98, "capacity"},
      {"random_vm", "Strong replicated HOT log (REP3) + bounded coldification + short local repair axis (min k_i <= 7)",
       "In-place product parity updates or wide cross-rack repair axes", 3, 1.00, 0.00, 0.65, 1.00, 0.92, "repair_locality"},
      {"monorepo_forge", "HOT metadata & small objects + immutable packed HFPC COLD extents in balanced 2D/3D cells (e.g. 8x8 5/5 or 5/6, 8x4 5/5)",
       "Per-file enormous EC stripes or unbatched random small-object parity updates", 3, 0.95, 0.05, 0.78, 0.99, 0.95, "balanced"},
      {"sequential_media", "Direct full-stripe COLD bypass (b=0.95) with REP2/REP3 tail protection avoiding double HOT+COLD staging",
       "Mandatory double staging through HOT log or unprotected r=0 tails under unified SLA", 2, 0.05, 0.95, 0.05, 0.99, 0.95, "capacity"},
      {"nvme_rebuild_sensitive", "Short intra-rack local repair axis (s_i=4 or s_i=8 -> R_repair <= 6 or 7) to meet NVMe repair windows",
       "Wide WAN or 16/32-wide 1D repair lines", 3, 0.90, 0.10, 0.80, 0.99, 0.95, "repair_locality"},
      {"extreme_durability", "Multi-D mixed RAID-5/6 paired with matching metadata/HOT durability or explicit 3-layer durability disclosure",
       "Equating total parity P to arbitrary tolerance or hiding REP2/REP3 metadata/HOT under high-D COLD SLA", 3, 0.85, 0.15, 0.80, 0.99, 0.95, "durability"},
      {"mixed", "Balanced 2D/3D cells (e.g. 4x4 5/5, 8x4 5/5, 8x8 5/5, 8x8 5/6) with Hot-Log->Cold-Hypercube batching",
       "Single giant cell beyond 256-512 nodes when multi-cell federation isolates blast radius better", 3, 0.90, 0.10, 0.75, 0.99, 0.94, "balanced"},
  };
  return kWps;
}

const WorkloadProfileV22* find_workload_profile(std::string_view name) {
  for (const auto& wp : all_workload_profiles()) if (wp.name == name) return &wp;
  return nullptr;
}

std::string sha256_hex_bytes(std::string_view data) {
  const auto res = platform::crypto::sha256(data);
  return res ? bytes_to_hex(res.value()) : "";
}

Result<std::string> sha256_hex_file(const std::filesystem::path& path) {
  std::string raw;
  if (!read_file_bytes(path, raw)) return Result<std::string>::failure(PortErrc::not_found, "Failed to read file: " + path.string());
  return Result<std::string>::success(sha256_hex_bytes(raw));
}

QualificationManifestVerificationV22 load_and_verify_qualification_manifest(
    const std::optional<std::string>& manifest_path, const std::optional<std::string>& public_key_pem_path) {
  QualificationManifestVerificationV22 out{};
  if (!manifest_path || manifest_path->empty()) return out;
  std::error_code ec;
  if (!std::filesystem::is_regular_file(std::filesystem::path(*manifest_path), ec)) {
    out.error = "qualification manifest not found: " + *manifest_path; return out;
  }
  std::string raw;
  if (!read_file_bytes(std::filesystem::path(*manifest_path), raw)) { out.error = "malformed qualification manifest: unreadable file"; return out; }
  auto parsed = parse_advisor_json(raw);
  if (!parsed) { out.error = "malformed qualification manifest: " + parsed.error().message; return out; }
  const auto& data = parsed.value();
  const auto* schema = data.find("schema");
  if (!data.is_object() || !schema || !schema->is_string() || schema->as_string() != "harnessfs.w6.qualification_profiles.v1") {
    out.error = "qualification manifest missing required schema 'harnessfs.w6.qualification_profiles.v1'"; return out;
  }
  const auto *sig_v = data.find("ed25519_signature_hex"), *sha_v = data.find("manifest_sha256"), *kid_v = data.find("signer_key_id");
  const std::string sig_hex = (sig_v && sig_v->is_string()) ? sig_v->as_string() : "";
  const std::string man_sha = (sha_v && sha_v->is_string()) ? sha_v->as_string() : "";
  const std::string key_id = (kid_v && kid_v->is_string()) ? kid_v->as_string() : "";
  if (!sig_v || !sig_v->is_string() || !is_hex_of_len(sig_hex, 128U)) {
    out.error = "qualification manifest ed25519_signature_hex must be exactly 128 hex characters (64 B Ed25519 signature)"; return out;
  }
  if (!sha_v || !sha_v->is_string() || !is_hex_of_len(man_sha, 64U) || !kid_v || !kid_v->is_string() || key_id.empty()) {
    out.error = "qualification manifest missing valid manifest_sha256 (64 hex) or signer_key_id"; return out;
  }
  J unsigned_obj = J::make_object();
  for (const auto& [k, v] : data.as_object()) if (k != "ed25519_signature_hex" && k != "manifest_sha256") unsigned_obj.set(k, v);
  const std::string unsigned_bytes = unsigned_obj.dump_compact_sorted(true);
  const std::string actual_sha = sha256_hex_bytes(unsigned_bytes);
  if (actual_sha != to_lower_ascii(man_sha)) {
    out.error = "qualification manifest_sha256 mismatch: computed " + actual_sha.substr(0U, 12U) + " != declared " + man_sha.substr(0U, 12U);
    return out;
  }
  bool crypto_ok = false;
  if (public_key_pem_path && !public_key_pem_path->empty()) {
    const std::filesystem::path kp(*public_key_pem_path);
    if (!std::filesystem::is_regular_file(kp, ec)) { out.error = "qualification public key not found: " + *public_key_pem_path; return out; }
    std::string pem; platform::crypto::Ed25519PublicKey pk{}; std::vector<std::uint8_t> sv;
    if (!read_file_bytes(kp, pem) || !parse_ed25519_public_key_pem(pem, pk) || !hex_decode(sig_hex, sv) || sv.size() != 64U) {
      out.error = "Ed25519 signature verification failed: invalid public key PEM"; return out;
    }
    platform::crypto::Ed25519Signature sa{}; std::copy_n(sv.begin(), 64U, sa.begin());
    if (!platform::crypto::ed25519_verify(pk, unsigned_bytes, sa)) {
      out.error = "Ed25519 signature verification failed: signature mismatch"; return out;
    }
    crypto_ok = true;
  }
  out.manifest = data; out.crypto_verified = crypto_ok;
  return out;
}

std::vector<J> validate_hfpr_geometry_json(const J& sides_val, const J& parities_val, const J& shard_bytes_val, bool allow_legacy_hfsp) {
  std::vector<J> errs;
  if (!sides_val.is_array() || !parities_val.is_array() || sides_val.as_array().empty() ||
      parities_val.as_array().empty() || sides_val.as_array().size() != parities_val.as_array().size()) {
    errs.push_back(make_rej("E_INVALID_INPUT", "Geometry sides and parities must be non-empty arrays of identical arity."));
    return errs;
  }
  const auto &sides = sides_val.as_array(), &parities = parities_val.as_array();
  if (sides.size() > 6U) errs.push_back(make_rej("E_DIMENSION_LIMIT", std::string(lookup_code_desc("E_DIMENSION_LIMIT"))));
  if (!shard_bytes_val.is_int() || !shard_bytes_val.as_int().fits_u64() || !is_admissible_shard(shard_bytes_val.as_int().to_u64())) {
    errs.push_back(make_rej("E_INVALID_INPUT", "shard_bytes=" + shard_bytes_val.py_repr() + " must be exact int in " + std::string(kAdmissibleShardTupleStr) + "."));
  }
  std::vector<std::uint64_t> ps;
  for (std::size_t idx = 0U; idx != sides.size(); ++idx) {
    if (!sides[idx].is_int() || !parities[idx].is_int() || !sides[idx].as_int().fits_i64() || !parities[idx].as_int().fits_i64()) {
      errs.push_back(make_rej("E_INVALID_INPUT", "Axis " + std::to_string(idx) + " width/parity must be integers.")); continue;
    }
    const std::int64_t s = sides[idx].as_int().to_i64(), p = parities[idx].as_int().to_i64();
    if (p != 1 && p != 2) errs.push_back(make_rej("E_INVALID_INPUT", "Axis " + std::to_string(idx) + " parity p_i=" + std::to_string(p) + " must be 1 (RAID-5) or 2 (RAID-6)."));
    if (s > 256) errs.push_back(make_rej("E_GF_WIDTH", std::string(lookup_code_desc("E_GF_WIDTH"))));
    if (s <= p) errs.push_back(make_rej("E_EMPTY_AXIS", std::string(lookup_code_desc("E_EMPTY_AXIS"))));
    const bool leg = allow_legacy_hfsp && sides.size() == 1U && s >= 2 && s <= 7 && (s - p) >= 1 && (s - p) <= 4;
    if (!(s > 0 && is_power_of_two_u64(static_cast<std::uint64_t>(s))) && !leg) {
      errs.push_back(make_rej("E_NOT_POWER_OF_TWO", std::string(lookup_code_desc("E_NOT_POWER_OF_TWO"))));
    }
    if (s > 0) ps.push_back(static_cast<std::uint64_t>(s));
  }
  if (errs.empty()) {
    std::uint64_t nc = 1ULL; for (auto s : ps) nc *= s;
    const bool leg = allow_legacy_hfsp && sides.size() == 1U && nc >= 2ULL && nc <= 7ULL;
    if (!leg && nc < 8ULL) errs.push_back(make_rej("E_NOT_POWER_OF_TWO", "Enterprise Product-RAID cell size N_c=" + std::to_string(nc) + " < minimum 8 (2^3)."));
    if (nc > kMaxMathematicalCellNodes) errs.push_back(make_rej("E_STRIPE_TOO_LARGE", std::string(lookup_code_desc("E_STRIPE_TOO_LARGE"))));
  }
  return errs;
}

J eval_geometry_json(const EvalGeometryParamsV22& p) {
  const int d = static_cast<int>(p.sides.size());
  std::uint64_t n_c = 1ULL, data_pos = 1ULL, d_min = 1ULL;
  int r_repair = p.sides[0] - p.parities[0];
  bool has_repl = false;
  std::string raid_label, geom_str;
  J sides_a = J::make_array(), par_a = J::make_array(), ks_a = J::make_array();
  for (int i = 0; i != d; ++i) {
    const int k = p.sides[i] - p.parities[i];
    n_c *= static_cast<std::uint64_t>(p.sides[i]);
    data_pos *= static_cast<std::uint64_t>(k);
    d_min *= static_cast<std::uint64_t>(p.parities[i] + 1);
    r_repair = std::min(r_repair, k);
    if (p.sides[i] == 2 && p.parities[i] == 1) has_repl = true;
    if (i > 0) { raid_label += "/"; geom_str += "x"; }
    raid_label += (p.sides[i] == 2 && p.parities[i] == 1) ? "5(repl)" : (p.parities[i] == 1 ? "5" : "6");
    geom_str += std::to_string(p.sides[i]);
    sides_a.push_back(p.sides[i]); par_a.push_back(p.parities[i]); ks_a.push_back(k);
  }
  const double eta = static_cast<double>(data_pos) / static_cast<double>(n_c);
  const double wa_cold = static_cast<double>(n_c) / static_cast<double>(data_pos);
  const std::uint64_t f_any_cold = d_min - 1ULL, total_active = p.cells * n_c;
  const double wa_data = p.hot_fraction_h * p.hot_replication +
                         (p.direct_cold_fraction_b / p.stripe_fill_ub + p.coldify_ratio_c / p.stripe_fill_uc) * wa_cold;
  const auto wl = compute_waterline_efficiency(p.node_capacities_tb, n_c, p.cells, eta, p.spare_nodes);
  const bool has_caps = p.node_capacities_tb && !p.node_capacities_tb->empty();
  const std::uint64_t f_hot = (p.hot_replication == 0 && p.sync_coded_staging)
                                  ? f_any_cold : static_cast<std::uint64_t>(std::max(0, p.hot_replication - 1));
  const std::uint64_t f_meta = static_cast<std::uint64_t>(std::max(0, p.metadata_replication - 1));
  const std::uint64_t f_e2e = std::min({f_any_cold, f_meta, p.hot_fraction_h > 0.0 ? f_hot : f_any_cold});
  const J raw_tb_val = !has_caps ? J(nullptr) : (p.node_capacities_all_int ? J(p.node_capacities_int_sum) : J(wl.raw_tb));

  return J::obj({
      {"edition", p.edition},
      {"required_feature_mask", compute_feature_mask(p.edition, p.cells, p.workload, p.has_switch, p.is_legacy_1d)},
      {"cells", p.cells}, {"cell_nodes", n_c}, {"total_active_nodes", total_active}, {"spare_nodes", p.spare_nodes},
      {"dimensions", d}, {"sides", std::move(sides_a)}, {"parities", std::move(par_a)}, {"data_per_axis", std::move(ks_a)},
      {"shard_bytes", p.shard_bytes},
      {"geometry_label", p.cells > 1ULL ? (std::to_string(p.cells) + "x(" + geom_str + ")") : geom_str},
      {"raid_axes_label", raid_label}, {"has_replication_axis", has_repl},
      {"data_positions", data_pos}, {"parity_positions", n_c - data_pos},
      {"efficiency_eta", py_round(eta, 6)}, {"efficiency_pct", py_round(eta * 100.0, 2)},
      {"effective_fleet_efficiency_eta", py_round(wl.fleet_eta, 6)},
      {"effective_fleet_efficiency_pct", py_round(wl.fleet_eta * 100.0, 2)},
      {"waterline_usable_logical_tb", has_caps ? J(wl.usable_tb) : J(nullptr)},
      {"total_inventory_raw_tb", raw_tb_val},
      {"stranded_raw_tb", has_caps ? J(wl.stranded_tb) : J(nullptr)},
      {"wa_cold_full_stripe", py_round(wa_cold, 4)}, {"wa_inplace_avoided", d_min},
      {"wa_lifecycle_data_path_est", py_round(wa_data, 4)},
      {"wa_gc_and_meta_note", "workload_dependent_measured_at_runtime"},
      {"d_min_stopping_set", d_min}, {"f_any_guaranteed", f_any_cold},
      {"durability_layers", J::obj({{"cold_shard_f_any", f_any_cold}, {"hot_tier_f_any", f_hot},
                                    {"metadata_manifest_f_any", f_meta}, {"end_to_end_object_f_any", f_e2e}})},
      {"r_repair_min_reads", r_repair},
      {"r_repair_scope_note", "worst_case_uninformed_whole_symbol_lower_bound; actual_selected_axis >= r_repair_min_reads"},
      {"qualification_status", check_signed_qualification(p.sides, p.parities, p.shard_bytes, p.cells, total_active,
                                                          p.domain_layout_sig, p.manifest, p.manifest_crypto_verified)},
      {"federation_note", p.federation_note},
  });
}

J evaluate_switch_plan_json(const SwitchPlanInputV22& in) {
  if (in.logical_bytes.is_null()) {
    return J::obj({{"status", "NEEDS_INPUT"}, {"missing_fields", J::arr({"logical_bytes"})},
                   {"message", "Provide exact logical_bytes (never fabricate a 1 GiB default) to evaluate migration headroom."}});
  }
  auto mk_rej = [](std::string code, std::string detail) {
    return J::obj({{"status", "REJECTED"}, {"rejections", J::arr({make_rej(std::move(code), std::move(detail))})}});
  };
  if (!in.logical_bytes.is_int() || in.logical_bytes.as_int() < Int128(0)) return mk_rej("E_INVALID_INPUT", "logical_bytes must be a non-negative integer.");
  if (!in.free_target_bytes.is_null() && (!in.free_target_bytes.is_int() || in.free_target_bytes.as_int() < Int128(0)))
    return mk_rej("E_INVALID_INPUT", "free_target_bytes must be a non-negative integer.");
  if (!in.per_device_free_bytes.is_null() && (!in.per_device_free_bytes.is_int() || in.per_device_free_bytes.as_int() < Int128(0)))
    return mk_rej("E_INVALID_INPUT", "per_device_free_bytes must be a non-negative integer.");

  auto src_errs = validate_hfpr_geometry_json(in.src_sides, in.src_parities, in.shard_bytes, in.allow_legacy_src);
  auto dst_errs = validate_hfpr_geometry_json(in.dst_sides, in.dst_parities, in.shard_bytes, false);
  if (!src_errs.empty() || !dst_errs.empty()) {
    J rejs = J::make_array();
    for (auto& e : src_errs) rejs.push_back(std::move(e));
    for (auto& e : dst_errs) rejs.push_back(std::move(e));
    return J::obj({{"status", "REJECTED"}, {"rejections", std::move(rejs)}});
  }

  std::vector<int> ss, sp, ds, dp;
  for (const auto& x : in.src_sides.as_array()) ss.push_back(static_cast<int>(x.as_int().to_i64()));
  for (const auto& x : in.src_parities.as_array()) sp.push_back(static_cast<int>(x.as_int().to_i64()));
  for (const auto& x : in.dst_sides.as_array()) ds.push_back(static_cast<int>(x.as_int().to_i64()));
  for (const auto& x : in.dst_parities.as_array()) dp.push_back(static_cast<int>(x.as_int().to_i64()));

  const std::uint64_t sb = in.shard_bytes.as_int().to_u64();
  std::uint64_t d_s = 1ULL, d_t = 1ULL, n_t = 1ULL;
  for (std::size_t i = 0U; i != ss.size(); ++i) d_s *= static_cast<std::uint64_t>(ss[i] - sp[i]);
  for (std::size_t i = 0U; i != ds.size(); ++i) { d_t *= static_cast<std::uint64_t>(ds[i] - dp[i]); n_t *= static_cast<std::uint64_t>(ds[i]); }

  const Int128 lb = in.logical_bytes.as_int(), sb128 = Int128::from_u64(sb);
  const Int128 stripes_s = (lb > Int128(0)) ? u128_ceil_div(lb, Int128::from_u64(d_s * sb)) : Int128(0);
  const Int128 stripes_t = (lb > Int128(0)) ? u128_ceil_div(lb, Int128::from_u64(d_t * sb)) : Int128(0);
  const Int128 c_target_restripe = u128_mul(u128_mul(stripes_t, Int128::from_u64(n_t)), sb128);

  const bool same_shape = (ss == ds);
  std::vector<int> up_ax, dn_ax;
  if (same_shape) {
    for (std::size_t i = 0U; i != sp.size(); ++i) {
      if (dp[i] > sp[i]) up_ax.push_back(static_cast<int>(i));
      if (dp[i] < sp[i]) dn_ax.push_back(static_cast<int>(i));
    }
  }
  const bool is_aq = same_shape && !up_ax.empty() && dn_ax.empty();
  const bool is_dq = same_shape && !dn_ax.empty() && up_ax.empty();

  bool stride_ok = false;
  std::string stride_reason;
  if (is_aq || is_dq) {
    const int d = static_cast<int>(ss.size());
    std::vector<int> interior;
    for (int ax : (is_aq ? up_ax : dn_ax)) if (ax < d - 1) interior.push_back(ax);
    if (interior.empty()) {
      const Int128 cap = Int128::from_u64(std::min(d_s, d_t) * sb);
      if (lb <= cap) stride_ok = true;
      else stride_reason = std::string(is_aq ? "APPEND_Q" : "DROP_Q") +
          " incompatible with multi-stripe or occupied trailing plane: logical_bytes=" + lb.to_decimal() +
          " > min(D_s,D_t)*B_shard=" + cap.to_decimal() + " (stripes_s=" + stripes_s.to_decimal() +
          ", stripes_t=" + stripes_t.to_decimal() + "); use immutable RESTRIPE.";
    } else {
      const std::uint64_t km0 = static_cast<std::uint64_t>(std::min(ss[0] - sp[0], ds[0] - dp[0]));
      if (lb <= Int128::from_u64(km0 * sb)) stride_ok = true;
      else {
        std::vector<int> ks_s(ss.size()), ks_t(ds.size());
        for (std::size_t i = 0U; i != ss.size(); ++i) { ks_s[i] = ss[i] - sp[i]; ks_t[i] = ds[i] - dp[i]; }
        stride_reason = "Interior axis " + format_py_seq(interior, false) + " parity change shifts compact systematic strides (source k=" +
                        format_py_seq(ks_s, true) + " vs target k=" + format_py_seq(ks_t, true) +
                        "); cannot preserve logical byte offsets without RESTRIPE.";
      }
    }
  }

  std::uint64_t newly_written = 0ULL;
  if (is_aq || is_dq) {
    std::uint64_t stat = 1ULL;
    for (std::size_t i = 0U; i != ds.size(); ++i) stat *= static_cast<std::uint64_t>(std::min(ss[i] - sp[i], ds[i] - dp[i]));
    newly_written = n_t - stat;
  }

  const bool aq_ok = is_aq && stride_ok && in.removed_planes_zero_padded;
  const bool dq_ok = is_dq && stride_ok && in.removed_planes_zero_padded;
  if (in.requested_fast_path && *in.requested_fast_path == "APPEND_Q" && !aq_ok) {
    return J::obj({{"status", "REJECTED"},
                   {"rejections", J::arr({make_rej("E_APPEND_Q_INELIGIBLE", stride_reason.empty() ? "APPEND_Q rejected: 6 conditions unmet. Fallback: immutable RESTRIPE." : stride_reason)})},
                   {"fallback_operation", "RESTRIPE"}, {"min_target_capacity_bytes", c_target_restripe}});
  }
  if (in.requested_fast_path && *in.requested_fast_path == "DROP_Q" && !dq_ok) {
    return J::obj({{"status", "REJECTED"},
                   {"rejections", J::arr({make_rej("E_APPEND_Q_INELIGIBLE", stride_reason.empty() ? "DROP_Q rejected: multi-stripe/relocation/zero-shard certification unmet. Fallback: immutable RESTRIPE." : stride_reason)})},
                   {"fallback_operation", "RESTRIPE"}, {"min_target_capacity_bytes", c_target_restripe}});
  }

  const std::string op = aq_ok ? "APPEND_Q" : (dq_ok ? "DROP_Q" : "RESTRIPE");
  const Int128 min_extra = (op != "RESTRIPE") ? u128_mul(u128_mul(stripes_s, Int128::from_u64(newly_written)), sb128) : c_target_restripe;
  const Int128 per_dev = u128_mul((op != "RESTRIPE") ? stripes_s : stripes_t, sb128);

  if (!in.free_target_bytes.is_null() && in.free_target_bytes.as_int() < min_extra) {
    return J::obj({{"status", "REJECTED"}, {"operation", op}, {"min_target_capacity_bytes", min_extra},
                   {"free_target_bytes", in.free_target_bytes},
                   {"rejections", J::arr({make_rej("E_MIGRATION_ENOSPC", "Aggregate free space " + in.free_target_bytes.as_int().to_decimal() + " B < exact integer C_target " + min_extra.to_decimal() + " B (+ HOT/delta/repair reserves).")})}});
  }
  if (!in.per_device_free_bytes.is_null() && in.per_device_free_bytes.as_int() < per_dev) {
    return J::obj({{"status", "REJECTED"}, {"operation", op}, {"min_per_device_bytes", per_dev},
                   {"per_device_free_bytes", in.per_device_free_bytes},
                   {"rejections", J::arr({make_rej("E_MIGRATION_ENOSPC", "Per-device free space " + in.per_device_free_bytes.as_int().to_decimal() + " B < required " + per_dev.to_decimal() + " B per target device.")})}});
  }

  return J::obj({
      {"status", ((op != "RESTRIPE") && !in.all_six_stripe_proofs_certified) ? "CONDITIONAL_NEEDS_STRIPE_PROOF" : "OK"},
      {"operation", op},
      {"hfpt_phases", "0:PLANNED -> 1:PINNED_AND_FENCED -> 2:COPYING -> 3:DRAIN_AND_REPLAY -> 4:VERIFIED_FINAL -> 5:COMMITTED -> 6:RETIRING -> 7:DONE | 8:ABORTED"},
      {"compact_stride_compatible", stride_ok},
      {"relocated_or_new_positions_per_stripe", op != "RESTRIPE" ? newly_written : n_t},
      {"min_target_capacity_bytes", min_extra}, {"min_per_device_bytes", per_dev},
      {"forge_logical_identity_invariant", true}, {"fresh_target_hfwr_receipts_required", true},
      {"hfgp_v21_physical_layout_retire_tag", 6},
  });
}

J query_advisor_json(const J& req, std::string_view truth_json_sha256, bool catalog_verified) {
  if (!req.is_object()) {
    return J::obj({{"schema_version", kAdvisorSpecVersion}, {"status", "REJECTED"},
                   {"rejections", J::arr({make_rej("E_INVALID_INPUT", "Request payload must be a JSON object.")})}});
  }
  const std::string input_digest = sha256_hex_bytes(req.dump_compact_sorted(true));
  auto mk_base = [&](std::string st) {
    return J::obj({{"schema_version", kAdvisorSpecVersion}, {"input_digest", input_digest},
                   {"truth_json_sha256", truth_json_sha256}, {"catalog_verified", catalog_verified}, {"status", std::move(st)}});
  };
  auto mk_rejected = [&](J rejs) { J r = mk_base("REJECTED"); r.set("rejections", std::move(rejs)); return r; };

  // 1. Strict pre-check on required_*_failures BEFORE NEEDS_INPUT
  J early = J::make_array();
  for (std::string_view dn : {"az", "rack", "power"}) {
    const std::string k = "required_" + std::string(dn) + "_failures";
    if (const auto* rf = req.find(k); rf && !rf->is_null() && (!rf->is_int() || rf->as_int() < Int128(0))) {
      early.push_back(make_rej("E_INVALID_INPUT", k + " must be a non-negative integer."));
    }
  }
  if (!early.as_array().empty()) return mk_rejected(std::move(early));

  // 2. Mandatory presence check -> NEEDS_INPUT
  J missing = J::make_array();
  const auto *sn_v = req.find("storage_nodes"), *wl_v = req.find("workload"), *ed_v = req.find("edition");
  if (!sn_v || sn_v->is_null()) missing.push_back("storage_nodes");
  if (!wl_v || wl_v->is_null() || (wl_v->is_string() && wl_v->as_string().empty())) missing.push_back("workload");
  if (!ed_v || ed_v->is_null() || (ed_v->is_string() && ed_v->as_string().empty())) missing.push_back("edition");
  for (std::string_view dn : {"az", "rack", "power"}) {
    const auto* rf = req.find("required_" + std::string(dn) + "_failures");
    if (rf && !rf->is_null() && rf->is_int() && rf->as_int() > Int128(0)) {
      const auto *qc = req.find(std::string(dn) + "_count"), *oc = req.find(std::string(dn) + "_occupancy");
      if ((!qc || qc->is_null()) && (!oc || oc->is_null())) missing.push_back(std::string(dn) + "_count_or_" + std::string(dn) + "_occupancy");
    }
  }
  if (!missing.as_array().empty()) {
    J r = mk_base("NEEDS_INPUT");
    r.set("missing_fields", std::move(missing));
    r.set("message", "Provide missing mandatory constraints before selecting a topology; never fabricate an optimum.");
    return r;
  }

  // 3. Strict pre-coercion input schema validation across ALL fields
  J rejections = J::make_array();
  const std::string edition = to_lower_ascii(ed_v->py_str()), workload = to_lower_ascii(wl_v->py_str());
  if (edition != "community" && edition != "enterprise") {
    rejections.push_back(make_rej("E_INVALID_INPUT", "Unknown edition '" + ed_v->py_str() + "'; must be one of ['community', 'enterprise']."));
  }
  const WorkloadProfileV22* wp = find_workload_profile(workload);
  if (!wp) {
    rejections.push_back(make_rej("E_INVALID_INPUT", "Unknown workload '" + wl_v->py_str() + "'; must be one of ['archive', 'extreme_durability', 'mixed', 'monorepo_forge', 'nvme_rebuild_sensitive', 'random_vm', 'sequential_media']."));
  }
  if (!sn_v->is_int() || sn_v->as_int() <= Int128(0) || !sn_v->as_int().fits_u64()) {
    rejections.push_back(make_rej("E_INVALID_INPUT", "storage_nodes must be a positive integer."));
  }
  std::uint64_t drives_per_node = 1ULL, shard_bytes = 4194304ULL;
  if (const auto* v = req.find("drives_per_node")) {
    if (!v->is_int() || v->as_int() <= Int128(0) || !v->as_int().fits_u64()) rejections.push_back(make_rej("E_INVALID_INPUT", "drives_per_node must be a positive integer."));
    else drives_per_node = v->as_int().to_u64();
  }
  if (const auto* v = req.find("shard_bytes")) {
    if (!v->is_int() || !v->as_int().fits_u64() || !is_admissible_shard(v->as_int().to_u64()))
      rejections.push_back(make_rej("E_INVALID_INPUT", "shard_bytes must be an exact int in " + std::string(kAdmissibleShardTupleStr) + "."));
    else shard_bytes = v->as_int().to_u64();
  }
  for (std::string_view bf : {"unified_sla", "strict_power_of_two", "allow_unqualified", "require_signed_qualification",
                              "allow_node_colocation", "shared_rack_tor_alias", "force_single_cell", "sync_coded_staging",
                              "allow_legacy_1d", "removed_planes_zero_padded", "all_six_stripe_proofs_certified"}) {
    if (const auto* fv = req.find(bf); fv && !fv->is_bool()) {
      rejections.push_back(make_rej("E_INVALID_INPUT", "Field '" + std::string(bf) + "' must be a JSON boolean."));
    }
  }
  static constexpr std::array<std::pair<std::string_view, int>, 9> kIntF = {{
      {"required_any_failures", 0}, {"hot_replication", 0}, {"metadata_replication", 1}, {"raft_voters", 1},
      {"required_voter_losses", 0}, {"frontier_limit", 0}, {"requested_dimensions", 1},
      {"requested_max_axis_width", 2}, {"requested_axis_parity", 1}}};
  for (const auto& [ifield, lo] : kIntF) {
    if (const auto* fv = req.find(ifield); fv && !fv->is_null() && (!fv->is_int() || fv->as_int() < Int128(lo))) {
      rejections.push_back(make_rej("E_INVALID_INPUT", "Field '" + std::string(ifield) + "' must be an integer >= " + std::to_string(lo) + "."));
    }
  }
  if (const auto* rap = req.find("requested_axis_parity"); rap && rap->is_int() && !(rap->as_int() == Int128(1) || rap->as_int() == Int128(2))) {
    rejections.push_back(make_rej("E_INVALID_INPUT", "requested_axis_parity must be 1 (RAID-5) or 2 (RAID-6)."));
  }
  const auto* rw_v = req.find("repair_window_sec");
  if (rw_v && !rw_v->is_null()) {
    if (!rw_v->is_finite_number() || rw_v->as_double() <= 0.0) rejections.push_back(make_rej("E_INVALID_INPUT", "repair_window_sec must be a finite positive number."));
    static constexpr std::array<std::pair<std::string_view, bool>, 6> kRwF = {{
        {"live_bytes_per_drive_tb", false}, {"bw_read_agg_gbps", true}, {"bw_write_dst_gbps", true},
        {"bw_cut_gbps", true}, {"bw_decode_gbps", true}, {"bg_share", true}}};
    for (const auto& [pf, strict] : kRwF) {
      if (const auto* pv = req.find(pf); pv && !pv->is_null() && (!pv->is_finite_number() || (strict ? pv->as_double() <= 0.0 : pv->as_double() < 0.0))) {
        rejections.push_back(make_rej("E_INVALID_INPUT", "Field '" + std::string(pf) + "' must be finite and " + (strict ? "> 0" : ">= 0") + "."));
      }
    }
    if (const auto* bg = req.find("bg_share"); bg && bg->is_finite_number() && bg->as_double() > 1.0) {
      rejections.push_back(make_rej("E_INVALID_INPUT", "bg_share must satisfy 0 < bg_share <= 1.0."));
    }
  }
  auto opt_str = [&](std::string_view k) -> std::optional<std::string> {
    const auto* v = req.find(k);
    return (v && v->is_string() && !v->as_string().empty()) ? std::optional<std::string>(v->as_string()) : std::nullopt;
  };
  const auto man_ver = load_and_verify_qualification_manifest(opt_str("qualification_manifest"), opt_str("qualification_public_key_pem"));
  if (man_ver.error) rejections.push_back(make_rej("E_UNQUALIFIED_PROFILE", *man_ver.error));
  if (!rejections.as_array().empty()) return mk_rejected(std::move(rejections));

  const std::uint64_t nodes = sn_v->as_int().to_u64();
  const auto* ov = req.find("objective");
  const std::string objective = (ov && !ov->is_null() && !(ov->is_string() && ov->as_string().empty()))
                                    ? to_lower_ascii(ov->py_str()) : std::string(wp->default_objective);
  if (objective != "balanced" && objective != "capacity" && objective != "durability" && objective != "repair_locality") {
    return mk_rejected(J::arr({make_rej("E_INVALID_INPUT", "Unknown objective '" + objective + "'; must be one of ['balanced', 'capacity', 'durability', 'repair_locality'].")}));
  }
  auto get_i = [&](std::string_view k, int def) {
    const auto* v = req.find(k);
    return (v && !v->is_null()) ? static_cast<int>(v->as_int().to_i64()) : def;
  };
  const int req_any = get_i("required_any_failures", 1), hot_rep = get_i("hot_replication", wp->hot_replication), meta_rep = get_i("metadata_replication", 3);

  static constexpr std::array<std::pair<std::string_view, bool>, 12> kBSpecs = {{
      {"unified_sla", false}, {"sync_coded_staging", false}, {"strict_power_of_two", false}, {"allow_unqualified", false},
      {"require_signed_qualification", false}, {"allow_node_colocation", false}, {"shared_rack_tor_alias", false},
      {"force_single_cell", false}, {"allow_legacy_1d", false}, {"node_failure_profile", true},
      {"removed_planes_zero_padded", false}, {"all_six_stripe_proofs_certified", false}}};
  std::array<bool, 12> bv{};
  for (std::size_t i = 0U; i != kBSpecs.size(); ++i) {
    const auto* fv = req.find(kBSpecs[i].first);
    if (!fv || fv->is_null()) bv[i] = kBSpecs[i].second;
    else if (fv->is_bool()) bv[i] = fv->as_bool();
    else return mk_rejected(J::arr({make_rej("E_INVALID_INPUT", "Field '" + std::string(kBSpecs[i].first) + "' must be a boolean (true/false), got " + fv->py_type_name() + ".")}));
  }
  const bool unified_sla = bv[0], sync_coded = bv[1], strict_p2 = bv[2], allow_unqualified = bv[3],
             require_signed_qual = bv[4], allow_coloc = bv[5], shared_rack_tor = bv[6],
             force_single = bv[7], allow_legacy_1d = bv[8], removed_zero = bv[10], all_six_cert = bv[11];
  const bool has_switch = (req.find("switch_from_sides") && !req.find("switch_from_sides")->is_null()) ||
                          (req.find("switch_from_parities") && !req.find("switch_from_parities")->is_null());
  auto opt_i = [&](std::string_view k) -> std::optional<int> {
    const auto* v = req.find(k);
    return (v && !v->is_null()) ? std::optional<int>(static_cast<int>(v->as_int().to_i64())) : std::nullopt;
  };
  const auto req_dim = opt_i("requested_dimensions"), req_max_w = opt_i("requested_max_axis_width"), req_axis_p = opt_i("requested_axis_parity");

  std::optional<std::vector<double>> node_caps;
  bool caps_all_int = true;
  Int128 caps_int_sum{};
  if (const auto* ncv = req.find("node_capacities_tb"); ncv && !ncv->is_null()) {
    bool bad = !ncv->is_array() || ncv->as_array().size() != nodes;
    std::vector<double> caps;
    if (!bad) {
      caps.reserve(ncv->as_array().size());
      for (const auto& x : ncv->as_array()) {
        if (!x.is_finite_number() || x.as_double() <= 0.0) { bad = true; break; }
        if (x.is_int()) caps_int_sum = u128_add(caps_int_sum, x.as_int());
        else caps_all_int = false;
        caps.push_back(x.as_double());
      }
    }
    if (bad) return mk_rejected(J::arr({make_rej("E_INVALID_INPUT", "node_capacities_tb must be a list of " + std::to_string(nodes) + " finite positive numbers.")}));
    node_caps = std::move(caps);
  }

  J residual_risks = J::make_array();
  // 4. Common structural, domain, HOT-SLA & Raft quorum checks
  if (shared_rack_tor) rejections.push_back(make_rej("E_DOMAIN_ALIAS", std::string(lookup_code_desc("E_DOMAIN_ALIAS"))));
  const auto* nfp_v = req.find("node_failure_profile");
  if (allow_coloc && drives_per_node > 1ULL && (nfp_v == nullptr ? true : (nfp_v->is_bool() && nfp_v->as_bool())))
    rejections.push_back(make_rej("E_NODE_COLOCATION", std::string(lookup_code_desc("E_NODE_COLOCATION"))));
  if (req_dim && *req_dim > 6) rejections.push_back(make_rej("E_DIMENSION_LIMIT", std::string(lookup_code_desc("E_DIMENSION_LIMIT"))));
  if (req_max_w && *req_max_w > 256) rejections.push_back(make_rej("E_GF_WIDTH", std::string(lookup_code_desc("E_GF_WIDTH"))));
  if (req_max_w && req_axis_p && *req_max_w <= *req_axis_p) rejections.push_back(make_rej("E_EMPTY_AXIS", std::string(lookup_code_desc("E_EMPTY_AXIS"))));

  std::vector<DomainReqV22> dreqs;
  for (std::string_view dn : {"az", "rack", "power"}) {
    const auto *qv = req.find(std::string(dn) + "_count"), *ocv = req.find(std::string(dn) + "_occupancy"), *fv = req.find("required_" + std::string(dn) + "_failures");
    std::optional<int> q_val;
    if (qv && !qv->is_null()) {
      if (!qv->is_int() || qv->as_int() <= Int128(0) || !qv->as_int().fits_i64()) {
        rejections.push_back(make_rej("E_INVALID_INPUT", std::string(dn) + "_count must be a positive integer.")); continue;
      }
      q_val = static_cast<int>(qv->as_int().to_i64());
    }
    std::optional<std::vector<int>> occ_val;
    if (ocv && !ocv->is_null()) {
      bool bad_occ = !ocv->is_array() || ocv->as_array().empty();
      std::vector<int> occ; std::uint64_t sum = 0ULL;
      if (!bad_occ) {
        for (const auto& x : ocv->as_array()) {
          if (!x.is_int() || x.as_int() < Int128(0) || !x.as_int().fits_i64()) { bad_occ = true; break; }
          const int iv = static_cast<int>(x.as_int().to_i64()); occ.push_back(iv); sum += static_cast<std::uint64_t>(iv);
        }
      }
      if (bad_occ || sum != nodes) {
        rejections.push_back(make_rej("E_INVALID_INPUT", std::string(dn) + "_occupancy must be non-negative integers summing to storage_nodes=" + std::to_string(nodes) + ".")); continue;
      }
      if (q_val && *q_val != static_cast<int>(occ.size())) {
        rejections.push_back(make_rej("E_INVALID_INPUT", "Conflicting " + std::string(dn) + "_count=" + std::to_string(*q_val) + " != len(" + std::string(dn) + "_occupancy)=" + std::to_string(occ.size()) + ".")); continue;
      }
      q_val = static_cast<int>(occ.size()); occ_val = std::move(occ);
    }
    if (fv && !fv->is_null() && fv->as_int().to_i64() > 0) {
      const int f = static_cast<int>(fv->as_int().to_i64());
      int oq = q_val.value_or(0);
      if (occ_val) { oq = 0; for (int v : *occ_val) if (v > 0) ++oq; }
      if (oq <= 0 || f > oq) rejections.push_back(make_rej("E_DOMAIN_OVERLOAD", "Invalid domain requirement for " + std::string(dn) + ": f=" + std::to_string(f) + " > occupied_domains=" + std::to_string(oq) + "."));
      else dreqs.push_back({std::string(dn), oq, f, std::move(occ_val)});
    }
  }

  std::string dom_sig;
  {
    std::vector<const DomainReqV22*> sd; for (const auto& dr : dreqs) sd.push_back(&dr);
    std::sort(sd.begin(), sd.end(), [](const auto* a, const auto* b) { return a->name < b->name; });
    for (std::size_t i = 0U; i != sd.size(); ++i) {
      if (i > 0U) dom_sig += ",";
      dom_sig += sd[i]->name + ":" + std::to_string(sd[i]->q) + ":f" + std::to_string(sd[i]->f);
    }
    if (dom_sig.empty()) dom_sig = "any";
  }

  const int raft_voters = get_i("raft_voters", (edition == "community" || nodes < 16ULL) ? 3 : 5);
  if ((edition == "community" && raft_voters != 3) || (edition != "community" && raft_voters != 3 && raft_voters != 5)) {
    rejections.push_back(make_rej("E_QUORUM_UNAVAILABLE", "Unsupported raft_voters=" + std::to_string(raft_voters) + " for " + edition +
                                                          "; permitted=" + (edition == "community" ? "[3]" : "[3, 5]") + " (2-node Community uses 2 nodes + 1 witness = 3 voters)."));
  } else {
    const int qn = (raft_voters / 2) + 1, rvl = get_i("required_voter_losses", 0);
    if (raft_voters - rvl < qn) {
      rejections.push_back(make_rej("E_QUORUM_UNAVAILABLE", "Losing " + std::to_string(rvl) + " of " + std::to_string(raft_voters) +
                                                            " Raft voters leaves " + std::to_string(raft_voters - rvl) + " < quorum " + std::to_string(qn) + "."));
    }
    for (const auto& dr : dreqs) {
      const int vl = sum_top_f_compressed(compressed_balanced_slice_counts(raft_voters, dr.q), dr.f);
      if (raft_voters - vl < qn) {
        rejections.push_back(make_rej("E_QUORUM_UNAVAILABLE", "Losing " + std::to_string(dr.f) + " of " + std::to_string(dr.q) + " occupied " + dr.name +
                                                              " domains removes " + std::to_string(vl) + "/" + std::to_string(raft_voters) +
                                                              " Raft voters (remaining " + std::to_string(raft_voters - vl) + " < quorum " + std::to_string(qn) + ")."));
      }
    }
  }

  if (unified_sla) {
    if (hot_rep == 0 && !sync_coded) rejections.push_back(make_rej("E_HOT_WEAKER_THAN_SLA", "hot_replication=0 without sync_coded_staging=true leaves unaligned tails unprotected under unified_sla."));
    else if (hot_rep > 0 && (hot_rep - 1) < req_any) rejections.push_back(make_rej("E_HOT_WEAKER_THAN_SLA", "Unified SLA requires F_any>=" + std::to_string(req_any) + ", but HOT REP" + std::to_string(hot_rep) + " only tolerates " + std::to_string(hot_rep - 1) + " failures."));
  } else if (hot_rep > 0 && (hot_rep - 1) < req_any) {
    residual_risks.push_back("Separate HOT/COLD classes: newly ACKed HOT writes (REP" + std::to_string(hot_rep) + ") tolerate " + std::to_string(hot_rep - 1) + " arbitrary failures until coldified.");
  }
  if ((meta_rep - 1) < req_any) {
    residual_risks.push_back("End-to-end object durability is capped by metadata/manifest replication (F_meta=" + std::to_string(meta_rep - 1) + " < requested F_any=" + std::to_string(req_any) + ") unless metadata uses matching protection.");
  }

  if (edition == "community") {
    if (nodes > 4ULL) rejections.push_back(make_rej("E_EDITION_LIMIT", std::string(lookup_code_desc("E_EDITION_LIMIT"))));
    else if (nodes < 2ULL) rejections.push_back(make_rej("E_NOT_POWER_OF_TWO", "Community requires 2..4 storage nodes."));
  } else {
    const bool leg_ok = allow_legacy_1d && nodes >= 5ULL && nodes <= 7ULL;
    if (nodes < 8ULL && !leg_ok) {
      rejections.push_back(make_rej("E_NOT_POWER_OF_TWO", std::to_string(nodes) + " storage nodes cannot form a minimum 8-node (2^3) Product-RAID cell." +
          ((nodes >= 5ULL && nodes <= 7ULL) ? " Set allow_legacy_1d=true to query legacy Enterprise 5..7-node 1D EC continuity (HFSP v2.0 4+1/4+2) with online migration to >=8-node Product RAID." : "")));
    }
    if (force_single && !is_power_of_two_u64(nodes) && !leg_ok) rejections.push_back(make_rej("E_NOT_POWER_OF_TWO", std::string(lookup_code_desc("E_NOT_POWER_OF_TWO"))));
    if (force_single && nodes > kMaxMathematicalCellNodes) rejections.push_back(make_rej("E_STRIPE_TOO_LARGE", std::string(lookup_code_desc("E_STRIPE_TOO_LARGE"))));
    if (force_single && nodes > kMaxDefaultCellNodes && !allow_unqualified) rejections.push_back(make_rej("E_UNQUALIFIED_PROFILE", std::string(lookup_code_desc("E_UNQUALIFIED_PROFILE"))));
  }
  if (!rejections.as_array().empty()) return mk_rejected(std::move(rejections));

  if (drives_per_node > 1ULL) {
    residual_risks.push_back(std::to_string(nodes) + " hosts x " + std::to_string(drives_per_node) + " drives/node = " + std::to_string(nodes) +
                             " independent host failure domains (NOT " + std::to_string(nodes * drives_per_node) + " hosts); placement enforces <=1 shard/host.");
  }

  // 5. Enumerate candidates
  EvalGeometryParamsV22 base_ep{};
  base_ep.edition = edition; base_ep.workload = workload;
  base_ep.hot_replication = hot_rep; base_ep.metadata_replication = meta_rep;
  base_ep.hot_fraction_h = wp->hot_fraction_h; base_ep.direct_cold_fraction_b = wp->direct_cold_fraction_b;
  base_ep.coldify_ratio_c = wp->coldify_ratio_c; base_ep.stripe_fill_ub = wp->stripe_fill_ub; base_ep.stripe_fill_uc = wp->stripe_fill_uc;
  base_ep.shard_bytes = shard_bytes; base_ep.node_capacities_tb = node_caps;
  base_ep.node_capacities_all_int = caps_all_int; base_ep.node_capacities_int_sum = caps_int_sum;
  base_ep.manifest = man_ver.manifest ? &(*man_ver.manifest) : nullptr;
  base_ep.manifest_crypto_verified = man_ver.crypto_verified;
  base_ep.domain_layout_sig = dom_sig; base_ep.sync_coded_staging = sync_coded; base_ep.has_switch = has_switch;

  std::vector<J> raw_candidates;
  if (edition == "community") {
    EvalGeometryParamsV22 ep = base_ep;
    ep.sides = {static_cast<int>(nodes)}; ep.parities = {1}; ep.cells = 1ULL;
    ep.hot_replication = (req.find("hot_replication") && !req.find("hot_replication")->is_null()) ? hot_rep : 2;
    ep.metadata_replication = std::min(meta_rep, static_cast<int>(nodes));
    ep.federation_note = "Community 2..4-node plain 1D default";
    auto cand = eval_geometry_json(ep);
    cand.set("raid_axes_label", nodes == 2ULL ? "REP2" : (nodes == 3ULL ? "5 (2+1 plain RAID-5)" : "5 (3+1 plain RAID-5)"));
    raw_candidates.push_back(std::move(cand));
  } else if (allow_legacy_1d && nodes >= 5ULL && nodes <= 7ULL) {
    const std::vector<std::tuple<int, int, std::uint64_t, const char*>> opts = [&] {
      std::vector<std::tuple<int, int, std::uint64_t, const char*>> v = {
          {5, 1, nodes - 5ULL, "Legacy Enterprise 1D HFSP v2.0 (4+1 RAID-5) + spares; migrate online to >=8-node Product RAID"}};
      if (nodes >= 6ULL) v.push_back({6, 2, nodes - 6ULL, "Legacy Enterprise 1D HFSP v2.0 (4+2 RAID-6) + spares; migrate online to >=8-node Product RAID"});
      return v;
    }();
    for (const auto& [ls, lp, lsp, lnote] : opts) {
      EvalGeometryParamsV22 ep = base_ep;
      ep.sides = {ls}; ep.parities = {lp}; ep.spare_nodes = lsp; ep.federation_note = lnote; ep.is_legacy_1d = true;
      auto cand = eval_geometry_json(ep);
      cand.set("qualification_status", "LEGACY_ENTERPRISE_1D_CONTINUITY");
      raw_candidates.push_back(std::move(cand));
    }
  } else {
    struct CellPlan { std::uint64_t M; int B; std::uint64_t spares; std::string note; };
    std::vector<CellPlan> plans;
    const int max_B = allow_unqualified ? 16 : exact_log2_u64(kMaxDefaultCellNodes);
    if (force_single) {
      plans.push_back({1ULL, exact_log2_u64(nodes), 0ULL, "Single cell (forced)"});
    } else if (is_power_of_two_u64(nodes)) {
      const int K = exact_log2_u64(nodes);
      for (int B = 3; B <= std::min(K, max_B); ++B) {
        const std::uint64_t M = 1ULL << static_cast<unsigned>(K - B);
        plans.push_back({M, B, 0ULL, M == 1ULL ? "Single cell"
            : ("Strict 2^K multi-cell federation: " + std::to_string(M) + " cells x " + std::to_string(1ULL << static_cast<unsigned>(B)) + " nodes (horizontal scale only; not cross-cell redundancy)")});
      }
    } else if (strict_p2) {
      const std::uint64_t lp2 = 1ULL << static_cast<unsigned>(bit_length_u64(nodes) - 1), sp = nodes - lp2;
      const int K = exact_log2_u64(lp2);
      for (int B = 3; B <= std::min(K, max_B); ++B) {
        const std::uint64_t M = 1ULL << static_cast<unsigned>(K - B);
        plans.push_back({M, B, sp, "Strict 2^K active fleet (" + std::to_string(lp2) + " = " + std::to_string(M) + "x" + std::to_string(1ULL << static_cast<unsigned>(B)) + ") + " + std::to_string(sp) + " spare nodes"});
      }
    } else {
      for (int B = 3; B <= max_B; ++B) {
        const std::uint64_t nc = 1ULL << static_cast<unsigned>(B);
        if (nc > nodes) break;
        const std::uint64_t M = nodes / nc, sp = nodes % nc;
        if (M >= 1ULL) {
          std::string note = (sp == 0ULL && M > 1ULL) ? ("Generalized federation: " + std::to_string(M) + " independent " + std::to_string(nc) + "-node cells (0 spares)")
                           : ((M == 1ULL && sp > 0ULL) ? ("Single " + std::to_string(nc) + "-node cell + " + std::to_string(sp) + " spare nodes")
                                                       : ("Generalized federation: " + std::to_string(M) + "x" + std::to_string(nc) + "-node cells + " + std::to_string(sp) + " spare nodes"));
          plans.push_back({M, B, sp, std::move(note)});
        }
      }
      const std::uint64_t big = 1ULL << static_cast<unsigned>(bit_length_u64(nodes) - 1), rem_p2 = nodes - big;
      if (rem_p2 >= 8ULL && is_power_of_two_u64(rem_p2) && big <= (1ULL << static_cast<unsigned>(max_B))) {
        residual_risks.push_back("Heterogeneous 2-cell option available: " + std::to_string(big) + " + " + std::to_string(rem_p2) + " nodes (0 spares; min durability = min(cell_A, cell_B)).");
      }
    }
    for (const auto& cp : plans) {
      EvalGeometryParamsV22 ep = base_ep;
      ep.edition = "enterprise"; ep.cells = cp.M; ep.spare_nodes = cp.spares; ep.federation_note = cp.note;
      for (auto& c : enumerate_cell_candidates(cp.B, ep)) raw_candidates.push_back(std::move(c));
    }
  }

  // 6. Apply ALL filters
  std::vector<J> all_feasible, rej_cands;
  for (auto& c : raw_candidates) {
    if (req_dim && c.find("dimensions")->as_int().to_i64() != *req_dim) continue;
    std::vector<int> cs, cp;
    for (const auto& x : c.find("sides")->as_array()) cs.push_back(static_cast<int>(x.as_int().to_i64()));
    for (const auto& x : c.find("parities")->as_array()) cp.push_back(static_cast<int>(x.as_int().to_i64()));
    if (req_max_w && std::any_of(cs.begin(), cs.end(), [&](int s) { return s > *req_max_w; })) continue;
    if (req_axis_p && std::any_of(cp.begin(), cp.end(), [&](int p) { return p != *req_axis_p; })) continue;
    const std::string gl = c.find("geometry_label")->as_string(), rl = c.find("raid_axes_label")->as_string(), qs = c.find("qualification_status")->as_string();
    if (require_signed_qual && qs != "QUALIFIED_SIGNED") {
      rej_cands.push_back(J::obj({{"geometry", gl}, {"raid", rl}, {"code", "E_UNQUALIFIED_PROFILE"}})); continue;
    }
    if (!allow_unqualified && qs == "MATHEMATICAL_ONLY") continue;
    const auto f_any_c = c.find("f_any_guaranteed")->as_int().to_i64();
    if (f_any_c < req_any) {
      rej_cands.push_back(J::obj({{"geometry", gl}, {"raid", rl}, {"code", "SLA_UNSATISFIABLE"}, {"f_any", f_any_c}})); continue;
    }
    auto dom = check_domain_survival(cs, cp, dreqs, c.find("cell_nodes")->as_int().to_u64(), c.find("cells")->as_int().to_u64(), c.find("spare_nodes")->as_int().to_u64());
    if (!dom.ok) {
      rej_cands.push_back(J::obj({{"geometry", gl}, {"raid", rl}, {"code", dom.err_code}, {"domain_check", std::move(dom.mapping)}})); continue;
    }
    if (!dom.mapping.as_array().empty()) c.set("domain_mapping", std::move(dom.mapping));
    if (rw_v && !rw_v->is_null()) {
      auto gd = [&](std::string_view k, double def) { const auto* v = req.find(k); return (v && !v->is_null()) ? v->as_double() : def; };
      const double lb = static_cast<double>(static_cast<std::int64_t>(gd("live_bytes_per_drive_tb", 4.0) * 1099511627776.0));
      const double rsel = c.find("r_repair_min_reads")->as_double();
      const double t_min = py_round(std::max({(rsel * lb) / (gd("bw_read_agg_gbps", 4.0) * 1073741824.0),
                                              lb / (gd("bw_write_dst_gbps", 2.0) * 1073741824.0),
                                              (rsel * lb) / (gd("bw_cut_gbps", 3.0) * 1073741824.0),
                                              lb / (gd("bw_decode_gbps", 8.0) * 1073741824.0)}) / gd("bg_share", 0.5), 3);
      c.set("repair_time_lower_bound_sec", t_min);
      if (t_min > rw_v->as_double()) {
        rej_cands.push_back(J::obj({{"geometry", gl}, {"raid", rl}, {"code", "E_REPAIR_WINDOW_EXCEEDED"}, {"t_repair_min_sec", t_min}, {"window_sec", *rw_v}})); continue;
      }
    }
    all_feasible.push_back(std::move(c));
  }

  if (all_feasible.empty()) {
    for (std::string_view prio : {"E_DOMAIN_OVERLOAD", "E_REPAIR_WINDOW_EXCEEDED", "SLA_UNSATISFIABLE", "E_UNQUALIFIED_PROFILE"}) {
      for (const auto& rc : rej_cands) {
        if (rc.find("code")->as_string() == prio) {
          return mk_rejected(J::arr({J::obj({{"code", prio}, {"detail", lookup_code_desc(prio)}, {"sample_failure", rc}})}));
        }
      }
    }
    if (edition == "community") return mk_rejected(J::arr({make_rej("E_EDITION_LIMIT", "Community " + std::to_string(nodes) + "-node plain RAID-5 cannot satisfy requested constraints.")}));
    return mk_rejected(J::arr({make_rej(!allow_unqualified ? "E_UNQUALIFIED_PROFILE" : "SLA_UNSATISFIABLE", "No candidate satisfies all requested failure, domain, repair-window, and qualification constraints.")}));
  }

  // 7. Rank ALL feasible candidates BEFORE presentation slicing
  for (auto& c : all_feasible) c.set("objective_score", py_round(score_candidate(c, objective), 4));
  std::vector<J> ranked = all_feasible;
  std::stable_sort(ranked.begin(), ranked.end(), [](const J& a, const J& b) {
    const double as = a.find("objective_score")->as_double(), bs = b.find("objective_score")->as_double();
    if (as != bs) return as > bs;
    const double ae = a.find("effective_fleet_efficiency_eta")->as_double(), be = b.find("effective_fleet_efficiency_eta")->as_double();
    if (ae != be) return ae > be;
    const auto ar = a.find("r_repair_min_reads")->as_int().to_i64(), br = b.find("r_repair_min_reads")->as_int().to_i64();
    if (ar != br) return ar < br;
    return a.find("dimensions")->as_int().to_i64() < b.find("dimensions")->as_int().to_i64();
  });
  const J& winner = ranked[0];
  auto frontier_full = pareto_frontier(all_feasible);
  for (auto& c : frontier_full) c.set("objective_score", py_round(score_candidate(c, objective), 4));
  const std::size_t flim = (req.find("frontier_limit") && !req.find("frontier_limit")->is_null()) ? static_cast<std::size_t>(req.find("frontier_limit")->as_int().to_u64()) : 0U;
  J frontier_ret = J::make_array();
  for (std::size_t i = 0U; i != (flim > 0U ? std::min(flim, frontier_full.size()) : frontier_full.size()); ++i) frontier_ret.push_back(frontier_full[i]);

  const auto w_cells = winner.find("cells")->as_int().to_u64(), w_cn = winner.find("cell_nodes")->as_int().to_u64();
  if (w_cells > 1ULL) {
    residual_risks.push_back("Multi-cell federation (" + std::to_string(w_cells) + "x" + std::to_string(w_cn) + ") isolates blast radius and scales to 2^K, but does NOT protect against complete cell loss without explicit cross-cell DR.");
  }
  const std::string& w_qstat = winner.find("qualification_status")->as_string();
  if (w_qstat != "QUALIFIED_SIGNED") {
    residual_risks.push_back("Qualification status is '" + w_qstat + "' (no cryptographically verified signed M-055 manifest supplied; signed T2/T2+ qualification required before production SLA claim).");
  }

  std::optional<J> sw_plan;
  if (has_switch) {
    SwitchPlanInputV22 spi{};
    if (const auto* v = req.find("switch_from_sides"); v && !v->is_null() && !(v->is_array() && v->as_array().empty())) spi.src_sides = *v;
    if (const auto* v = req.find("switch_from_parities"); v && !v->is_null() && !(v->is_array() && v->as_array().empty())) spi.src_parities = *v;
    spi.dst_sides = *winner.find("sides"); spi.dst_parities = *winner.find("parities");
    if (const auto* v = req.find("logical_bytes")) spi.logical_bytes = *v;
    spi.shard_bytes = J(shard_bytes);
    if (const auto* v = req.find("free_target_bytes")) spi.free_target_bytes = *v;
    if (const auto* v = req.find("per_device_free_bytes")) spi.per_device_free_bytes = *v;
    spi.removed_planes_zero_padded = removed_zero; spi.all_six_stripe_proofs_certified = all_six_cert;
    if (const auto* v = req.find("requested_fast_path"); v && v->is_string()) spi.requested_fast_path = v->as_string();
    sw_plan = evaluate_switch_plan_json(spi);
    const std::string& st = sw_plan->find("status")->as_string();
    if (st == "REJECTED" || st == "NEEDS_INPUT") {
      J r = mk_base(st);
      r.set("missing_fields", sw_plan->find("missing_fields") ? *sw_plan->find("missing_fields") : J::make_array());
      r.set("rejections", sw_plan->find("rejections") ? *sw_plan->find("rejections") : J::make_array());
      r.set("target_candidate_evaluated", winner);
      r.set("switch_plan", *sw_plan);
      return r;
    }
  }

  J rej_sample = J::make_array();
  for (std::size_t i = 0U; i != std::min<std::size_t>(8U, rej_cands.size()); ++i) rej_sample.push_back(rej_cands[i]);
  J resp = mk_base("OK");
  resp.set("edition", edition); resp.set("workload", workload); resp.set("objective", objective);
  resp.set("inventory_summary", J::obj({{"storage_nodes", nodes}, {"drives_per_node", drives_per_node},
                                        {"independent_host_domains", nodes}, {"raft_voters_per_group", raft_voters}}));
  resp.set("total_feasible_count", static_cast<std::uint64_t>(all_feasible.size()));
  resp.set("total_pareto_count", static_cast<std::uint64_t>(frontier_full.size()));
  resp.set("search_truncated", false);
  resp.set("recommended", winner);
  resp.set("pareto_frontier", std::move(frontier_ret));
  resp.set("rejected_sample", std::move(rej_sample));
  resp.set("residual_risks", std::move(residual_risks));
  if (sw_plan) resp.set("switch_plan", *sw_plan);
  return resp;
}

// --- Concrete TopologyAdvisorPort DI Adapter (PLT-013 / PLT-016) ---

TopologyAdvisorEngineV22::TopologyAdvisorEngineV22(std::filesystem::path repo_root, std::filesystem::path truth_json_path)
    : repo_root_(std::move(repo_root)), truth_json_path_(std::move(truth_json_path)) {}

Result<TopologyAdvisorRecommendationV22> TopologyAdvisorEngineV22::recommend(const TopologyAdvisorQueryV22& q) const {
  J req = J::obj({{"edition", q.edition}, {"storage_nodes", q.storage_nodes}, {"workload", q.workload}, {"objective", q.objective}});
  if (!q.rack_occupancy.empty()) {
    J ro = J::make_array(); for (auto v : q.rack_occupancy) ro.push_back(static_cast<int>(v));
    req.set("rack_occupancy", std::move(ro));
    if (q.required_rack_failures > 0U) req.set("required_rack_failures", static_cast<int>(q.required_rack_failures));
  }
  if (q.target_repair_window_sec) req.set("repair_window_sec", *q.target_repair_window_sec);
  std::string t_sha; bool cat_ok = false;
  if (!repo_root_.empty()) {
    const auto ci = verify_catalog_integrity(truth_json_path_.empty() ? (repo_root_ / "Docs/refactor/Blueprint_Topology_Advisor_Truth.json") : truth_json_path_, repo_root_);
    t_sha = ci.truth_json_sha256; cat_ok = ci.ok;
  }
  const auto res = query_advisor_json(req, t_sha, cat_ok);
  TopologyAdvisorRecommendationV22 out{};
  out.explanation = res.dump_pretty(2, false);
  if (res.find("status")->as_string() != "OK") {
    out.rejection = TopologyRejectionCode::e_needs_input;
    if (const auto* rejs = res.find("rejections"); rejs && rejs->is_array() && !rejs->as_array().empty())
      out.rejection = parse_rejection_code(rejs->as_array()[0].find("code")->as_string());
    return Result<TopologyAdvisorRecommendationV22>::success(std::move(out));
  }
  const auto& rec = *res.find("recommended"), &dl = *rec.find("durability_layers");
  out.rejection = TopologyRejectionCode::none;
  out.cells = rec.find("cells")->as_int().to_u64();
  out.qualified_release_profile = (rec.find("qualification_status")->as_string() == "QUALIFIED_SIGNED");
  out.durability.f_cold = static_cast<std::uint32_t>(dl.find("cold_shard_f_any")->as_int().to_u64());
  out.durability.f_e2e = static_cast<std::uint32_t>(dl.find("end_to_end_object_f_any")->as_int().to_u64());
  out.durability.f_raft_quorum_online = static_cast<std::uint16_t>(res.find("inventory_summary")->find("raft_voters_per_group")->as_int().to_u64());
  out.durability.wa_cold = rec.find("wa_cold_full_stripe")->as_double();
  out.durability.wa_lifecycle = rec.find("wa_lifecycle_data_path_est")->as_double();
  std::vector<std::uint16_t> s16; std::vector<std::uint8_t> p8;
  for (const auto& x : rec.find("sides")->as_array()) s16.push_back(static_cast<std::uint16_t>(x.as_int().to_u64()));
  for (const auto& x : rec.find("parities")->as_array()) p8.push_back(static_cast<std::uint8_t>(x.as_int().to_u64()));
  if (auto gd = geometry::ProductGeometryDescriptor::from_sides(
          s16, p8, static_cast<std::uint32_t>(rec.find("shard_bytes")->as_int().to_u64()),
          q.edition == "community" ? 0x000FULL : format::w6::kProductOnlyMask); gd.has_value()) {
    out.geometry = gd.value().wire();
  }
  return Result<TopologyAdvisorRecommendationV22>::success(std::move(out));
}

Result<std::string> TopologyAdvisorEngineV22::explain_json(const TopologyAdvisorQueryV22& q) const {
  auto r = recommend(q);
  return r ? Result<std::string>::success(std::move(r.value().explanation)) : Result<std::string>::failure(r.error());
}

Result<TopologySwitchPlanAdviceV22> TopologyAdvisorEngineV22::plan_switch(
    const format::w6::ProductRaidGeometryV22& src_g, const format::w6::ProductRaidGeometryV22& dst_g,
    std::uint64_t live_logical_bytes, std::uint64_t min_target_device_free_bytes, bool explicit_fast_path) const {
  auto gs = geometry::ProductGeometryDescriptor::from_wire_struct(src_g);
  if (!gs) return Result<TopologySwitchPlanAdviceV22>::failure(PortErrc::invalid_argument, gs.error().detail);
  auto gt = geometry::ProductGeometryDescriptor::from_wire_struct(dst_g);
  if (!gt) return Result<TopologySwitchPlanAdviceV22>::failure(PortErrc::invalid_argument, gt.error().detail);
  append_q::AppendDropQValidationInputV22 vin{};
  vin.source_geometry = gs.value(); vin.target_geometry = gt.value();
  vin.live_logical_bytes = live_logical_bytes; vin.min_target_device_free_bytes = min_target_device_free_bytes;
  if (explicit_fast_path) {
    vin.explicitly_requested_fast_path = (gt.value().data_positions() < gs.value().data_positions())
        ? format::w6::HfptOperation::append_q : format::w6::HfptOperation::drop_q;
  }
  const auto plan = append_q::evaluate_append_or_drop_q_6conditions(vin);
  TopologySwitchPlanAdviceV22 out{};
  out.rejection = plan.rejection_code;
  out.recommended_operation = plan.selected_operation;
  out.conditional_needs_stripe_proof = plan.eligible_for_fast_path && !plan.all_six_conditions_certified;
  out.per_device_target_headroom_bytes = plan.eligible_for_fast_path ? plan.fast_path_per_device_bytes : plan.restripe_per_device_bytes;
  if (out.rejection == TopologyRejectionCode::none && min_target_device_free_bytes < out.per_device_target_headroom_bytes) {
    out.rejection = TopologyRejectionCode::e_migration_enospc;
  }
  return Result<TopologySwitchPlanAdviceV22>::success(out);
}

}  // namespace harnessfs::raid::advisor
