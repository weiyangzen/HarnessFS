#include <harnessfs/raid/advisor/topology_advisor_engine.hpp>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>

namespace harnessfs::raid::advisor {

namespace {

using platform::ports::PortErrc;
using platform::ports::Result;
using J = AdvisorJsonValue;

std::string format_commas(std::uint64_t n) {
  std::string s = std::to_string(n), out;
  out.reserve(s.size() + s.size() / 3U);
  for (std::size_t i = 0U; i != s.size(); ++i) {
    if (i > 0U && ((s.size() - i) % 3U) == 0U) out.push_back(',');
    out.push_back(s[i]);
  }
  return out;
}

std::string fmt_fixed(double v, int prec) {
  char buf[64]; std::snprintf(buf, sizeof(buf), "%.*f", prec, v); return std::string(buf);
}

bool read_all_file(const std::filesystem::path& p, std::string& out) {
  std::ifstream ifs(p, std::ios::binary);
  if (!ifs.is_open()) return false;
  std::ostringstream oss; oss << ifs.rdbuf();
  if (!ifs.good() && !ifs.eof()) return false;
  out = oss.str(); return true;
}

bool write_all_file(const std::filesystem::path& p, std::string_view data) {
  std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
  if (!ofs.is_open()) return false;
  ofs.write(data.data(), static_cast<std::streamsize>(data.size()));
  return ofs.good();
}

bool parse_int_csv(std::string_view val, std::string_view fname, J& out_arr, std::string& err_out) {
  out_arr = J::make_array();
  if (val.empty()) return true;
  std::size_t pos = 0U;
  while (pos <= val.size()) {
    const std::size_t comma = val.find(',', pos);
    std::string_view tok = (comma == std::string_view::npos) ? val.substr(pos) : val.substr(pos, comma - pos);
    while (!tok.empty() && (tok.front() == ' ' || tok.front() == '\t')) tok.remove_prefix(1U);
    while (!tok.empty() && (tok.back() == ' ' || tok.back() == '\t')) tok.remove_suffix(1U);
    if (!tok.empty()) {
      std::string ts(tok); char* ep = nullptr;
      const long long iv = std::strtoll(ts.c_str(), &ep, 10);
      if (ep != ts.c_str() + ts.size()) { err_out = "Invalid integer '" + ts + "' in " + std::string(fname); return false; }
      out_arr.push_back(static_cast<std::int64_t>(iv));
    }
    if (comma == std::string_view::npos) break;
    pos = comma + 1U;
  }
  return true;
}

bool load_request_json_arg(std::string_view spec, std::istream& in, J& out_obj, std::string& err_out) {
  std::string raw;
  if (spec == "-") { std::ostringstream oss; oss << in.rdbuf(); raw = oss.str(); }
  else if (!read_all_file(std::filesystem::path(spec), raw)) { err_out = "failed to load --request-json: cannot read file " + std::string(spec); return false; }
  auto parsed = parse_advisor_json(raw);
  if (!parsed) { err_out = "failed to load --request-json: " + parsed.error().message; return false; }
  if (!parsed.value().is_object()) { err_out = "request JSON root must be an object"; return false; }
  out_obj = std::move(parsed.value());
  return true;
}

bool parse_i64_strict(std::string_view s, std::int64_t& out) {
  if (s.empty()) return false;
  std::string ts(s); char* ep = nullptr;
  const long long v = std::strtoll(ts.c_str(), &ep, 10);
  if (ep != ts.c_str() + ts.size()) return false;
  out = static_cast<std::int64_t>(v); return true;
}

}  // namespace

NonPowerOfTwoPartitionPlanV22 compute_bounded_dp_non_p2_partition(std::uint64_t total_nodes, std::uint32_t max_cell_nodes) {
  NonPowerOfTwoPartitionPlanV22 res{};
  if (total_nodes < 8ULL) { res.spare_nodes = total_nodes; return res; }
  std::vector<std::uint32_t> p2;
  for (std::uint32_t sz = 8U; sz <= max_cell_nodes && sz <= kMaxMathematicalCellNodes; sz <<= 1U) {
    p2.push_back(sz);
    if (sz == (1U << 30U)) break;
  }
  if (p2.empty()) { res.spare_nodes = total_nodes; return res; }
  const std::uint32_t largest = p2.back();
  std::uint64_t rem = total_nodes;
  if (rem > 4096ULL) {
    const std::uint64_t bulk = (rem - 2048ULL) / largest;
    res.cell_sizes_desc.assign(static_cast<std::size_t>(bulk), largest);
    rem -= bulk * largest;
  }
  const std::size_t n = static_cast<std::size_t>(rem);
  std::vector<std::uint32_t> dp_act(n + 1U, 0U), dp_cnt(n + 1U, 0U), dp_ch(n + 1U, 0U);
  for (std::size_t x = 8U; x <= n; ++x) {
    dp_act[x] = dp_act[x - 1U]; dp_cnt[x] = dp_cnt[x - 1U];
    for (std::uint32_t sz : p2) {
      if (sz > x) break;
      const std::uint32_t ca = dp_act[x - sz] + sz, cc = dp_cnt[x - sz] + 1U;
      if (ca > dp_act[x] || (ca == dp_act[x] && cc < dp_cnt[x])) { dp_act[x] = ca; dp_cnt[x] = cc; dp_ch[x] = sz; }
    }
  }
  for (std::size_t cur = n; cur > 0U;) {
    if (dp_ch[cur] == 0U) --cur;
    else { res.cell_sizes_desc.push_back(dp_ch[cur]); cur -= dp_ch[cur]; }
  }
  std::sort(res.cell_sizes_desc.begin(), res.cell_sizes_desc.end(), std::greater<std::uint32_t>());
  for (std::uint32_t sz : res.cell_sizes_desc) res.active_nodes += sz;
  res.spare_nodes = total_nodes - res.active_nodes;
  res.heterogeneous = !res.cell_sizes_desc.empty() && res.cell_sizes_desc.front() != res.cell_sizes_desc.back();
  return res;
}

CatalogIntegrityResultV22 verify_catalog_integrity(const std::filesystem::path& truth_json_path,
                                                   const std::filesystem::path& repo_root) {
  CatalogIntegrityResultV22 out{};
  std::error_code ec;
  if (!std::filesystem::is_regular_file(truth_json_path, ec)) { out.error = "Truth catalog missing: " + truth_json_path.string(); return out; }
  std::string raw;
  if (!read_all_file(truth_json_path, raw)) { out.error = "Truth catalog unreadable: " + truth_json_path.string(); return out; }
  auto parsed = parse_advisor_json(raw);
  if (!parsed || !parsed.value().is_object()) { out.error = "Truth catalog unreadable: " + (parsed ? std::string("root not object") : parsed.error().message); return out; }
  const auto& data = parsed.value();
  const auto* sv = data.find("schema_version");
  if (!sv || !sv->is_string() || sv->as_string() != kAdvisorSpecVersion) {
    out.error = "Truth catalog schema mismatch: " + (sv ? sv->py_str() : std::string("None")) + " != " + std::string(kAdvisorSpecVersion); return out;
  }
  const auto* pinned = data.find("derived_from_sha256");
  if (!pinned || !pinned->is_object()) { out.error = "Truth catalog derived_from_sha256 file set mismatch"; return out; }
  std::set<std::string> got_k, exp_k;
  for (const auto& [k, _] : pinned->as_object()) got_k.insert(k);
  for (std::string_view k : kTruthSourceFiles) exp_k.emplace(k);
  if (got_k != exp_k) { out.error = "Truth catalog derived_from_sha256 file set mismatch"; return out; }
  for (const auto& [rel, exp_v] : pinned->as_object()) {
    const auto fp = repo_root / rel;
    if (!std::filesystem::is_regular_file(fp, ec) || !exp_v.is_string()) { out.error = "Truth catalog stale against " + rel; return out; }
    if (const auto h = sha256_hex_file(fp); !h || h.value() != exp_v.as_string()) { out.error = "Truth catalog stale against " + rel; return out; }
  }
  out.ok = true; out.truth_json_sha256 = sha256_hex_bytes(raw);
  return out;
}

Result<J> build_truth_catalog(const std::filesystem::path& repo_root) {
  J derived_hashes = J::make_object();
  std::error_code ec;
  for (std::string_view rel : kTruthSourceFiles) {
    const auto fp = repo_root / rel;
    if (!std::filesystem::is_regular_file(fp, ec)) return Result<J>::failure(PortErrc::not_found, "Missing normative truth source: " + std::string(rel));
    const auto h = sha256_hex_file(fp);
    if (!h) return Result<J>::failure(h.error());
    derived_hashes.set(std::string(rel), h.value());
  }

  static constexpr std::array<std::uint64_t, 14> kRefScales = {
      2ULL, 3ULL, 4ULL, 8ULL, 16ULL, 32ULL, 64ULL, 128ULL, 256ULL, 512ULL, 1024ULL, 4096ULL, 65536ULL, 1048576ULL};
  J scale_catalog = J::make_object();
  for (std::uint64_t n : kRefScales) {
    if (n <= 4ULL) {
      J q_in = J::obj({{"edition", "community"}, {"storage_nodes", n}, {"workload", "mixed"}, {"required_any_failures", 1}});
      const auto res = query_advisor_json(q_in);
      scale_catalog.set(std::to_string(n), J::obj({
          {"edition", "community"}, {"normalized_query", std::move(q_in)},
          {"recommended_balanced", *res.find("recommended")},
          {"residual_risks", *res.find("residual_risks")},
          {"pareto_frontier", *res.find("pareto_frontier")}}));
    } else {
      auto mk_q = [&](std::string wl, std::string obj, int rf) {
        return J::obj({{"edition", "enterprise"}, {"storage_nodes", n}, {"workload", std::move(wl)},
                       {"objective", std::move(obj)}, {"required_any_failures", rf}});
      };
      J qb = mk_q("mixed", "balanced", 2), qc = mk_q("archive", "capacity", 2), qd = mk_q("extreme_durability", "durability", n == 8ULL ? 2 : 3);
      const auto rb = query_advisor_json(qb), rc = query_advisor_json(qc), rd = query_advisor_json(qd);
      J entry = J::obj({
          {"edition", "enterprise"},
          {"normalized_queries", J::obj({{"balanced", std::move(qb)}, {"capacity", std::move(qc)}, {"durability", std::move(qd)}})},
          {"recommended_balanced", *rb.find("recommended")}, {"recommended_capacity", *rc.find("recommended")},
          {"recommended_durability", *rd.find("recommended")}, {"residual_risks", *rb.find("residual_risks")},
          {"total_pareto_count", *rb.find("total_pareto_count")}, {"pareto_frontier", *rb.find("pareto_frontier")}});
      if (n == 4096ULL) {
        auto lm = [](std::vector<int> s, std::vector<int> p) {
          EvalGeometryParamsV22 ep{}; ep.sides = std::move(s); ep.parities = std::move(p); ep.cells = 1ULL;
          return eval_geometry_json(ep);
        };
        entry.set("single_cell_4096_landmarks", J::arr({lm({16, 16, 16}, {2, 2, 2}), lm({8, 8, 8, 8}, {1, 1, 1, 1}),
                                                        lm({8, 8, 8, 8}, {2, 2, 2, 2}), lm({4, 4, 4, 4, 4, 4}, {1, 1, 1, 1, 1, 1})}));
      }
      scale_catalog.set(std::to_string(n), std::move(entry));
    }
  }

  J math_laws = J::obj({
      {"finite_field", "GF(2^8) polynomial 0x11D, primitive alpha=0x02 (k_i <= 255 for RAID-5 pure XOR; k_i <= 254 for RAID-6 P/Q; zero GF(2^16) needed)"},
      {"disjoint_indexing", "data_index(x) = sum_{i=0}^{d-1} x_i * prod_{j<i} k_j vs flat_index(y) = sum_{i=0}^{d-1} y_i * prod_{j<i} s_j; shard size = B_shard"},
      {"efficiency_eta", "D / N_c = prod_{i=1}^d (1 - p_i / s_i); fleet_eta = usable_logical_tb / total_inventory_raw_tb (waterline on unequal drives)"},
      {"wa_cold_full_stripe", "N_c / D = 1 / eta"},
      {"d_min_and_stopping_set", "d_min = S_min = prod_{i=1}^d (p_i + 1)"},
      {"f_any_guaranteed", "prod_{i=1}^d (p_i + 1) - 1 (NEVER advertise P = N_c - D!)"},
      {"end_to_end_durability", "F_e2e = min(F_cold, F_manifest_and_history, F_locator_metadata, F_hot_if_unflushed)"},
      {"r_repair_min_reads", "min_{i=1..d} (s_i - p_i) (worst-case uninformed whole-symbol lower bound; report theoretical/selected/actual separately)"},
      {"repair_time_lower_bound", "T_repair_min = max(R_sel*S/BW_read, S/BW_write, Bytes_cut/BW_cut, S/BW_decode) / bg_share"},
      {"w_inplace_eliminated_by_hot_log", "prod_{i=1}^d (p_i + 1) = d_min"},
      {"wa_lifecycle_disjoint", "h*r + (b/u_b + c/u_c)*(N_c/D) + WA_GC + WA_meta (h+b=1, c<=h)"},
      {"orthogonal_and_actual_domain_bound", "Recoverable iff |A_i| <= p_i and capacity-bounded bin-packing + sum_{j=1}^f c_j <= p_i holds on ACTUAL domain occupancy"},
      {"multi_cell_federation", "N = M * N_cell (cold roster hops = 4 + ceil(log_256 M), warm cached <= 2; horizontal scale only, not cross-cell redundancy)"},
      {"migration_min_target_bytes", "C_target = ceil_div(L, D_t * B_shard) * N_t * B_shard (exact integer ceil, enforced per device + reserves)"},
  });

  J edition_matrix = J::obj({
      {"community", J::obj({{"storage_nodes", J::arr({2, 3, 4})}, {"default_4node", "plain 1D RAID-5 (3+1)"}, {"feature_mask", "0x000F"}})},
      {"enterprise_legacy_1d", J::obj({{"storage_nodes", J::arr({5, 6, 7})}, {"protection", "legacy 1D EC (HFSP v2.0 4+1/4+2 via allow_legacy_1d=true)"}, {"feature_mask", "0x000F..0x003F"}})},
      {"enterprise_product_raid", J::obj({{"storage_nodes", "8..unlimited 2^K (N = M * N_cell)"}, {"dimensions", "1..6"}, {"axis_parity", J::arr({1, 2})},
          {"feature_masks", J::obj({{"product_only", "0x020F"}, {"product_forge", "0x023F"}, {"product_switch", "0x060F"}, {"product_federation", "0x0A0F"}, {"full_v22", "0x0E3F"}})}})},
  });

  J wps_json = J::make_object();
  for (const auto& wp : all_workload_profiles()) {
    wps_json.set(std::string(wp.name), J::obj({
        {"prefer", wp.prefer}, {"avoid", wp.avoid}, {"hot_replication", wp.hot_replication},
        {"hot_fraction_h", wp.hot_fraction_h}, {"direct_cold_fraction_b", wp.direct_cold_fraction_b},
        {"coldify_ratio_c", wp.coldify_ratio_c}, {"stripe_fill_ub", wp.stripe_fill_ub},
        {"stripe_fill_uc", wp.stripe_fill_uc}, {"default_objective", wp.default_objective}}));
  }
  J mcodes = J::make_object(), ecodes = J::make_object(), aps = J::make_array(), playbook = J::make_array();
  for (const auto& e : mandatory_rejection_codes()) mcodes.set(std::string(e.code), e.detail);
  for (const auto& e : extra_validation_codes()) ecodes.set(std::string(e.code), e.detail);
  for (std::string_view ap : agent_antipatterns()) aps.push_back(ap);
  static constexpr std::array<std::pair<std::string_view, std::string_view>, 9> kPb = {{
      {"3 nodes", "Community plain 1D RAID-5 (2+1), 66.67% efficiency, F_any=1, R_repair=2"},
      {"4 nodes", "Community plain 1D RAID-5 (3+1), 75.00% efficiency, F_any=1, R_repair=3"},
      {"5..7 nodes", "Below Product-RAID 8-node minimum; supported via legacy Enterprise 1D EC (`allow_legacy_1d=true`, HFSP v2.0 4+1/4+2) with online RESTRIPE migration to >=8-node Product RAID"},
      {"10 nodes", "1 Enterprise 8-node cell (RAID-6 75% cell / 60% fleet or RAID-5 87.5% cell / 70% fleet) + 2 hot-spare nodes"},
      {"12 nodes", "1 Enterprise 8-node cell + 4 spare/staging nodes"},
      {"24 nodes", "Generalized federation: 3 independent 8-node cells (3x8, 0 spares, 75% fleet efficiency @ RAID-6); strict 2^K: 16-node 4x4 cell + 8 spares"},
      {"25 / 1,025 nodes", "Complete quotient+remainder federation: 25 = 3x8 + 1 spare (72% fleet @ RAID-6); 1,025 = 128x8 + 1 spare or 16x64 + 1 spare"},
      {"96 nodes", "Generalized federation: 3x32-node cells (0 spares) or heterogeneous 64+32 cells; strict 2^K: 64-node 8x8 cell + 32 spares"},
      {"4 nodes x 24 SSDs", "4 independent host failure domains (NOT 96 hosts!); Community 4-node plain RAID-5 (3+1) with <=1 shard/host"}}};
  for (const auto& [inv, adv] : kPb) playbook.push_back(J::obj({{"inventory", inv}, {"advice", adv}}));

  return Result<J>::success(J::obj({
      {"schema_version", kAdvisorSpecVersion}, {"generator_path", "Docs/refactor/verify/advisor_query.py"},
      {"derived_from_sha256", std::move(derived_hashes)}, {"mathematical_laws", std::move(math_laws)},
      {"edition_matrix", std::move(edition_matrix)}, {"workload_profiles", std::move(wps_json)},
      {"mandatory_rejection_codes", std::move(mcodes)}, {"extra_validation_codes", std::move(ecodes)},
      {"agent_antipatterns", std::move(aps)}, {"non_power_of_two_playbook", std::move(playbook)},
      {"scale_pareto_catalog", std::move(scale_catalog)},
  }));
}

std::string render_truth_markdown(const J& catalog, std::string_view json_sha256) {
  std::ostringstream os;
  auto ln = [&](std::string_view s) { os << s << '\n'; };
  ln("# HarnessFS v2.2 Blueprint Derived Truth Source: Agentic Topology Advisor");
  ln("");
  ln("> **Mechanically Derived Truth Document (Byte-Exact Zero-Drift Guarantee)**");
  os << "> - Schema Version: `" << catalog.find("schema_version")->as_string() << "`\n";
  ln("> - Machine-Readable Catalog: `Docs/refactor/Blueprint_Topology_Advisor_Truth.json`");
  os << "> - **Pinned Catalog SHA-256**: `" << json_sha256 << "`\n";
  ln("> - Deterministic Query CLI (Python 3.8+ stdlib, sharing versioned `--request-json` schema with C++ `HRAID-010`): `python3 Docs/refactor/verify/advisor_query.py`");
  ln("> - Authority Rule: **NEVER edit this file by hand.** Regenerate via `python3 Docs/refactor/verify/advisor_query.py --generate-truth --repo-root .`. `verify_v22_blueprint.py` regenerates BOTH `.json` and `.md` in memory and fails closed on ANY 1-byte mismatch against disk or the 13 pinned normative sources.");
  ln("\n---\n\n## 1. Mandatory Agentic Query Protocol\n");
  ln("1. **Strict Input Gate (`NEEDS_INPUT`)**: Require `edition` (`community | enterprise`), `storage_nodes` (independent hosts, NEVER total drives), and `workload` (plus actual domain count/occupancy whenever domain failure tolerance is requested, and exact `logical_bytes` when planning a switch). Missing inputs MUST return `NEEDS_INPUT`.");
  ln("2. **Deterministic Solver Execution**: Run `python3 Docs/refactor/verify/advisor_query.py --query --request-json <file> --json` (or `hfs topology recommend --request-json <file> --json`). The solver validates its pinned catalog digests before answering (fail closed on missing/stale catalog!).");
  ln("3. **3-Layer Durability & Cryptographic Qualification Honesty**: Always report `cold_shard_f_any`, `hot_tier_f_any`, `metadata_manifest_f_any`, and `end_to_end_object_f_any = min(...)` separately, quote `R_repair` + `T_repair_min`, report exact `required_feature_mask` (`0x000F`, `0x020F`, `0x023F`, `0x060F`, `0x0A0F`, `0x0E3F`), and NEVER award `QUALIFIED_SIGNED` without cryptographically verifying a signed `M-055` manifest!");
  ln("\n---\n\n## 2. Normative Mathematical Laws (Derived from `specs/hypercube_product_raid_v22.md`)\n");
  for (const auto& [k, v] : catalog.find("mathematical_laws")->as_object()) os << "- **`" << k << "`**: `" << v.as_string() << "`\n";
  ln("\n---\n\n## 3. Quick-Reference Verified Catalog (`2` to `1,048,576+` Storage Nodes)\n");
  ln("| Storage Nodes | Edition | Feature Mask | Balanced Candidate | RAID Axes | Fleet `eta` | `WA_cold` | `F_cold` (`d_min`) | `F_e2e` (HOT/Meta/Cold) | `R_repair` | Qual Status | Multi-Cell Role |");
  ln("|---:|---|---|---|---|---:|---:|---:|---:|---:|---|---|");
  for (const auto& [n_str, entry] : catalog.find("scale_pareto_catalog")->as_object()) {
    const auto &r = *entry.find("recommended_balanced"), &dl = *r.find("durability_layers");
    const std::string& ed = entry.find("edition")->as_string();
    std::string role = r.find("federation_note")->as_string();
    if (role.empty()) role = (ed == "community") ? "Community plain 1D" : "Single cell";
    os << "| " << format_commas(std::stoull(n_str)) << " | " << ed << " | `" << r.find("required_feature_mask")->as_string()
       << "` | `" << r.find("geometry_label")->as_string() << "` | `" << r.find("raid_axes_label")->as_string()
       << "` | `" << fmt_fixed(r.find("effective_fleet_efficiency_pct")->as_double(), 2) << "%` | `"
       << fmt_fixed(r.find("wa_cold_full_stripe")->as_double(), 3) << "x` | `"
       << dl.find("cold_shard_f_any")->as_int().to_decimal() << "` (`" << r.find("d_min_stopping_set")->as_int().to_decimal()
       << "`) | `" << dl.find("end_to_end_object_f_any")->as_int().to_decimal() << "` (`"
       << dl.find("hot_tier_f_any")->as_int().to_decimal() << "/" << dl.find("metadata_manifest_f_any")->as_int().to_decimal()
       << "/" << dl.find("cold_shard_f_any")->as_int().to_decimal() << "`) | `"
       << r.find("r_repair_min_reads")->as_int().to_decimal() << "` | `" << r.find("qualification_status")->as_string()
       << "` | " << role << " |\n";
  }
  ln("\n### 3.1 Single-Cell 4,096-Node Mathematical Landmarks (Why Multi-Cell `64x(8x8)` Beats Monolithic `4^6` for Most Workloads)\n");
  ln("| Single-Cell Geometry (4,096 nodes) | RAID Axes | Data (`D`) | Efficiency | Full-Stripe `WA_cold` | `F_cold` (`d_min`) | `R_repair` | Status |");
  ln("|---|---|---:|---:|---:|---:|---:|---|");
  for (const auto& lm : catalog.find("scale_pareto_catalog")->find("4096")->find("single_cell_4096_landmarks")->as_array()) {
    os << "| `" << lm.find("geometry_label")->as_string() << "` | `" << lm.find("raid_axes_label")->as_string()
       << "` | " << format_commas(lm.find("data_positions")->as_int().to_u64()) << " | `"
       << fmt_fixed(lm.find("efficiency_pct")->as_double(), 2) << "%` | `"
       << fmt_fixed(lm.find("wa_cold_full_stripe")->as_double(), 3) << "x` | `"
       << lm.find("f_any_guaranteed")->as_int().to_decimal() << "` (`d_min="
       << lm.find("d_min_stopping_set")->as_int().to_decimal() << "`) | `"
       << lm.find("r_repair_min_reads")->as_int().to_decimal() << "` | `" << lm.find("qualification_status")->as_string() << "` |\n";
  }
  ln("\n---\n\n## 4. Non-Power-of-Two, Legacy `5..7` Enterprise & Multi-Drive-Per-Host Playbook\n");
  ln("| Physical Inventory | Honest Advisor Recommendation |\n|---|---|");
  for (const auto& row : catalog.find("non_power_of_two_playbook")->as_array()) {
    os << "| `" << row.find("inventory")->as_string() << "` | " << row.find("advice")->as_string() << " |\n";
  }
  ln("\n---\n\n## 5. Workload & Characteristic Decision Matrix\n");
  ln("| Workload | Default Objective | HOT Tier (`h`/`b` split) | Prefer | Avoid |\n|---|---|---|---|---|");
  for (const auto& [wn, wp] : catalog.find("workload_profiles")->as_object()) {
    os << "| `" << wn << "` | `" << wp.find("default_objective")->as_string() << "` | `REP"
       << wp.find("hot_replication")->as_int().to_decimal() << "` (`h=" << fmt_fixed(wp.find("hot_fraction_h")->as_double(), 2)
       << ", b=" << fmt_fixed(wp.find("direct_cold_fraction_b")->as_double(), 2) << "`) | "
       << wp.find("prefer")->as_string() << " | " << wp.find("avoid")->as_string() << " |\n";
  }
  ln("\n---\n\n## 6. Online Geometry Switching (`HFPT` v2.2 400 B: `RESTRIPE` vs. Compact-Stride `APPEND_Q` / `DROP_Q`)\n");
  ln("- **Default (`RESTRIPE`)**: Safe for ALL `d <-> d'`, Community/Legacy->Enterprise upgrades, axis width changes, interior-axis RAID-5<->6, and `CELL_MOVE` (linearized by Federation Directory `0x0323`). Uses exact integer `C_target = ceil_div(L, D_t * B_shard) * N_t * B_shard` per affected device (`E_MIGRATION_ENOSPC`), 9-phase explicit transition table (`0:PLANNED..7:DONE | 8:ABORTED`), replay-before-verify, physical-layout `HFGP` v2.1 retirement (`purpose_tag=6`), and keeps Forge `BlobCID`/`VersionID`/`TreeID`/`CommitID` 100% invariant.");
  ln("- **Strict 6-Condition `APPEND_Q` / `DROP_Q`**: Requires compact-stride logical-index equivalence (`L <= min(D_s, D_t) * B_shard`; interior-axis parity changes and multi-stripe `DROP_Q` are rejected!), explicit injective shard relocation budgeting ALL shifted `P`/`PP` + new `Q`/`Q-Q` or certified zero records (`DROP_Q` is NEVER zero-allocation!), and returns `CONDITIONAL_NEEDS_STRIPE_PROOF` until all 6 per-stripe proofs are certified; otherwise rejects with **`E_APPEND_Q_INELIGIBLE`** -> `RESTRIPE`.");
  ln("\n---\n\n## 7. All 14 Mandatory Rejection Codes (+ 3 Schema/Repair-Window/SLA Codes)\n");
  ln("| Rejection Code | Mandatory Trigger Condition |\n|---|---|");
  for (const auto& [c, d] : catalog.find("mandatory_rejection_codes")->as_object()) os << "| `" << c << "` | " << d.as_string() << " |\n";
  for (const auto& [c, d] : catalog.find("extra_validation_codes")->as_object()) os << "| `" << c << "` | " << d.as_string() << " |\n";
  ln("\n---\n\n## 8. All 11 Agent Anti-Patterns (Hard Prohibitions)\n");
  std::size_t idx = 1U;
  for (const auto& ap : catalog.find("agent_antipatterns")->as_array()) os << idx++ << ". " << ap.as_string() << '\n';
  ln("\n---\n\n## 9. Deterministic Agentic Query CLI Examples (`--request-json` & Flags)\n\n```bash");
  ln("# 1. Community 4-node plain RAID-5 (3+1) with unequal drives (waterline math):");
  ln("echo '{\"edition\":\"community\",\"storage_nodes\":4,\"drives_per_node\":6,\"node_capacities_tb\":[1,10,10,10],\"workload\":\"monorepo_forge\"}' | python3 Docs/refactor/verify/advisor_query.py --query --request-json - --json\n");
  ln("# 2. Enterprise 64-node Monorepo Forge across 8 racks (survive 1 full rack failure):");
  ln("python3 Docs/refactor/verify/advisor_query.py --query --edition enterprise --nodes 64 --workload monorepo_forge --rack-count 8 --required-rack-failures 1 --json\n");
  ln("# 3. Enterprise 1,025-node non-power-of-two fleet (128x8 + 1 spare or 16x64 + 1 spare):");
  ln("python3 Docs/refactor/verify/advisor_query.py --query --edition enterprise --nodes 1025 --workload archive --objective capacity --json\n");
  ln("# 4. Single-cell bin-packing contention trap (16 nodes, 4x4, racks [3,3,3,3,2,2] -> E_DOMAIN_OVERLOAD):");
  ln("echo '{\"edition\":\"enterprise\",\"storage_nodes\":16,\"workload\":\"mixed\",\"rack_occupancy\":[3,3,3,3,2,2],\"required_rack_failures\":2,\"requested_dimensions\":2}' | python3 Docs/refactor/verify/advisor_query.py --query --request-json - --json\n");
  ln("# 5. Verify multi-stripe DROP_Q rejection (8 RAID-6 -> 8 RAID-5 with 7*4 MiB > 6*4 MiB -> E_APPEND_Q_INELIGIBLE):");
  ln("python3 Docs/refactor/verify/advisor_query.py --plan-switch --from-sides 8 --from-parities 2 --to-sides 8 --to-parities 1 --requested-fast-path DROP_Q --logical-bytes 29360128 --json");
  ln("```\n\n---\n\n## 10. Pinned Normative Truth-Source SHA-256 Digests (`13` Governed Files)\n");
  ln("| Normative Source File | SHA-256 Digest |\n|---|---|");
  for (const auto& [rel, dig] : catalog.find("derived_from_sha256")->as_object()) os << "| `" << rel << "` | `" << dig.as_string() << "` |\n";
  return os.str();
}

Result<TruthRegenerationOutputV22> regenerate_truth_artifacts_in_memory(const std::filesystem::path& repo_root) {
  auto cat = build_truth_catalog(repo_root);
  if (!cat) return Result<TruthRegenerationOutputV22>::failure(cat.error());
  TruthRegenerationOutputV22 out{};
  out.catalog = std::move(cat.value());
  out.truth_json_bytes = out.catalog.dump_pretty(2, false) + "\n";
  out.truth_json_sha256 = sha256_hex_bytes(out.truth_json_bytes);
  out.truth_markdown = render_truth_markdown(out.catalog, out.truth_json_sha256);
  return Result<TruthRegenerationOutputV22>::success(std::move(out));
}

int run_advisor_cli(int argc, const char* const* argv, std::istream& in, std::ostream& out, std::ostream& err) {
  std::string repo_root_s = ".", truth_json_s = "Docs/refactor/Blueprint_Topology_Advisor_Truth.json";
  bool generate_truth = false, verify_truth = false, allow_unverified_cat = false, mode_query = false, mode_plan_switch = false;
  std::optional<std::string> request_json, edition, workload, objective, qual_manifest, qual_pubkey, req_fast_path;
  std::optional<std::int64_t> nodes, hot_rep, az_count, req_az_f, rack_count, req_rack_f, raft_voters, logical_bytes, free_target_bytes;
  std::int64_t drives_per_node = 1, req_any_f = 1, req_voter_losses = 0;
  bool unified_sla = false, strict_p2 = false, allow_unqual = false, allow_legacy_1d = false, force_single = false, removed_zero = false;
  std::string from_sides, from_parities, to_sides, to_parities;

  auto nv = [&](int& i, std::string_view f, std::string& d) {
    if (i + 1 >= argc) { err << "Missing value for " << f << "\n"; return false; }
    d = argv[++i]; return true;
  };
  auto ni = [&](int& i, std::string_view f, std::int64_t& d) {
    std::string s; if (!nv(i, f, s)) return false;
    if (!parse_i64_strict(s, d)) { err << "Invalid integer for " << f << ": " << s << "\n"; return false; }
    return true;
  };
  for (int i = 1; i < argc; ++i) {
    const std::string_view a(argv[i]); std::string sv; std::int64_t iv = 0;
    if (a == "--repo-root") { if (!nv(i, a, repo_root_s)) return 2; }
    else if (a == "--truth-json") { if (!nv(i, a, truth_json_s)) return 2; }
    else if (a == "--generate-truth") generate_truth = true;
    else if (a == "--verify-truth") verify_truth = true;
    else if (a == "--allow-unverified-catalog") allow_unverified_cat = true;
    else if (a == "--query" || a == "recommend" || a == "explain") mode_query = true;
    else if (a == "--plan-switch" || a == "plan-switch" || a == "switch") mode_plan_switch = true;
    else if (a == "--request-json") { if (!nv(i, a, sv)) return 2; request_json = sv; }
    else if (a == "--edition") { if (!nv(i, a, sv)) return 2; edition = sv; }
    else if (a == "--nodes") { if (!ni(i, a, iv)) return 2; nodes = iv; }
    else if (a == "--drives-per-node") { if (!ni(i, a, drives_per_node)) return 2; }
    else if (a == "--workload") { if (!nv(i, a, sv)) return 2; workload = sv; }
    else if (a == "--objective") { if (!nv(i, a, sv)) return 2; objective = sv; }
    else if (a == "--required-any-failures") { if (!ni(i, a, req_any_f)) return 2; }
    else if (a == "--hot-replication") { if (!ni(i, a, iv)) return 2; hot_rep = iv; }
    else if (a == "--unified-sla") unified_sla = true;
    else if (a == "--az-count") { if (!ni(i, a, iv)) return 2; az_count = iv; }
    else if (a == "--required-az-failures") { if (!ni(i, a, iv)) return 2; req_az_f = iv; }
    else if (a == "--rack-count") { if (!ni(i, a, iv)) return 2; rack_count = iv; }
    else if (a == "--required-rack-failures") { if (!ni(i, a, iv)) return 2; req_rack_f = iv; }
    else if (a == "--raft-voters") { if (!ni(i, a, iv)) return 2; raft_voters = iv; }
    else if (a == "--required-voter-losses") { if (!ni(i, a, req_voter_losses)) return 2; }
    else if (a == "--strict-power-of-two") strict_p2 = true;
    else if (a == "--allow-unqualified") allow_unqual = true;
    else if (a == "--allow-legacy-1d") allow_legacy_1d = true;
    else if (a == "--force-single-cell") force_single = true;
    else if (a == "--qualification-manifest") { if (!nv(i, a, sv)) return 2; qual_manifest = sv; }
    else if (a == "--qualification-public-key-pem") { if (!nv(i, a, sv)) return 2; qual_pubkey = sv; }
    else if (a == "--from-sides") { if (!nv(i, a, from_sides)) return 2; }
    else if (a == "--from-parities") { if (!nv(i, a, from_parities)) return 2; }
    else if (a == "--to-sides") { if (!nv(i, a, to_sides)) return 2; }
    else if (a == "--to-parities") { if (!nv(i, a, to_parities)) return 2; }
    else if (a == "--logical-bytes") { if (!ni(i, a, iv)) return 2; logical_bytes = iv; }
    else if (a == "--free-target-bytes") { if (!ni(i, a, iv)) return 2; free_target_bytes = iv; }
    else if (a == "--removed-planes-zero-padded") removed_zero = true;
    else if (a == "--requested-fast-path") { if (!nv(i, a, sv)) return 2; req_fast_path = sv; }
    else if (a == "--json") {}
    else { err << "Unknown argument: " << a << "\n"; return 2; }
  }

  const auto repo_root = std::filesystem::weakly_canonical(std::filesystem::path(repo_root_s));
  if (generate_truth || verify_truth) {
    const auto regen = regenerate_truth_artifacts_in_memory(repo_root);
    if (!regen) { err << "Truth regeneration failed: " << regen.error().message << "\n"; return 2; }
    const auto jp = repo_root / "Docs/refactor/Blueprint_Topology_Advisor_Truth.json";
    const auto mp = repo_root / "Docs/refactor/Blueprint_Topology_Advisor_Truth.md";
    if (verify_truth) {
      std::string dj, dm;
      const bool ok_j = read_all_file(jp, dj) && dj == regen.value().truth_json_bytes;
      const bool ok_m = read_all_file(mp, dm) && dm == regen.value().truth_markdown;
      out << J::obj({{"byte_exact_json_regen", ok_j}, {"byte_exact_md_regen", ok_m},
                     {"truth_json_sha256", regen.value().truth_json_sha256}}).dump_pretty(2, false) << "\n";
      return (ok_j && ok_m) ? 0 : 2;
    }
    if (!write_all_file(jp, regen.value().truth_json_bytes) || !write_all_file(mp, regen.value().truth_markdown)) {
      err << "Failed writing regenerated truth files\n"; return 2;
    }
    out << J::obj({{"generated", J::arr({"Docs/refactor/Blueprint_Topology_Advisor_Truth.json", "Docs/refactor/Blueprint_Topology_Advisor_Truth.md"})},
                   {"truth_json_sha256", regen.value().truth_json_sha256},
                   {"pinned_sources", static_cast<std::uint64_t>(kTruthSourceFiles.size())}}).dump_pretty(2, true) << "\n";
    return 0;
  }

  auto emit_invalid = [&](const std::string& detail) {
    out << J::obj({{"schema_version", kAdvisorSpecVersion}, {"status", "REJECTED"},
                   {"rejections", J::arr({J::obj({{"code", "E_INVALID_INPUT"}, {"detail", detail}})})}}).dump_pretty(2, true) << "\n";
    return 2;
  };

  if (mode_plan_switch) {
    SwitchPlanInputV22 spi{};
    if (request_json) {
      J rj; std::string jerr;
      if (!load_request_json_arg(*request_json, in, rj, jerr)) return emit_invalid(jerr);
      for (std::string_view bk : {"removed_planes_zero_padded", "all_six_stripe_proofs_certified"}) {
        if (const auto* bv = rj.find(bk); bv && !bv->is_null() && !bv->is_bool())
          return emit_invalid("Field '" + std::string(bk) + "' must be a JSON boolean (true/false), got " + bv->py_type_name() + ".");
      }
      if (const auto* v = rj.find("from_sides")) spi.src_sides = *v;
      if (const auto* v = rj.find("from_parities")) spi.src_parities = *v;
      if (const auto* v = rj.find("to_sides")) spi.dst_sides = *v;
      if (const auto* v = rj.find("to_parities")) spi.dst_parities = *v;
      if (const auto* v = rj.find("logical_bytes")) spi.logical_bytes = *v;
      if (const auto* v = rj.find("shard_bytes")) spi.shard_bytes = *v;
      if (const auto* v = rj.find("free_target_bytes")) spi.free_target_bytes = *v;
      if (const auto* v = rj.find("per_device_free_bytes")) spi.per_device_free_bytes = *v;
      if (const auto* v = rj.find("removed_planes_zero_padded"); v && v->is_bool()) spi.removed_planes_zero_padded = v->as_bool();
      if (const auto* v = rj.find("all_six_stripe_proofs_certified"); v && v->is_bool()) spi.all_six_stripe_proofs_certified = v->as_bool();
      if (const auto* v = rj.find("requested_fast_path"); v && v->is_string()) spi.requested_fast_path = v->as_string();
    } else {
      std::vector<std::string> errs; std::string e;
      if (!parse_int_csv(from_sides, "--from-sides", spi.src_sides, e)) errs.push_back(e);
      if (!parse_int_csv(from_parities, "--from-parities", spi.src_parities, e)) errs.push_back(e);
      if (!parse_int_csv(to_sides, "--to-sides", spi.dst_sides, e)) errs.push_back(e);
      if (!parse_int_csv(to_parities, "--to-parities", spi.dst_parities, e)) errs.push_back(e);
      if (!errs.empty()) {
        std::string joined; for (std::size_t k = 0U; k != errs.size(); ++k) { if (k > 0U) joined += "; "; joined += errs[k]; }
        return emit_invalid(joined);
      }
      if (logical_bytes) spi.logical_bytes = *logical_bytes;
      if (free_target_bytes) spi.free_target_bytes = *free_target_bytes;
      spi.removed_planes_zero_padded = removed_zero; spi.requested_fast_path = req_fast_path;
    }
    const auto res = evaluate_switch_plan_json(spi);
    out << res.dump_pretty(2, false) << "\n";
    const std::string& st = res.find("status")->as_string();
    return (st == "OK" || st == "CONDITIONAL_NEEDS_STRIPE_PROOF") ? 0 : 2;
  }

  if (mode_query) {
    std::filesystem::path tj(truth_json_s);
    if (tj.is_relative()) tj = repo_root / tj;
    const auto ci = verify_catalog_integrity(tj, repo_root);
    if (!ci.ok && !allow_unverified_cat) {
      out << J::obj({{"schema_version", kAdvisorSpecVersion}, {"status", "REJECTED"}, {"catalog_verified", false},
                     {"rejections", J::arr({J::obj({{"code", "E_UNQUALIFIED_PROFILE"}, {"detail", "Fail-closed catalog check: " + ci.error}})})}}).dump_pretty(2, true) << "\n";
      return 2;
    }
    J req = J::make_object();
    if (request_json) {
      std::string jerr;
      if (!load_request_json_arg(*request_json, in, req, jerr)) return emit_invalid(jerr);
    } else {
      auto opt_s = [](const std::optional<std::string>& v) { return v ? J(*v) : J(nullptr); };
      auto opt_i = [](const std::optional<std::int64_t>& v) { return v ? J(*v) : J(nullptr); };
      req = J::obj({{"edition", opt_s(edition)}, {"storage_nodes", opt_i(nodes)}, {"drives_per_node", drives_per_node},
                    {"workload", opt_s(workload)}, {"objective", opt_s(objective)}, {"required_any_failures", req_any_f},
                    {"unified_sla", unified_sla}, {"az_count", opt_i(az_count)}, {"required_az_failures", opt_i(req_az_f)},
                    {"rack_count", opt_i(rack_count)}, {"required_rack_failures", opt_i(req_rack_f)},
                    {"required_voter_losses", req_voter_losses}, {"strict_power_of_two", strict_p2},
                    {"allow_unqualified", allow_unqual}, {"allow_legacy_1d", allow_legacy_1d},
                    {"force_single_cell", force_single}, {"qualification_manifest", opt_s(qual_manifest)},
                    {"qualification_public_key_pem", opt_s(qual_pubkey)}});
      if (hot_rep) req.set("hot_replication", *hot_rep);
      if (raft_voters) req.set("raft_voters", *raft_voters);
      if (!from_sides.empty() || !from_parities.empty()) {
        J fs, fp; std::string e1, e2;
        if (!parse_int_csv(from_sides, "--from-sides", fs, e1)) return emit_invalid(e1);
        if (!parse_int_csv(from_parities, "--from-parities", fp, e2)) return emit_invalid(e2);
        req.set("switch_from_sides", std::move(fs)); req.set("switch_from_parities", std::move(fp));
      }
      if (logical_bytes) req.set("logical_bytes", *logical_bytes);
      if (free_target_bytes) req.set("free_target_bytes", *free_target_bytes);
    }
    const auto res = query_advisor_json(req, ci.truth_json_sha256, ci.ok);
    out << res.dump_pretty(2, false) << "\n";
    return (res.find("status")->as_string() == "OK") ? 0 : 2;
  }

  err << "Usage: topology_advisor [--query|--plan-switch|--generate-truth|--verify-truth] ...\n";
  return 1;
}

}  // namespace harnessfs::raid::advisor
