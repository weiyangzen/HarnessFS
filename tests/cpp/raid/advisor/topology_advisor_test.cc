#include <harnessfs/raid/advisor/advisor.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::platform::ports;
using namespace harnessfs::platform::ports::w6;
using namespace harnessfs::raid::advisor;
using namespace harnessfs::raid::geometry;

#define HFS_CHECK(cond)                                                        \
  do {                                                                         \
    if (!(cond)) {                                                             \
      std::fprintf(stderr, "HRAID-010 CHECK FAILED at %s:%d: %s\n", __FILE__,  \
                   __LINE__, #cond);                                           \
      std::abort();                                                            \
    }                                                                          \
  } while (false)

std::string to_hex(std::span<const std::uint8_t> data) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string s;
  s.reserve(data.size() * 2U);
  for (std::uint8_t b : data) {
    s.push_back(kHex[b >> 4U]);
    s.push_back(kHex[b & 0x0FU]);
  }
  return s;
}

std::string encode_base64(std::span<const std::uint8_t> data) {
  static constexpr char kTbl[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  for (std::size_t i = 0U; i < data.size(); i += 3U) {
    const std::uint32_t b0 = data[i];
    const std::uint32_t b1 = (i + 1U < data.size()) ? data[i + 1U] : 0U;
    const std::uint32_t b2 = (i + 2U < data.size()) ? data[i + 2U] : 0U;
    const std::uint32_t v = (b0 << 16U) | (b1 << 8U) | b2;
    out.push_back(kTbl[(v >> 18U) & 0x3FU]);
    out.push_back(kTbl[(v >> 12U) & 0x3FU]);
    out.push_back((i + 1U < data.size()) ? kTbl[(v >> 6U) & 0x3FU] : '=');
    out.push_back((i + 2U < data.size()) ? kTbl[v & 0x3FU] : '=');
  }
  return out;
}

std::string make_ed25519_spki_pem(
    const platform::crypto::Ed25519PublicKey& pub) {
  std::array<std::uint8_t, 44> der = {
      0x30U, 0x2AU, 0x30U, 0x05U, 0x06U, 0x03U,
      0x2BU, 0x65U, 0x70U, 0x03U, 0x21U, 0x00U};
  std::copy_n(pub.begin(), 32U, der.begin() + 12);
  return "-----BEGIN PUBLIC KEY-----\n" + encode_base64(der) +
         "\n-----END PUBLIC KEY-----\n";
}

bool has_rejection_code(const AdvisorJsonValue& resp, std::string_view code) {
  const auto* rejs = resp.find("rejections");
  if (!rejs || !rejs->is_array()) return false;
  for (const auto& r : rejs->as_array()) {
    const auto* c = r.find("code");
    if (c && c->is_string() && c->as_string() == code) return true;
  }
  return false;
}

AdvisorJsonValue must_parse(std::string_view js) {
  auto r = parse_advisor_json(js);
  HFS_CHECK(r.has_value());
  return std::move(r.value());
}

std::optional<std::filesystem::path> locate_repo_root() {
  std::error_code ec;
  std::filesystem::path cur = std::filesystem::current_path(ec);
  for (int depth = 0; depth < 8 && !cur.empty(); ++depth) {
    if (std::filesystem::is_regular_file(
            cur / "Docs/refactor/Blueprint_Topology_Advisor_Truth.json", ec) &&
        std::filesystem::is_regular_file(
            cur / "Docs/refactor/Blueprint_Topology_Advisor_Truth.md", ec)) {
      return cur;
    }
    if (cur == cur.parent_path()) break;
    cur = cur.parent_path();
  }
  return std::nullopt;
}

void test_json_codec_and_128bit_math() {
  HFS_CHECK(!parse_advisor_json("{malformed").has_value());
  HFS_CHECK(!parse_advisor_json("").has_value());
  HFS_CHECK(!parse_advisor_json("{\"a\":1} trailing").has_value());
  HFS_CHECK(parse_advisor_json("{\"x\":NaN}").has_value());

  const auto obj = must_parse(R"({"b":1,"a":[true,false,null,3.5,"hi\n"]})");
  HFS_CHECK(obj.dump_compact_sorted(true) ==
            R"({"a":[true,false,null,3.5,"hi\n"],"b":1})");

  // Python float round & shortest formatting boundaries:
  HFS_CHECK(py_format_float(py_round(0.0001, 6)) == "0.0001");
  HFS_CHECK(py_format_float(py_round(1.0, 2)) == "1.0");
  HFS_CHECK(py_format_float(py_round(4096.0 / 729.0, 4)) == "5.6187");

  // Exact 128-bit ceiling division at L = 6 * 2^54 + 1:
  const std::uint64_t big_l = 6ULL * (1ULL << 54U) + 1ULL;
  SwitchPlanInputV22 spi{};
  spi.src_sides = must_parse("[8]");
  spi.src_parities = must_parse("[1]");
  spi.dst_sides = must_parse("[8]");
  spi.dst_parities = must_parse("[2]");
  spi.logical_bytes = AdvisorJsonValue(big_l);
  spi.shard_bytes = AdvisorJsonValue(4096U);
  const auto sw = evaluate_switch_plan_json(spi);
  HFS_CHECK(sw.find("status")->as_string() == "OK");
  const Int128 exp_stripes =
      u128_ceil_div(Int128::from_u64(big_l), Int128::from_u64(6ULL * 4096ULL));
  const Int128 exp_cap =
      u128_mul(u128_mul(exp_stripes, Int128::from_u64(8ULL)),
               Int128::from_u64(4096ULL));
  HFS_CHECK(sw.find("min_target_capacity_bytes")->as_int() == exp_cap);
}

void test_all_14_rejection_codes_and_antipatterns() {
  HFS_CHECK(mandatory_rejection_codes().size() == 14U);
  HFS_CHECK(extra_validation_codes().size() == 3U);
  HFS_CHECK(agent_antipatterns().size() == 11U);

  // NEEDS_INPUT check
  const auto ni = query_advisor_json(must_parse(R"({"edition":"enterprise"})"));
  HFS_CHECK(ni.find("status")->as_string() == "NEEDS_INPUT");

  struct Case {
    const char* code;
    AdvisorJsonValue resp;
  };
  std::vector<Case> cases;
  auto q = [](std::string_view js) {
    return query_advisor_json(must_parse(js));
  };
  cases.push_back(
      {"E_EDITION_LIMIT",
       q(R"({"edition":"community","storage_nodes":5,"workload":"mixed"})")});
  cases.push_back(
      {"E_NOT_POWER_OF_TWO",
       q(R"({"edition":"enterprise","storage_nodes":6,"workload":"mixed"})")});
  cases.push_back(
      {"E_EMPTY_AXIS",
       q(R"({"edition":"enterprise","storage_nodes":8,"workload":"mixed","requested_max_axis_width":2,"requested_axis_parity":2})")});
  cases.push_back(
      {"E_GF_WIDTH",
       q(R"({"edition":"enterprise","storage_nodes":512,"workload":"mixed","requested_max_axis_width":512})")});
  cases.push_back(
      {"E_DIMENSION_LIMIT",
       q(R"({"edition":"enterprise","storage_nodes":128,"workload":"mixed","requested_dimensions":7})")});
  cases.push_back(
      {"E_DOMAIN_ALIAS",
       q(R"({"edition":"enterprise","storage_nodes":64,"workload":"mixed","shared_rack_tor_alias":true})")});
  cases.push_back(
      {"E_DOMAIN_OVERLOAD",
       q(R"({"edition":"enterprise","storage_nodes":8,"workload":"mixed","rack_occupancy":[5,1,1,1],"required_rack_failures":1})")});
  cases.push_back(
      {"E_NODE_COLOCATION",
       q(R"({"edition":"enterprise","storage_nodes":8,"drives_per_node":24,"workload":"mixed","allow_node_colocation":true})")});
  cases.push_back(
      {"E_HOT_WEAKER_THAN_SLA",
       q(R"({"edition":"enterprise","storage_nodes":8,"workload":"sequential_media","required_any_failures":2,"hot_replication":0,"unified_sla":true})")});
  cases.push_back(
      {"E_QUORUM_UNAVAILABLE",
       q(R"({"edition":"community","storage_nodes":4,"workload":"mixed","az_count":2,"required_az_failures":1})")});
  cases.push_back(
      {"E_STRIPE_TOO_LARGE",
       q(R"({"edition":"enterprise","storage_nodes":131072,"workload":"mixed","force_single_cell":true,"allow_unqualified":true})")});
  cases.push_back(
      {"E_UNQUALIFIED_PROFILE",
       q(R"({"edition":"enterprise","storage_nodes":64,"workload":"mixed","require_signed_qualification":true})")});
  {
    SwitchPlanInputV22 s{};
    s.src_sides = must_parse("[8]");
    s.src_parities = must_parse("[1]");
    s.dst_sides = must_parse("[8]");
    s.dst_parities = must_parse("[2]");
    s.logical_bytes = AdvisorJsonValue(10ULL * 1024ULL * 1024ULL * 1024ULL);
    s.free_target_bytes = AdvisorJsonValue(1024ULL);
    cases.push_back({"E_MIGRATION_ENOSPC", evaluate_switch_plan_json(s)});
  }
  {
    SwitchPlanInputV22 s{};
    s.src_sides = must_parse("[4,4]");
    s.src_parities = must_parse("[1,1]");
    s.dst_sides = must_parse("[4,4]");
    s.dst_parities = must_parse("[2,1]");
    s.logical_bytes = AdvisorJsonValue(16ULL * 1024ULL * 1024ULL);
    s.removed_planes_zero_padded = true;
    s.requested_fast_path = "APPEND_Q";
    cases.push_back({"E_APPEND_Q_INELIGIBLE", evaluate_switch_plan_json(s)});
  }

  std::set<std::string> triggered;
  for (const auto& c : cases) {
    HFS_CHECK(c.resp.find("status")->as_string() == "REJECTED");
    HFS_CHECK(has_rejection_code(c.resp, c.code));
    triggered.emplace(c.code);
  }
  HFS_CHECK(triggered.size() == 14U);

  // Extra 3 codes: E_INVALID_INPUT, E_REPAIR_WINDOW_EXCEEDED, SLA_UNSATISFIABLE
  HFS_CHECK(has_rejection_code(
      q(R"({"edition":"enterprise","storage_nodes":8,"workload":"mixed","unified_sla":"false"})"),
      "E_INVALID_INPUT"));
  HFS_CHECK(has_rejection_code(
      q(R"({"edition":"enterprise","storage_nodes":8,"workload":"mixed","repair_window_sec":1.0})"),
      "E_REPAIR_WINDOW_EXCEEDED"));
  HFS_CHECK(has_rejection_code(
      q(R"({"edition":"enterprise","storage_nodes":8,"workload":"mixed","required_any_failures":99})"),
      "SLA_UNSATISFIABLE"));
}

void test_bounded_dp_waterline_binpack_and_signed_manifest() {
  // 1. Bounded-DP heterogeneous non-2^K partitions:
  const auto p96 = compute_bounded_dp_non_p2_partition(96ULL, 512U);
  HFS_CHECK(p96.active_nodes == 96ULL && p96.spare_nodes == 0ULL &&
            p96.heterogeneous &&
            p96.cell_sizes_desc == (std::vector<std::uint32_t>{64U, 32U}));
  const auto p1025 = compute_bounded_dp_non_p2_partition(1025ULL, 512U);
  HFS_CHECK(p1025.active_nodes == 1024ULL && p1025.spare_nodes == 1ULL &&
            p1025.cell_sizes_desc == (std::vector<std::uint32_t>{512U, 512U}));
  const auto p25 = compute_bounded_dp_non_p2_partition(25ULL, 512U);
  HFS_CHECK(p25.active_nodes == 24ULL && p25.spare_nodes == 1ULL &&
            p25.cell_sizes_desc == (std::vector<std::uint32_t>{16U, 8U}));
  const auto p5000 = compute_bounded_dp_non_p2_partition(5000ULL, 512U);
  HFS_CHECK(p5000.active_nodes == 5000ULL && p5000.spare_nodes == 0ULL);

  // 2. Waterline unequal-capacity efficiency:
  const auto wl = query_advisor_json(must_parse(
      R"({"edition":"community","storage_nodes":4,"node_capacities_tb":[1,10,10,10],"workload":"monorepo_forge"})"));
  HFS_CHECK(wl.find("status")->as_string() == "OK");
  HFS_CHECK(wl.find("recommended")
                ->find("waterline_usable_logical_tb")
                ->as_double() == 3.0);

  // 3. Multi-cell [7,7,7,7,4] 2x(4x4) R5 REJECT vs R6 PASS + [3,3,3,3,2,2]:
  const auto mc_r5 = query_advisor_json(must_parse(
      R"({"edition":"enterprise","storage_nodes":32,"workload":"mixed","rack_occupancy":[7,7,7,7,4],"required_rack_failures":1,"requested_dimensions":2,"requested_axis_parity":1,"requested_max_axis_width":4})"));
  HFS_CHECK(mc_r5.find("status")->as_string() == "REJECTED" &&
            has_rejection_code(mc_r5, "E_DOMAIN_OVERLOAD"));
  const auto mc_r6 = query_advisor_json(must_parse(
      R"({"edition":"enterprise","storage_nodes":32,"workload":"mixed","rack_occupancy":[7,7,7,7,4],"required_rack_failures":1,"requested_dimensions":2,"requested_axis_parity":2,"requested_max_axis_width":4})"));
  HFS_CHECK(mc_r6.find("status")->as_string() == "OK" &&
            mc_r6.find("recommended")->find("cells")->as_int().to_u64() == 2ULL);

  // 4. Real cryptographic Ed25519 signed qualification_profiles.json verification:
  platform::crypto::Blake3Hasher bh;
  bh.update("HRAID010-QUAL-SEED-V1");
  const auto seed = bh.finalize();
  const auto kp = platform::crypto::ed25519_from_seed(seed).value();

  AdvisorJsonValue unsigned_man = must_parse(
      R"({"schema":"harnessfs.w6.qualification_profiles.v1","signer_key_id":"m055-test-ed25519","qualified_profiles":[{"sides":[8,8],"parities":[2,2],"shard_bytes":4194304,"max_qualified_nodes":64,"max_qualified_cells":1,"domain_layout":"any","fault_cells_verified":true}]})");
  const std::string unsigned_bytes = unsigned_man.dump_compact_sorted(true);
  const std::string sha = sha256_hex_bytes(unsigned_bytes);
  const auto sig = platform::crypto::ed25519_sign(seed, unsigned_bytes).value();

  AdvisorJsonValue signed_man = unsigned_man;
  signed_man.set("manifest_sha256", sha);
  signed_man.set("ed25519_signature_hex", to_hex(sig));

  const auto td = std::filesystem::temp_directory_path() /
                  ("hfs_hraid010_qual_" + sha.substr(0U, 12U));
  std::filesystem::create_directories(td);
  const auto man_p = td / "qualification_profiles.json";
  const auto pub_p = td / "qual_pub.pem";
  {
    std::ofstream ofs(man_p);
    ofs << signed_man.dump_pretty(2, false) << "\n";
  }
  {
    std::ofstream ofs(pub_p);
    ofs << make_ed25519_spki_pem(kp.public_key);
  }

  // (a) Verified signed manifest -> QUALIFIED_SIGNED!
  AdvisorJsonValue q_signed = must_parse(
      R"({"edition":"enterprise","storage_nodes":64,"workload":"mixed","require_signed_qualification":true})");
  q_signed.set("qualification_manifest", man_p.string());
  q_signed.set("qualification_public_key_pem", pub_p.string());
  const auto r_ok = query_advisor_json(q_signed);
  HFS_CHECK(r_ok.find("status")->as_string() == "OK");
  HFS_CHECK(r_ok.find("recommended")->find("qualification_status")->as_string() ==
            "QUALIFIED_SIGNED");

  // (b) Without pubkey -> NEVER awards QUALIFIED_SIGNED!
  AdvisorJsonValue q_nopub = must_parse(
      R"({"edition":"enterprise","storage_nodes":64,"workload":"mixed","require_signed_qualification":true})");
  q_nopub.set("qualification_manifest", man_p.string());
  const auto r_nopub = query_advisor_json(q_nopub);
  HFS_CHECK(r_nopub.find("status")->as_string() == "REJECTED" &&
            has_rejection_code(r_nopub, "E_UNQUALIFIED_PROFILE"));

  // (c) Tampered signature -> fails closed with E_UNQUALIFIED_PROFILE!
  auto bad_sig = sig;
  bad_sig[0] ^= 0xFFU;
  signed_man.set("ed25519_signature_hex", to_hex(bad_sig));
  {
    std::ofstream ofs(man_p);
    ofs << signed_man.dump_pretty(2, false) << "\n";
  }
  const auto r_tamper = query_advisor_json(q_signed);
  HFS_CHECK(r_tamper.find("status")->as_string() == "REJECTED" &&
            has_rejection_code(r_tamper, "E_UNQUALIFIED_PROFILE"));

  std::error_code ec;
  std::filesystem::remove_all(td, ec);
}

void test_di_port_truth_regen_and_tsan() {
  // 1. Concrete TopologyAdvisorPort DI adapter (for PLT-016):
  const auto repo = locate_repo_root();
  TopologyAdvisorEngineV22 engine =
      repo.has_value() ? TopologyAdvisorEngineV22(*repo)
                       : TopologyAdvisorEngineV22();
  TopologyAdvisorQueryV22 q{};
  q.edition = "enterprise";
  q.storage_nodes = 64ULL;
  q.workload = "monorepo_forge";
  q.objective = "balanced";
  const auto rec = engine.recommend(q);
  HFS_CHECK(rec.has_value() && rec.value().rejection == TopologyRejectionCode::none);
  HFS_CHECK(rec.value().cells == 1ULL && rec.value().geometry.dimensions == 2U);
  const auto expl = engine.explain_json(q);
  HFS_CHECK(expl.has_value() && expl.value().find("\"status\": \"OK\"") != std::string::npos);

  const auto g_4x4_55 = ProductGeometryDescriptor::from_sides(
                            std::array<std::uint16_t, 2>{4U, 4U},
                            std::array<std::uint8_t, 2>{1U, 1U}, 4096U)
                            .value();
  const auto g_4x4_56 = ProductGeometryDescriptor::from_sides(
                            std::array<std::uint16_t, 2>{4U, 4U},
                            std::array<std::uint8_t, 2>{1U, 2U}, 4096U)
                            .value();
  const auto sw = engine.plan_switch(g_4x4_55.wire(), g_4x4_56.wire(),
                                     6ULL * 4096ULL, 1024ULL * 1024ULL, true);
  HFS_CHECK(sw.has_value() && sw.value().rejection == TopologyRejectionCode::none &&
            sw.value().recommended_operation == format::w6::HfptOperation::append_q &&
            sw.value().conditional_needs_stripe_proof);

  // 2. Byte-exact in-memory Truth JSON & MD regeneration check against disk:
  if (repo.has_value()) {
    const auto regen = regenerate_truth_artifacts_in_memory(*repo);
    HFS_CHECK(regen.has_value());
    auto slurp = [](const std::filesystem::path& p) {
      std::ifstream ifs(p, std::ios::binary);
      std::ostringstream oss;
      oss << ifs.rdbuf();
      return oss.str();
    };
    const std::string disk_json =
        slurp(*repo / "Docs/refactor/Blueprint_Topology_Advisor_Truth.json");
    const std::string disk_md =
        slurp(*repo / "Docs/refactor/Blueprint_Topology_Advisor_Truth.md");
    HFS_CHECK(regen.value().truth_json_bytes == disk_json);
    HFS_CHECK(regen.value().truth_markdown == disk_md);

    const auto ci = verify_catalog_integrity(
        *repo / "Docs/refactor/Blueprint_Topology_Advisor_Truth.json", *repo);
    HFS_CHECK(ci.ok && ci.truth_json_sha256 == regen.value().truth_json_sha256);
  }

  // 3. TSan concurrent query stress across 4 threads:
  std::vector<std::thread> workers;
  for (unsigned t = 0U; t != 4U; ++t) {
    workers.emplace_back([t]() {
      const std::array<std::uint64_t, 4> scales = {16ULL, 64ULL, 96ULL, 1025ULL};
      for (unsigned it = 0U; it != 10U; ++it) {
        AdvisorJsonValue r = AdvisorJsonValue::make_object();
        r.set("edition", "enterprise");
        r.set("storage_nodes", scales[(t + it) % scales.size()]);
        r.set("workload", (it % 2U == 0U) ? "monorepo_forge" : "archive");
        const auto out = query_advisor_json(r);
        HFS_CHECK(out.find("status")->as_string() == "OK");
      }
    });
  }
  for (auto& th : workers) th.join();
}

}  // namespace

int main(int argc, char** argv) {
  if (argc > 1) {
    return run_advisor_cli(argc, argv, std::cin, std::cout, std::cerr);
  }
  test_json_codec_and_128bit_math();
  test_all_14_rejection_codes_and_antipatterns();
  test_bounded_dp_waterline_binpack_and_signed_manifest();
  test_di_port_truth_regen_and_tsan();
  std::printf("HRAID-010 T0 SUITE (R-15): ALL CHECKS PASSED\n");
  return 0;
}
