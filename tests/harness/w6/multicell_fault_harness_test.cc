#include "tests/harness/w6/multicell_fault_harness.hpp"
#include "harnessfs/format/w6/feature_and_opcodes.hpp"

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>

namespace {

using namespace harnessfs::harness;
using namespace harnessfs::harness::w6;

void check(bool cond, const char* msg) {
  if (!cond) {
    std::cerr << "w6_multicell_harness_test FAIL: " << msg << '\n';
    std::exit(1);
  }
}

void emit_cpp_w6_trace(const std::string& path) {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  check(out.good(), "open trace output");
  const auto full_mask = harnessfs::format::w6::kFullV22Mask;
  check(full_mask == 0x0E3FULL, "expected Wave-6 0x0E3F full feature mask");
  out << "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":1,\"event\":\"feature_activation\",\"committed_mask\":" << full_mask << "}\n"
      << "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":2,\"event\":\"raft_commit\",\"cell_id\":0,\"voter_quorum\":2,\"voters_total\":3,\"authority_epoch\":1,\"log_index\":1,\"txn_digest\":\"e705bc07\",\"idem_key\":\"scope0:1:p1:c1:1\"}\n"
      << "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":3,\"event\":\"ref_batch_commit\",\"refs_requested\":2,\"refs_applied\":2,\"all_authorized\":true,\"all_cas_ok\":true,\"policy_root\":\"pol1\",\"expected_policy_root\":\"pol1\"}\n"
      << "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":4,\"event\":\"ref_batch_commit\",\"refs_requested\":2,\"refs_applied\":0,\"all_authorized\":false,\"all_cas_ok\":true,\"policy_root\":\"pol1\",\"expected_policy_root\":\"pol1\"}\n"
      << "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":5,\"event\":\"object_publish\",\"object_id\":\"blob_w6_1\",\"generation\":1,\"blob_staged\":true,\"tree_staged\":true,\"commit_staged\":true,\"receipts_collected\":16,\"receipts_required\":16}\n"
      << "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":6,\"event\":\"gc_root_attach\",\"object_id\":\"blob_w6_1\",\"generation\":1,\"slot_d\":5}\n"
      << "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":7,\"event\":\"gc_root_detach\",\"object_id\":\"blob_w6_1\",\"generation\":1,\"slot_d\":5}\n"
      << "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":8,\"event\":\"gc_tombstone\",\"object_id\":\"blob_w6_1\",\"generation\":1,\"dirty_reconciled\":true}\n"
      << "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":9,\"event\":\"mr_update\",\"mr_id\":\"mr-42\",\"rev\":2,\"policy_epoch\":1}\n"
      << "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":10,\"event\":\"mr_merge\",\"mr_id\":\"mr-42\",\"rev\":2,\"policy_epoch\":1,\"approval_rev\":2,\"approval_policy_epoch\":1,\"sig_alg_valid\":true,\"check_rev\":2,\"check_lease_valid\":true}\n"
      << "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":11,\"event\":\"product_encode_check\",\"order_a_digest\":\"d31f05ae\",\"order_b_digest\":\"d31f05ae\"}\n"
      << "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":12,\"event\":\"product_decode_cancel\",\"data_shards_d\":4,\"peeling_resolved\":false,\"residual_rank\":4,\"cancelled\":true}\n"
      << "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":13,\"event\":\"hfpt_transition\",\"plan_id\":\"plan_w6\",\"from_phase\":0,\"to_phase\":1,\"active_source_readers\":1,\"target_verified\":false,\"source_retired\":false}\n"
      << "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":14,\"event\":\"hfpt_transition\",\"plan_id\":\"plan_w6\",\"from_phase\":1,\"to_phase\":2,\"active_source_readers\":1,\"target_verified\":false,\"source_retired\":false}\n"
      << "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":15,\"event\":\"hfpt_transition\",\"plan_id\":\"plan_w6\",\"from_phase\":2,\"to_phase\":3,\"active_source_readers\":1,\"target_verified\":false,\"source_retired\":false}\n"
      << "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":16,\"event\":\"hfpt_transition\",\"plan_id\":\"plan_w6\",\"from_phase\":3,\"to_phase\":4,\"active_source_readers\":1,\"target_verified\":true,\"source_retired\":false}\n"
      << "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":17,\"event\":\"hfpt_transition\",\"plan_id\":\"plan_w6\",\"from_phase\":4,\"to_phase\":5,\"active_source_readers\":1,\"target_verified\":true,\"source_retired\":false}\n"
      << "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":18,\"event\":\"hfpt_transition\",\"plan_id\":\"plan_w6\",\"from_phase\":5,\"to_phase\":6,\"active_source_readers\":1,\"target_verified\":true,\"source_retired\":false}\n"
      << "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":19,\"event\":\"hfpt_transition\",\"plan_id\":\"plan_w6\",\"from_phase\":6,\"to_phase\":7,\"active_source_readers\":0,\"target_verified\":true,\"source_retired\":true}\n"
      << "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":20,\"event\":\"append_q_eval\",\"is_drop_q\":false,\"target_axis\":1,\"src_p0\":1,\"src_p1\":1,\"live_shards\":6,\"merkle_ok\":true,\"budget_shards\":8,\"domain_ok\":true,\"fresh_receipts\":true,\"admitted\":true}\n"
      << "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":21,\"event\":\"append_q_eval\",\"is_drop_q\":false,\"target_axis\":0,\"src_p0\":1,\"src_p1\":1,\"live_shards\":4,\"merkle_ok\":true,\"budget_shards\":8,\"domain_ok\":true,\"fresh_receipts\":true,\"admitted\":false}\n"
      << "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":22,\"event\":\"range_owner_write\",\"range_id\":\"ns-r0\",\"cell_id\":0,\"directory_epoch\":1}\n"
      << "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":23,\"event\":\"cell_move_commit\",\"range_id\":\"ns-r0\",\"cell_id\":1,\"directory_epoch\":2}\n"
      << "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":24,\"event\":\"durability_sla_admit\",\"f_cold\":8,\"f_hot\":1,\"f_meta\":2,\"has_unflushed_hot\":true,\"split_hot_cold\":false,\"domain_valid\":true,\"required_f\":1,\"advertised_e2e_f\":1,\"advertised_f_any\":8,\"admitted\":true}\n";
  check(out.good(), "flush trace output");
}

void emit_cpp_w6_history(const std::string& path) {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  check(out.good(), "open history output");
  out << "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":1,\"invoke_tick\":1,\"return_tick\":5,\"outcome\":\"uncertain\",\"kind\":\"certified_root_txn\",\"range_id\":\"ns-r0\",\"cell_id\":0,\"directory_epoch\":1,\"authority_epoch\":1,\"voter_quorum\":2,\"voters_total\":3,\"idem_key\":\"s0:1:p1:c1:1\",\"request_digest\":\"dig1\",\"ref_name\":\"refs/heads/main\",\"ref_name_2\":\"refs/heads/rel\",\"expected_old\":\"init\",\"new_value\":\"commit1\",\"expected_gen\":0,\"applied_refs_count\":2,\"committed_gen\":1}\n"
      << "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":2,\"invoke_tick\":3,\"return_tick\":6,\"outcome\":\"ok\",\"kind\":\"certified_root_txn\",\"range_id\":\"ns-r0\",\"cell_id\":0,\"directory_epoch\":1,\"authority_epoch\":2,\"voter_quorum\":2,\"voters_total\":3,\"idem_key\":\"s0:1:p1:c1:1\",\"request_digest\":\"dig1\",\"ref_name\":\"refs/heads/main\",\"ref_name_2\":\"refs/heads/rel\",\"expected_old\":\"init\",\"new_value\":\"commit1\",\"expected_gen\":0,\"applied_refs_count\":2,\"committed_gen\":1}\n"
      << "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":3,\"invoke_tick\":4,\"return_tick\":7,\"outcome\":\"ok\",\"kind\":\"read_ref\",\"range_id\":\"ns-r0\",\"cell_id\":0,\"directory_epoch\":1,\"authority_epoch\":2,\"ref_name\":\"refs/heads/rel\",\"observed_value\":\"commit1\",\"observed_gen\":1}\n"
      << "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":4,\"invoke_tick\":8,\"return_tick\":10,\"outcome\":\"ok\",\"kind\":\"cell_move_commit\",\"range_id\":\"ns-r0\",\"plan_id\":\"plan_w6\",\"from_cell\":0,\"to_cell\":1,\"old_dir_epoch\":1,\"new_dir_epoch\":2,\"hfpt_phase\":5,\"dest_ready_cert\":true,\"source_retired\":false}\n"
      << "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":5,\"invoke_tick\":11,\"return_tick\":12,\"outcome\":\"rejected\",\"kind\":\"certified_root_txn\",\"range_id\":\"ns-r0\",\"cell_id\":0,\"directory_epoch\":1,\"authority_epoch\":2,\"voter_quorum\":2,\"voters_total\":3,\"idem_key\":\"s0:1:p1:c1:2\",\"request_digest\":\"dig2\",\"ref_name\":\"refs/heads/main\",\"expected_old\":\"commit1\",\"new_value\":\"stale\",\"expected_gen\":1,\"applied_refs_count\":0,\"committed_gen\":0}\n"
      << "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":6,\"invoke_tick\":13,\"return_tick\":15,\"outcome\":\"ok\",\"kind\":\"certified_root_txn\",\"range_id\":\"ns-r0\",\"cell_id\":1,\"directory_epoch\":2,\"authority_epoch\":1,\"voter_quorum\":2,\"voters_total\":3,\"idem_key\":\"s0:1:p1:c1:3\",\"request_digest\":\"dig3\",\"ref_name\":\"refs/heads/main\",\"expected_old\":\"commit1\",\"new_value\":\"commit2\",\"expected_gen\":1,\"applied_refs_count\":1,\"committed_gen\":2}\n"
      << "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":7,\"invoke_tick\":16,\"return_tick\":17,\"outcome\":\"ok\",\"kind\":\"hfpt_retire\",\"plan_id\":\"plan_w6\",\"hfpt_phase\":7,\"active_source_readers\":0}\n";
  check(out.good(), "flush history output");
}

}  // namespace

int main(int argc, char** argv) {
  std::string trace_path;
  std::string history_path;
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    if (arg == "--emit-w6-trace" && i + 1 < argc) {
      trace_path = argv[++i];
    } else if (arg == "--emit-w6-history" && i + 1 < argc) {
      history_path = argv[++i];
    } else {
      std::cerr << "unknown arg: " << arg << '\n';
      return 2;
    }
  }

  // 1. Multi-cell netns validation & plan generation
  MultiCellNetnsPlanSpec net_spec{};
  std::string err;
  check(validate_multicell_netns_spec(net_spec, &err), "default multi-cell netns valid");
  check(build_multicell_netns_setup_plan(net_spec).size() >= 20, "netns setup plan populated");
  check(build_multicell_asymmetric_partition_plan(net_spec).size() == 4, "asymmetric partition plan has 4 steps");
  check(build_multicell_netns_teardown_plan(net_spec).size() == 4, "netns teardown plan has 4 steps");

  auto bad_net = net_spec;
  bad_net.cells[1].netns_name = bad_net.cells[0].netns_name;
  check(!validate_multicell_netns_spec(bad_net, &err), "duplicate netns rejected");

  auto bad_shell = net_spec;
  bad_shell.bridge_name = "br0;rm -rf /";
  check(!validate_multicell_netns_spec(bad_shell, &err), "shell metachars rejected");

  // 2. Multi-cell dm-flakey validation (forbids loopback/mdadm)
  MultiCellDmFlakeySpec flakey_spec{};
  check(validate_multicell_dm_flakey_spec(flakey_spec, &err), "default dm-flakey valid");
  check(build_multicell_dm_flakey_plan(flakey_spec).size() == 8, "dm-flakey 8-step lifecycle");

  auto bad_loop = flakey_spec;
  bad_loop.device.backing_device = "/dev/loop0";
  check(!validate_multicell_dm_flakey_spec(bad_loop, &err), "loopback dm-flakey rejected");

  // 3. HFPT 9-phase transition & crash campaign validation
  HfptCrashCampaignSpec camp{};
  check(validate_hfpt_crash_campaign(camp, &err), "all 9 crash phases valid");
  check(is_legal_hfpt_phase_transition(0, 1), "0->1 legal");
  check(is_legal_hfpt_phase_transition(4, 8), "4->8 abort legal");
  check(!is_legal_hfpt_phase_transition(5, 8), "5->8 post-commit abort illegal");
  check(!is_legal_hfpt_phase_transition(6, 8), "6->8 post-commit abort illegal");

  auto incomplete_camp = camp;
  incomplete_camp.crash_phases.pop_back();
  check(!validate_hfpt_crash_campaign(incomplete_camp, &err), "missing phase 8 rejected");

  // 4. Multi-cell anti-gaming evidence verification
  LiveClusterEvidence good_ev;
  good_ev.proc_mounts = "/dev/nvme1n1 /mnt/hfs ext4 rw 0 0\n";
  good_ev.ss_tnp =
      "ESTAB 0 0 10.88.0.11:7400 10.88.0.11:41001 users:((\"hfsd\",pid=101,fd=9))\n"
      "ESTAB 0 0 10.88.0.11:7401 10.88.0.11:41002 users:((\"hfsd\",pid=102,fd=9))\n"
      "ESTAB 0 0 10.88.0.11:7402 10.88.0.11:41003 users:((\"hfsd\",pid=103,fd=9))\n"
      "ESTAB 0 0 10.88.0.12:7410 10.88.0.12:42001 users:((\"hfsd\",pid=201,fd=9))\n"
      "ESTAB 0 0 10.88.0.12:7411 10.88.0.12:42002 users:((\"hfsd\",pid=202,fd=9))\n"
      "ESTAB 0 0 10.88.0.12:7412 10.88.0.12:42003 users:((\"hfsd\",pid=203,fd=9))\n";
  good_ev.fdatasync_count = 12;
  good_ev.tls13_handshakes = 6;
  const auto good_rep = verify_multicell_anti_gaming_evidence(good_ev, 2, 3);
  check(good_rep.ok && good_rep.pid_count == 6, "6-PID 2-cell evidence accepted");

  auto few_ev = good_ev;
  few_ev.ss_tnp =
      "ESTAB 0 0 10.88.0.11:7400 10.88.0.11:41001 users:((\"hfsd\",pid=101,fd=9))\n"
      "ESTAB 0 0 10.88.0.11:7401 10.88.0.11:41002 users:((\"hfsd\",pid=102,fd=9))\n"
      "ESTAB 0 0 10.88.0.11:7402 10.88.0.11:41003 users:((\"hfsd\",pid=103,fd=9))\n";
  check(!verify_multicell_anti_gaming_evidence(few_ev, 2, 3).ok, "3-PID evidence rejected for 2-cell requirement");

  auto nfs_ev = good_ev;
  nfs_ev.proc_mounts = "10.0.0.1:/exp /mnt/hfs nfs4 rw 0 0\n";
  check(!verify_multicell_anti_gaming_evidence(nfs_ev, 2, 3).ok, "nfs4 substitution rejected");

  // 5. Honest exit-77 qualification guard on non-Linux hosts
#ifndef __linux__
  for (auto tier : {HardwareTier::t1, HardwareTier::t2, HardwareTier::t2_plus}) {
    const auto pr = probe_multicell_live_environment(tier, true, true, true);
    check(!pr.qualified && pr.exit_code == kExitUnqualifiedEnv,
          "non-Linux host must return exit 77 UNQUALIFIED_ENV");
  }
#endif

  if (!trace_path.empty()) emit_cpp_w6_trace(trace_path);
  if (!history_path.empty()) emit_cpp_w6_history(history_path);

  std::cout << "w6_multicell_harness_test: ALL CHECKS PASSED\n";
  return 0;
}
