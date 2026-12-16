#![forbid(unsafe_code)]

use harnessfs_model_w6::checker::{
    run_all_invariants, run_mutation_suite, validate_certificate_json,
};
use harnessfs_model_w6::gf256::{
    evaluate_append_q_guard, verify_exhaustive_stopping_sets, verify_gf256_primitive_and_mds,
    AppendQRequest, AppendQVerdict,
};
use harnessfs_model_w6::trace::verify_trace_reader;
use harnessfs_model_w6::ALL_W6_INVARIANTS;

#[test]
fn gf256_primitive_mds_and_stopping_set_witnesses_exact() {
    let (cycle, mds_pairs) = verify_gf256_primitive_and_mds().expect("gf256 mds");
    assert_eq!(cycle, 255);
    assert_eq!(mds_pairs, 254 * 253 / 2);

    let rep = verify_exhaustive_stopping_sets().expect("196,860 stopping set masks");
    assert_eq!(rep.total_masks_checked, 196_860);
    assert_eq!(rep.min_stopping_4x4_55, 4);
    assert_eq!(rep.min_stopping_4x4_56, 6);
    assert_eq!(rep.min_stopping_4x4_66, 9);
    assert_eq!(rep.min_stopping_2x2x2, 8);
    assert_eq!(rep.witness_recoverable_det, 0x05);
    assert_eq!(rep.witness_recoverable_rank, 4);
    assert_eq!(rep.witness_diagonal_det, 0x00);
    assert!(rep.witness_diagonal_rank < 4);
}

#[test]
fn append_q_guard_enforces_compact_stride_and_relocation_budget() {
    let ok_outer = AppendQRequest {
        is_drop_q: false,
        target_axis: 1,
        src_p: [1, 1],
        live_logical_shards: 6, // outermost axis zero-padded tail <= 2*3
        merkle_verified: true,
        available_budget_shards: 8,
        domain_valid: true,
        fresh_receipts_and_gen: true,
    };
    assert!(matches!(
        evaluate_append_q_guard(ok_outer, false),
        AppendQVerdict::Admitted {
            relocated_shards: 4,
            new_shards: 4
        }
    ));

    // Interior axis 0 shift with 4 live shards MUST reject
    let mut bad_interior = ok_outer;
    bad_interior.target_axis = 0;
    bad_interior.live_logical_shards = 4;
    assert_eq!(
        evaluate_append_q_guard(bad_interior, false),
        AppendQVerdict::Rejected("E_APPEND_Q_INELIGIBLE")
    );

    // Nonzero/live data in removed outermost plane (7 shards > 6) MUST reject
    let mut bad_tail = ok_outer;
    bad_tail.live_logical_shards = 7;
    assert_eq!(
        evaluate_append_q_guard(bad_tail, false),
        AppendQVerdict::Rejected("E_APPEND_Q_INELIGIBLE")
    );

    // Q-only budget (4 shards) without P/PP relocation budget MUST reject
    let mut bad_budget = ok_outer;
    bad_budget.available_budget_shards = 4;
    assert_eq!(
        evaluate_append_q_guard(bad_budget, false),
        AppendQVerdict::Rejected("E_MIGRATION_ENOSPC")
    );
}

#[test]
fn bounded_model_all_12_invariants_pass_deterministically() {
    let c1 = run_all_invariants().expect("first run");
    let c2 = run_all_invariants().expect("second run");
    assert!(c1.passed());
    assert_eq!(c1.invariants.len(), 12);
    assert_eq!(c1.total_violations, 0);
    let j1 = c1.to_pretty_json();
    let j2 = c2.to_pretty_json();
    assert_eq!(j1, j2, "certificate JSON must be byte-for-byte deterministic");
    let total_states = validate_certificate_json(&j1).expect("certificate schema valid");
    assert_eq!(total_states, c1.total_explored_states);
    assert!(total_states > 500, "expected substantial explored state count, got {total_states}");
}

#[test]
fn certificate_rejects_unbounded_proof_claim() {
    let cert = run_all_invariants().unwrap().to_pretty_json();
    let forged = cert.replace("\"is_unbounded_proof\": false", "\"is_unbounded_proof\": true");
    assert!(validate_certificate_json(&forged).is_err());
    let forged_kind = cert.replace(
        "\"verification_kind\": \"bounded_model_check\"",
        "\"verification_kind\": \"unbounded_proof\"",
    );
    assert!(validate_certificate_json(&forged_kind).is_err());
}

#[test]
fn all_12_fault_mutations_emit_reproducible_ndjson_counterexamples() {
    let m1 = run_mutation_suite(None).expect("mutation suite run 1");
    let m2 = run_mutation_suite(None).expect("mutation suite run 2");
    assert_eq!(m1.len(), ALL_W6_INVARIANTS.len());
    assert_eq!(m1, m2, "NDJSON counterexamples must be deterministic");
    for (idx, outcome) in m1.iter().enumerate() {
        assert_eq!(outcome.invariant, ALL_W6_INVARIANTS[idx]);
        assert!(outcome.trace_steps >= 1);
        assert!(outcome.ndjson.contains("\"violated\":true"));
    }
}

#[test]
fn ndjson_trace_conformance_accepts_valid_and_rejects_violations() {
    let valid_trace = concat!(
        "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":1,\"event\":\"feature_activation\",\"committed_mask\":3647}\n",
        "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":2,\"event\":\"raft_commit\",\"cell_id\":0,\"voter_quorum\":2,\"voters_total\":3,\"authority_epoch\":1,\"log_index\":1,\"txn_digest\":\"aa\",\"idem_key\":\"s:1:p:c:1\"}\n",
        "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":3,\"event\":\"ref_batch_commit\",\"refs_requested\":2,\"refs_applied\":2,\"all_authorized\":true,\"all_cas_ok\":true,\"policy_root\":\"p1\",\"expected_policy_root\":\"p1\"}\n",
        "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":4,\"event\":\"object_publish\",\"object_id\":\"obj1\",\"generation\":1,\"blob_staged\":true,\"tree_staged\":true,\"commit_staged\":true,\"receipts_collected\":16,\"receipts_required\":16}\n",
        "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":5,\"event\":\"gc_root_attach\",\"object_id\":\"obj1\",\"generation\":1,\"slot_d\":3}\n",
        "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":6,\"event\":\"gc_root_detach\",\"object_id\":\"obj1\",\"generation\":1,\"slot_d\":3}\n",
        "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":7,\"event\":\"gc_tombstone\",\"object_id\":\"obj1\",\"generation\":1,\"dirty_reconciled\":true}\n",
        "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":8,\"event\":\"mr_update\",\"mr_id\":\"mr1\",\"rev\":2,\"policy_epoch\":1}\n",
        "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":9,\"event\":\"mr_merge\",\"mr_id\":\"mr1\",\"rev\":2,\"policy_epoch\":1,\"approval_rev\":2,\"approval_policy_epoch\":1,\"sig_alg_valid\":true,\"check_rev\":2,\"check_lease_valid\":true}\n",
        "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":10,\"event\":\"product_encode_check\",\"order_a_digest\":\"dd\",\"order_b_digest\":\"dd\"}\n",
        "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":11,\"event\":\"product_decode_cancel\",\"data_shards_d\":4,\"peeling_resolved\":false,\"residual_rank\":4,\"cancelled\":true}\n",
        "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":12,\"event\":\"hfpt_transition\",\"plan_id\":\"p1\",\"from_phase\":0,\"to_phase\":1,\"active_source_readers\":1,\"target_verified\":false,\"source_retired\":false}\n",
        "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":13,\"event\":\"hfpt_transition\",\"plan_id\":\"p1\",\"from_phase\":1,\"to_phase\":8,\"active_source_readers\":1,\"target_verified\":false,\"source_retired\":false}\n",
        "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":14,\"event\":\"append_q_eval\",\"is_drop_q\":false,\"target_axis\":1,\"src_p0\":1,\"src_p1\":1,\"live_shards\":6,\"merkle_ok\":true,\"budget_shards\":8,\"domain_ok\":true,\"fresh_receipts\":true,\"admitted\":true}\n",
        "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":15,\"event\":\"range_owner_write\",\"range_id\":\"r0\",\"cell_id\":0,\"directory_epoch\":1}\n",
        "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":16,\"event\":\"cell_move_commit\",\"range_id\":\"r0\",\"cell_id\":1,\"directory_epoch\":2}\n",
        "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":17,\"event\":\"durability_sla_admit\",\"f_cold\":8,\"f_hot\":1,\"f_meta\":2,\"has_unflushed_hot\":true,\"split_hot_cold\":false,\"domain_valid\":true,\"required_f\":1,\"advertised_e2e_f\":1,\"advertised_f_any\":8,\"admitted\":true}\n"
    );
    let summary = verify_trace_reader(valid_trace.as_bytes()).expect("valid 12-invariant trace");
    assert_eq!(summary.events_verified, 17);
    assert_eq!(summary.invariants_covered.len(), 12);

    // Negative 1: Tombstone resurrection
    let bad_resurrect = concat!(
        "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":1,\"event\":\"gc_tombstone\",\"object_id\":\"obj9\",\"generation\":1,\"dirty_reconciled\":true}\n",
        "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":2,\"event\":\"object_publish\",\"object_id\":\"obj9\",\"generation\":1,\"blob_staged\":true,\"tree_staged\":true,\"commit_staged\":true,\"receipts_collected\":16,\"receipts_required\":16}\n"
    );
    assert!(verify_trace_reader(bad_resurrect.as_bytes())
        .unwrap_err()
        .contains("NoTombstoneResurrection"));

    // Negative 2: Dual-cell split-brain range owner
    let bad_split = concat!(
        "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":1,\"event\":\"range_owner_write\",\"range_id\":\"r0\",\"cell_id\":0,\"directory_epoch\":2}\n",
        "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":2,\"event\":\"range_owner_write\",\"range_id\":\"r0\",\"cell_id\":1,\"directory_epoch\":2}\n"
    );
    assert!(verify_trace_reader(bad_split.as_bytes())
        .unwrap_err()
        .contains("SingleCanonicalNamespaceRangeOwner"));

    // Negative 3: Hot durability overclaim
    let bad_sla = "{\"schema\":\"harnessfs.w6_trace.v1\",\"seq\":1,\"event\":\"durability_sla_admit\",\"f_cold\":8,\"f_hot\":1,\"f_meta\":2,\"has_unflushed_hot\":true,\"split_hot_cold\":false,\"domain_valid\":true,\"required_f\":3,\"advertised_e2e_f\":8,\"advertised_f_any\":8,\"admitted\":true}\n";
    assert!(verify_trace_reader(bad_sla.as_bytes())
        .unwrap_err()
        .contains("NoHotDurabilitySlaOverclaim"));
}
