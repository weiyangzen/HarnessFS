#![forbid(unsafe_code)]

use harnessfs_w6_linearizability::check_w6_ndjson_reader;

#[test]
fn accepts_valid_multicell_certified_root_txn_dedup_and_cell_move() {
    let hist = concat!(
        "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":1,\"invoke_tick\":1,\"return_tick\":5,\"outcome\":\"uncertain\",\"kind\":\"certified_root_txn\",\"range_id\":\"r0\",\"cell_id\":0,\"directory_epoch\":1,\"authority_epoch\":1,\"voter_quorum\":2,\"voters_total\":3,\"idem_key\":\"s:1:p1:c1:1\",\"request_digest\":\"d1\",\"ref_name\":\"refs/heads/main\",\"ref_name_2\":\"refs/heads/rel\",\"expected_old\":\"init\",\"new_value\":\"c1\",\"expected_gen\":0,\"applied_refs_count\":2,\"committed_gen\":1}\n",
        "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":2,\"invoke_tick\":3,\"return_tick\":6,\"outcome\":\"ok\",\"kind\":\"certified_root_txn\",\"range_id\":\"r0\",\"cell_id\":0,\"directory_epoch\":1,\"authority_epoch\":2,\"voter_quorum\":2,\"voters_total\":3,\"idem_key\":\"s:1:p1:c1:1\",\"request_digest\":\"d1\",\"ref_name\":\"refs/heads/main\",\"ref_name_2\":\"refs/heads/rel\",\"expected_old\":\"init\",\"new_value\":\"c1\",\"expected_gen\":0,\"applied_refs_count\":2,\"committed_gen\":1}\n",
        "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":3,\"invoke_tick\":4,\"return_tick\":7,\"outcome\":\"ok\",\"kind\":\"read_ref\",\"range_id\":\"r0\",\"cell_id\":0,\"directory_epoch\":1,\"authority_epoch\":2,\"ref_name\":\"refs/heads/rel\",\"observed_value\":\"c1\",\"observed_gen\":1}\n",
        "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":4,\"invoke_tick\":8,\"return_tick\":10,\"outcome\":\"ok\",\"kind\":\"cell_move_commit\",\"range_id\":\"r0\",\"plan_id\":\"plan1\",\"from_cell\":0,\"to_cell\":1,\"old_dir_epoch\":1,\"new_dir_epoch\":2,\"hfpt_phase\":5,\"dest_ready_cert\":true,\"source_retired\":false}\n",
        "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":5,\"invoke_tick\":11,\"return_tick\":12,\"outcome\":\"rejected\",\"kind\":\"certified_root_txn\",\"range_id\":\"r0\",\"cell_id\":0,\"directory_epoch\":1,\"authority_epoch\":2,\"voter_quorum\":2,\"voters_total\":3,\"idem_key\":\"s:1:p1:c1:2\",\"request_digest\":\"d2\",\"ref_name\":\"refs/heads/main\",\"expected_old\":\"c1\",\"new_value\":\"c2\",\"expected_gen\":1,\"applied_refs_count\":0,\"committed_gen\":0}\n",
        "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":6,\"invoke_tick\":13,\"return_tick\":15,\"outcome\":\"ok\",\"kind\":\"certified_root_txn\",\"range_id\":\"r0\",\"cell_id\":1,\"directory_epoch\":2,\"authority_epoch\":1,\"voter_quorum\":2,\"voters_total\":3,\"idem_key\":\"s:1:p1:c1:3\",\"request_digest\":\"d3\",\"ref_name\":\"refs/heads/main\",\"expected_old\":\"c1\",\"new_value\":\"c3\",\"expected_gen\":1,\"applied_refs_count\":1,\"committed_gen\":2}\n",
        "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":7,\"invoke_tick\":16,\"return_tick\":17,\"outcome\":\"ok\",\"kind\":\"hfpt_retire\",\"plan_id\":\"plan1\",\"hfpt_phase\":7,\"active_source_readers\":0}\n"
    );
    let rep = check_w6_ndjson_reader(hist.as_bytes()).expect("valid W6 history");
    assert_eq!((rep.records_parsed, rep.ranges_verified, rep.cell_moves_verified, rep.rejected_ops_verified, rep.hfpt_retires_verified), (7, 1, 1, 1, 1));
}

#[test]
fn rejects_split_brain_stale_epoch_and_realtime_stale_read() {
    let split = concat!(
        "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":1,\"invoke_tick\":1,\"return_tick\":3,\"outcome\":\"ok\",\"kind\":\"certified_root_txn\",\"range_id\":\"r0\",\"cell_id\":0,\"directory_epoch\":1,\"authority_epoch\":1,\"voter_quorum\":2,\"voters_total\":3,\"idem_key\":\"k1\",\"request_digest\":\"d1\",\"ref_name\":\"refs/heads/main\",\"expected_old\":\"init\",\"new_value\":\"c1\",\"expected_gen\":0,\"applied_refs_count\":1,\"committed_gen\":1}\n",
        "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":2,\"invoke_tick\":2,\"return_tick\":4,\"outcome\":\"ok\",\"kind\":\"certified_root_txn\",\"range_id\":\"r0\",\"cell_id\":1,\"directory_epoch\":1,\"authority_epoch\":1,\"voter_quorum\":2,\"voters_total\":3,\"idem_key\":\"k2\",\"request_digest\":\"d2\",\"ref_name\":\"refs/heads/main\",\"expected_old\":\"c1\",\"new_value\":\"c2\",\"expected_gen\":1,\"applied_refs_count\":1,\"committed_gen\":2}\n"
    );
    assert!(check_w6_ndjson_reader(split.as_bytes()).is_err());

    let stale_ep = concat!(
        "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":1,\"invoke_tick\":1,\"return_tick\":2,\"outcome\":\"ok\",\"kind\":\"certified_root_txn\",\"range_id\":\"r0\",\"cell_id\":0,\"directory_epoch\":1,\"authority_epoch\":3,\"voter_quorum\":2,\"voters_total\":3,\"idem_key\":\"k1\",\"request_digest\":\"d1\",\"ref_name\":\"refs/heads/main\",\"expected_old\":\"init\",\"new_value\":\"c1\",\"expected_gen\":0,\"applied_refs_count\":1,\"committed_gen\":1}\n",
        "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":2,\"invoke_tick\":3,\"return_tick\":4,\"outcome\":\"ok\",\"kind\":\"certified_root_txn\",\"range_id\":\"r0\",\"cell_id\":0,\"directory_epoch\":1,\"authority_epoch\":2,\"voter_quorum\":2,\"voters_total\":3,\"idem_key\":\"k2\",\"request_digest\":\"d2\",\"ref_name\":\"refs/heads/main\",\"expected_old\":\"c1\",\"new_value\":\"c2\",\"expected_gen\":1,\"applied_refs_count\":1,\"committed_gen\":2}\n"
    );
    assert!(check_w6_ndjson_reader(stale_ep.as_bytes()).is_err());

    // Real-time stale read after completed write MUST fail linearizability
    let stale_read = concat!(
        "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":1,\"invoke_tick\":1,\"return_tick\":2,\"outcome\":\"ok\",\"kind\":\"certified_root_txn\",\"range_id\":\"r0\",\"cell_id\":0,\"directory_epoch\":1,\"authority_epoch\":1,\"voter_quorum\":2,\"voters_total\":3,\"idem_key\":\"k1\",\"request_digest\":\"d1\",\"ref_name\":\"refs/heads/main\",\"expected_old\":\"init\",\"new_value\":\"c1\",\"expected_gen\":0,\"applied_refs_count\":1,\"committed_gen\":1}\n",
        "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":2,\"invoke_tick\":3,\"return_tick\":4,\"outcome\":\"ok\",\"kind\":\"read_ref\",\"range_id\":\"r0\",\"cell_id\":0,\"directory_epoch\":1,\"authority_epoch\":1,\"ref_name\":\"refs/heads/main\",\"observed_value\":\"init\",\"observed_gen\":0}\n"
    );
    assert!(check_w6_ndjson_reader(stale_read.as_bytes()).is_err());
}

#[test]
fn rejects_divergent_idempotency_partial_batch_minority_and_premature_retire() {
    let bad_idem = concat!(
        "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":1,\"invoke_tick\":1,\"return_tick\":2,\"outcome\":\"ok\",\"kind\":\"certified_root_txn\",\"range_id\":\"r0\",\"cell_id\":0,\"directory_epoch\":1,\"authority_epoch\":1,\"voter_quorum\":2,\"voters_total\":3,\"idem_key\":\"same5key\",\"request_digest\":\"d1\",\"ref_name\":\"refs/heads/main\",\"expected_old\":\"init\",\"new_value\":\"c1\",\"expected_gen\":0,\"applied_refs_count\":1,\"committed_gen\":1}\n",
        "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":2,\"invoke_tick\":3,\"return_tick\":4,\"outcome\":\"ok\",\"kind\":\"certified_root_txn\",\"range_id\":\"r0\",\"cell_id\":0,\"directory_epoch\":1,\"authority_epoch\":1,\"voter_quorum\":2,\"voters_total\":3,\"idem_key\":\"same5key\",\"request_digest\":\"d2_DIFF\",\"ref_name\":\"refs/heads/main\",\"expected_old\":\"init\",\"new_value\":\"c1\",\"expected_gen\":0,\"applied_refs_count\":1,\"committed_gen\":1}\n"
    );
    assert!(check_w6_ndjson_reader(bad_idem.as_bytes()).unwrap_err().contains("IDEMPOTENCY_PAYLOAD_MISMATCH"));

    let partial = "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":1,\"invoke_tick\":1,\"return_tick\":2,\"outcome\":\"ok\",\"kind\":\"certified_root_txn\",\"range_id\":\"r0\",\"cell_id\":0,\"directory_epoch\":1,\"authority_epoch\":1,\"voter_quorum\":2,\"voters_total\":3,\"idem_key\":\"k1\",\"request_digest\":\"d1\",\"ref_name\":\"refs/heads/main\",\"ref_name_2\":\"refs/heads/rel\",\"expected_old\":\"init\",\"new_value\":\"c1\",\"expected_gen\":0,\"applied_refs_count\":1,\"committed_gen\":1}\n";
    assert!(check_w6_ndjson_reader(partial.as_bytes()).unwrap_err().contains("partial multi-ref batch"));

    let minority = "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":1,\"invoke_tick\":1,\"return_tick\":2,\"outcome\":\"ok\",\"kind\":\"certified_root_txn\",\"range_id\":\"r0\",\"cell_id\":0,\"directory_epoch\":1,\"authority_epoch\":1,\"voter_quorum\":1,\"voters_total\":3,\"idem_key\":\"k1\",\"request_digest\":\"d1\",\"ref_name\":\"refs/heads/main\",\"expected_old\":\"init\",\"new_value\":\"c1\",\"expected_gen\":0,\"applied_refs_count\":1,\"committed_gen\":1}\n";
    assert!(check_w6_ndjson_reader(minority.as_bytes()).unwrap_err().contains("majority quorum"));

    let prem_ret = concat!(
        "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":1,\"invoke_tick\":1,\"return_tick\":2,\"outcome\":\"ok\",\"kind\":\"cell_move_commit\",\"range_id\":\"r0\",\"plan_id\":\"p1\",\"from_cell\":0,\"to_cell\":1,\"old_dir_epoch\":1,\"new_dir_epoch\":2,\"hfpt_phase\":5,\"dest_ready_cert\":true,\"source_retired\":false}\n",
        "{\"schema\":\"harnessfs.w6_linearizability.v1\",\"op_id\":2,\"invoke_tick\":3,\"return_tick\":4,\"outcome\":\"ok\",\"kind\":\"hfpt_retire\",\"plan_id\":\"p1\",\"hfpt_phase\":7,\"active_source_readers\":1}\n"
    );
    assert!(check_w6_ndjson_reader(prem_ret.as_bytes()).unwrap_err().contains("premature HFPT source retirement"));
}
