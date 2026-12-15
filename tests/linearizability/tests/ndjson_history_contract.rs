use harnessfs_failover_linearizability::ndjson::check_ndjson_history;

const DIGEST_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DIGEST_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

#[test]
fn valid_concurrent_ndjson_history_is_linearizable() {
    let ndjson = format!(
        concat!(
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":1,\"kind\":\"invoke\",\"op_id\":1,\"client\":10,\"req_seq\":1,\"op\":\"put\",\"key\":\"k1\",\"value\":\"v1\",\"expected\":\"\",\"epoch\":1,\"term\":1,\"node\":1,\"tick\":1}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":2,\"kind\":\"invoke\",\"op_id\":2,\"client\":11,\"req_seq\":1,\"op\":\"cas\",\"key\":\"k1\",\"value\":\"v2\",\"expected\":\"v1\",\"epoch\":1,\"term\":1,\"node\":1,\"tick\":2}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":3,\"kind\":\"return\",\"op_id\":1,\"client\":10,\"req_seq\":1,\"status\":\"ok\",\"value\":\"v1\",\"epoch\":1,\"term\":1,\"wal_lsn\":1,\"receipt_digest\":\"{da}\",\"generation\":1,\"tick\":3}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":4,\"kind\":\"return\",\"op_id\":2,\"client\":11,\"req_seq\":1,\"status\":\"ok\",\"value\":\"v2\",\"epoch\":1,\"term\":1,\"wal_lsn\":2,\"receipt_digest\":\"{db}\",\"generation\":2,\"tick\":4}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":5,\"kind\":\"invoke\",\"op_id\":3,\"client\":10,\"req_seq\":2,\"op\":\"get\",\"key\":\"k1\",\"value\":\"\",\"expected\":\"\",\"epoch\":1,\"term\":1,\"node\":1,\"tick\":5}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":6,\"kind\":\"return\",\"op_id\":3,\"client\":10,\"req_seq\":2,\"status\":\"ok\",\"value\":\"v2\",\"epoch\":1,\"term\":1,\"wal_lsn\":2,\"receipt_digest\":\"\",\"generation\":2,\"tick\":6}}\n"
        ),
        da = DIGEST_A,
        db = DIGEST_B,
    );
    let rep = check_ndjson_history(&ndjson).expect("valid concurrent CAS history");
    assert_eq!(rep.records, 6);
    assert_eq!(rep.operations_checked, 3);
}

#[test]
fn valid_crash_recovery_reply_lost_and_dedup() {
    let ndjson = format!(
        concat!(
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":1,\"kind\":\"invoke\",\"op_id\":1,\"client\":10,\"req_seq\":1,\"op\":\"put\",\"key\":\"k2\",\"value\":\"a\",\"expected\":\"\",\"epoch\":1,\"term\":1,\"node\":1,\"tick\":1}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":2,\"kind\":\"return\",\"op_id\":1,\"client\":10,\"req_seq\":1,\"status\":\"reply_lost\",\"value\":\"\",\"epoch\":1,\"term\":1,\"wal_lsn\":1,\"receipt_digest\":\"{da}\",\"generation\":1,\"tick\":2}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":3,\"kind\":\"crash\",\"node\":1,\"epoch\":1,\"term\":1,\"wal_lsn\":1,\"clean\":false,\"tick\":3}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":4,\"kind\":\"epoch_fence\",\"epoch\":2,\"term\":2,\"leader\":2,\"quorum_mask\":6,\"tick\":4}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":5,\"kind\":\"recover\",\"node\":1,\"epoch\":2,\"term\":2,\"wal_lsn\":1,\"clean\":true,\"tick\":5}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":6,\"kind\":\"invoke\",\"op_id\":2,\"client\":10,\"req_seq\":1,\"op\":\"put\",\"key\":\"k2\",\"value\":\"a\",\"expected\":\"\",\"epoch\":2,\"term\":2,\"node\":2,\"tick\":6}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":7,\"kind\":\"return\",\"op_id\":2,\"client\":10,\"req_seq\":1,\"status\":\"dedup\",\"value\":\"a\",\"epoch\":2,\"term\":2,\"wal_lsn\":1,\"receipt_digest\":\"{da}\",\"generation\":1,\"tick\":7}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":8,\"kind\":\"invoke\",\"op_id\":3,\"client\":11,\"req_seq\":1,\"op\":\"get\",\"key\":\"k2\",\"value\":\"\",\"expected\":\"\",\"epoch\":2,\"term\":2,\"node\":2,\"tick\":8}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":9,\"kind\":\"return\",\"op_id\":3,\"client\":11,\"req_seq\":1,\"status\":\"ok\",\"value\":\"a\",\"epoch\":2,\"term\":2,\"wal_lsn\":1,\"receipt_digest\":\"\",\"generation\":1,\"tick\":9}}\n"
        ),
        da = DIGEST_A,
    );
    let rep = check_ndjson_history(&ndjson).expect("valid failover+dedup history");
    assert_eq!(rep.epoch_fences, 1);
    assert_eq!(rep.deduplicated_retries, 1);
}

#[test]
fn stale_read_violating_realtime_order_is_rejected() {
    let ndjson = format!(
        concat!(
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":1,\"kind\":\"invoke\",\"op_id\":1,\"client\":10,\"req_seq\":1,\"op\":\"put\",\"key\":\"k1\",\"value\":\"v1\",\"expected\":\"\",\"epoch\":1,\"term\":1,\"node\":1,\"tick\":1}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":2,\"kind\":\"return\",\"op_id\":1,\"client\":10,\"req_seq\":1,\"status\":\"ok\",\"value\":\"v1\",\"epoch\":1,\"term\":1,\"wal_lsn\":1,\"receipt_digest\":\"{da}\",\"generation\":1,\"tick\":2}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":3,\"kind\":\"invoke\",\"op_id\":2,\"client\":11,\"req_seq\":1,\"op\":\"get\",\"key\":\"k1\",\"value\":\"\",\"expected\":\"\",\"epoch\":1,\"term\":1,\"node\":1,\"tick\":3}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":4,\"kind\":\"return\",\"op_id\":2,\"client\":11,\"req_seq\":1,\"status\":\"ok\",\"value\":\"\",\"epoch\":1,\"term\":1,\"wal_lsn\":1,\"receipt_digest\":\"\",\"generation\":0,\"tick\":4}}\n"
        ),
        da = DIGEST_A,
    );
    assert!(check_ndjson_history(&ndjson).is_err());
}

#[test]
fn split_brain_stale_epoch_commit_after_fence_is_rejected() {
    let ndjson = format!(
        concat!(
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":1,\"kind\":\"epoch_fence\",\"epoch\":2,\"term\":2,\"leader\":2,\"quorum_mask\":6,\"tick\":1}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":2,\"kind\":\"invoke\",\"op_id\":1,\"client\":10,\"req_seq\":1,\"op\":\"put\",\"key\":\"k1\",\"value\":\"v1\",\"expected\":\"\",\"epoch\":1,\"term\":1,\"node\":1,\"tick\":2}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":3,\"kind\":\"return\",\"op_id\":1,\"client\":10,\"req_seq\":1,\"status\":\"ok\",\"value\":\"v1\",\"epoch\":1,\"term\":1,\"wal_lsn\":1,\"receipt_digest\":\"{da}\",\"generation\":1,\"tick\":3}}\n"
        ),
        da = DIGEST_A,
    );
    let err = check_ndjson_history(&ndjson).unwrap_err();
    assert!(err.to_string().contains("split-brain"));
}

#[test]
fn lsn_regression_and_bad_digest_and_duplicate_keys_are_rejected() {
    let lsn_reg = format!(
        concat!(
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":1,\"kind\":\"invoke\",\"op_id\":1,\"client\":10,\"req_seq\":1,\"op\":\"put\",\"key\":\"k1\",\"value\":\"v1\",\"expected\":\"\",\"epoch\":1,\"term\":1,\"node\":1,\"tick\":1}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":2,\"kind\":\"return\",\"op_id\":1,\"client\":10,\"req_seq\":1,\"status\":\"ok\",\"value\":\"v1\",\"epoch\":1,\"term\":1,\"wal_lsn\":5,\"receipt_digest\":\"{da}\",\"generation\":1,\"tick\":2}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":3,\"kind\":\"invoke\",\"op_id\":2,\"client\":10,\"req_seq\":2,\"op\":\"put\",\"key\":\"k1\",\"value\":\"v2\",\"expected\":\"\",\"epoch\":1,\"term\":1,\"node\":1,\"tick\":3}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":4,\"kind\":\"return\",\"op_id\":2,\"client\":10,\"req_seq\":2,\"status\":\"ok\",\"value\":\"v2\",\"epoch\":1,\"term\":1,\"wal_lsn\":4,\"receipt_digest\":\"{db}\",\"generation\":2,\"tick\":4}}\n"
        ),
        da = DIGEST_A,
        db = DIGEST_B,
    );
    assert!(check_ndjson_history(&lsn_reg).is_err());

    let bad_digest = concat!(
        "{\"schema\":\"harnessfs.client_history.v1\",\"seq\":1,\"kind\":\"invoke\",\"op_id\":1,\"client\":10,\"req_seq\":1,\"op\":\"put\",\"key\":\"k1\",\"value\":\"v1\",\"expected\":\"\",\"epoch\":1,\"term\":1,\"node\":1,\"tick\":1}\n",
        "{\"schema\":\"harnessfs.client_history.v1\",\"seq\":2,\"kind\":\"return\",\"op_id\":1,\"client\":10,\"req_seq\":1,\"status\":\"ok\",\"value\":\"v1\",\"epoch\":1,\"term\":1,\"wal_lsn\":1,\"receipt_digest\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"generation\":1,\"tick\":2}\n"
    );
    assert!(check_ndjson_history(bad_digest).is_err());

    let dup_key = "{\"schema\":\"harnessfs.client_history.v1\",\"seq\":1,\"seq\":2,\"kind\":\"crash\",\"node\":1,\"epoch\":1,\"term\":1,\"wal_lsn\":0,\"clean\":true,\"tick\":1}\n";
    assert!(check_ndjson_history(dup_key).is_err());
}

#[test]
fn utf8_and_unicode_escapes_roundtrip_cleanly() {
    let ndjson = format!(
        concat!(
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":1,\"kind\":\"invoke\",\"op_id\":1,\"client\":10,\"req_seq\":1,\"op\":\"put\",\"key\":\"k\\u0001\",\"value\":\"日本語\\u0041🚀\",\"expected\":\"\",\"epoch\":1,\"term\":1,\"node\":1,\"tick\":1}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":2,\"kind\":\"return\",\"op_id\":1,\"client\":10,\"req_seq\":1,\"status\":\"ok\",\"value\":\"日本語A🚀\",\"epoch\":1,\"term\":1,\"wal_lsn\":1,\"receipt_digest\":\"{da}\",\"generation\":1,\"tick\":2}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":3,\"kind\":\"invoke\",\"op_id\":2,\"client\":11,\"req_seq\":1,\"op\":\"get\",\"key\":\"k\\u0001\",\"value\":\"\",\"expected\":\"\",\"epoch\":1,\"term\":1,\"node\":1,\"tick\":3}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":4,\"kind\":\"return\",\"op_id\":2,\"client\":11,\"req_seq\":1,\"status\":\"ok\",\"value\":\"日本語A🚀\",\"epoch\":1,\"term\":1,\"wal_lsn\":1,\"receipt_digest\":\"\",\"generation\":1,\"tick\":4}}\n"
        ),
        da = DIGEST_A,
    );
    assert!(check_ndjson_history(&ndjson).is_ok());
}

#[test]
fn remediation_rejects_reply_lost_split_brain_lsn_double_exec_empty_digest_and_bad_dedup() {
    let reply_lost_split_brain = format!(
        concat!(
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":1,\"kind\":\"epoch_fence\",\"epoch\":2,\"term\":2,\"leader\":2,\"quorum_mask\":6,\"tick\":1}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":2,\"kind\":\"invoke\",\"op_id\":1,\"client\":10,\"req_seq\":1,\"op\":\"put\",\"key\":\"k1\",\"value\":\"v1\",\"expected\":\"\",\"epoch\":1,\"term\":1,\"node\":1,\"tick\":2}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":3,\"kind\":\"return\",\"op_id\":1,\"client\":10,\"req_seq\":1,\"status\":\"reply_lost\",\"value\":\"\",\"epoch\":1,\"term\":1,\"wal_lsn\":1,\"receipt_digest\":\"{da}\",\"generation\":1,\"tick\":3}}\n"
        ),
        da = DIGEST_A,
    );
    assert!(check_ndjson_history(&reply_lost_split_brain).is_err());

    let double_exec = format!(
        concat!(
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":1,\"kind\":\"invoke\",\"op_id\":1,\"client\":10,\"req_seq\":1,\"op\":\"put\",\"key\":\"k1\",\"value\":\"v1\",\"expected\":\"\",\"epoch\":1,\"term\":1,\"node\":1,\"tick\":1}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":2,\"kind\":\"invoke\",\"op_id\":2,\"client\":10,\"req_seq\":1,\"op\":\"put\",\"key\":\"k1\",\"value\":\"v1\",\"expected\":\"\",\"epoch\":1,\"term\":1,\"node\":1,\"tick\":2}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":3,\"kind\":\"return\",\"op_id\":2,\"client\":10,\"req_seq\":1,\"status\":\"ok\",\"value\":\"v1\",\"epoch\":1,\"term\":1,\"wal_lsn\":1,\"receipt_digest\":\"{da}\",\"generation\":1,\"tick\":3}}\n"
        ),
        da = DIGEST_A,
    );
    assert!(check_ndjson_history(&double_exec).is_err());

    let reply_lost_zero_lsn = format!(
        concat!(
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":1,\"kind\":\"invoke\",\"op_id\":1,\"client\":10,\"req_seq\":1,\"op\":\"put\",\"key\":\"k1\",\"value\":\"v1\",\"expected\":\"\",\"epoch\":1,\"term\":1,\"node\":1,\"tick\":1}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":2,\"kind\":\"return\",\"op_id\":1,\"client\":10,\"req_seq\":1,\"status\":\"reply_lost\",\"value\":\"\",\"epoch\":1,\"term\":1,\"wal_lsn\":0,\"receipt_digest\":\"{da}\",\"generation\":1,\"tick\":2}}\n"
        ),
        da = DIGEST_A,
    );
    assert!(check_ndjson_history(&reply_lost_zero_lsn).is_err());

    let empty_digest_ok = concat!(
        "{\"schema\":\"harnessfs.client_history.v1\",\"seq\":1,\"kind\":\"invoke\",\"op_id\":1,\"client\":10,\"req_seq\":1,\"op\":\"put\",\"key\":\"k1\",\"value\":\"v1\",\"expected\":\"\",\"epoch\":1,\"term\":1,\"node\":1,\"tick\":1}\n",
        "{\"schema\":\"harnessfs.client_history.v1\",\"seq\":2,\"kind\":\"return\",\"op_id\":1,\"client\":10,\"req_seq\":1,\"status\":\"ok\",\"value\":\"v1\",\"epoch\":1,\"term\":1,\"wal_lsn\":1,\"receipt_digest\":\"\",\"generation\":1,\"tick\":2}\n"
    );
    assert!(check_ndjson_history(empty_digest_ok).is_err());

    let bad_dedup_val = format!(
        concat!(
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":1,\"kind\":\"invoke\",\"op_id\":1,\"client\":10,\"req_seq\":1,\"op\":\"put\",\"key\":\"k1\",\"value\":\"v1\",\"expected\":\"\",\"epoch\":1,\"term\":1,\"node\":1,\"tick\":1}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":2,\"kind\":\"return\",\"op_id\":1,\"client\":10,\"req_seq\":1,\"status\":\"reply_lost\",\"value\":\"\",\"epoch\":1,\"term\":1,\"wal_lsn\":1,\"receipt_digest\":\"{da}\",\"generation\":1,\"tick\":2}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":3,\"kind\":\"invoke\",\"op_id\":2,\"client\":10,\"req_seq\":1,\"op\":\"put\",\"key\":\"k1\",\"value\":\"v1\",\"expected\":\"\",\"epoch\":1,\"term\":1,\"node\":1,\"tick\":3}}\n",
            "{{\"schema\":\"harnessfs.client_history.v1\",\"seq\":4,\"kind\":\"return\",\"op_id\":2,\"client\":10,\"req_seq\":1,\"status\":\"dedup\",\"value\":\"WRONG\",\"epoch\":1,\"term\":1,\"wal_lsn\":1,\"receipt_digest\":\"{da}\",\"generation\":1,\"tick\":4}}\n"
        ),
        da = DIGEST_A,
    );
    assert!(check_ndjson_history(&bad_dedup_val).is_err());
}
