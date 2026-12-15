use harnessfs_model_replay::ndjson::replay_ndjson_str;

const ZERO_HEX64: &str = "1111111111111111111111111111111111111111111111111111111111111111";

fn sample_trace() -> String {
    let c = "22222222222222222222222222222222";
    [
        r#"{"schema":"hfs.model.trace.v1","domain":"meta","op":"init","core_seed":"11111111111111111111111111111111","core_clock_start":100,"core_clock_step":1,"ns_seed":"63636363636363636363636363636363","pub_cluster_epoch":1,"pub_term":1,"pub_grace_seqs":1,"session_term":1,"session_time":0,"session_window":4}"#.to_string(),
        format!(r#"{{"domain":"wal","op":"wal_append","generation":1,"lsn":1,"active_slot":0,"payload_blake3":"{ZERO_HEX64}","ok":true,"err":"none"}}"#),
        format!(r#"{{"domain":"format_v2","op":"hfsr_signed_verify","magic":"HFSR","frame_bytes":240,"feature_mask":15,"digest_hex":"{ZERO_HEX64}","ok":true,"err":"none"}}"#),
        format!(r#"{{"domain":"core","op":"put","client":"{c}","sequence":1,"key_hex":"6b","val":{{"t":"text","v":"v1"}},"expect":"applied"}}"#),
        format!(r#"{{"domain":"namespace","op":"create","client":"{c}","sequence":1,"parent_ino":1,"parent_gen":1,"name":"f1","kind":"regular","mode":416,"uid":1000,"gid":1000,"logical_bytes":4,"raw_bytes":8,"expect":"ok"}}"#),
        r#"{"domain":"publication","op":"acquire_write","inode":9,"expect":"ok"}"#.to_string(),
        r#"{"domain":"publication","op":"stage","inode":9,"manifest_hex":"aabb","domains":[31,32],"expect":"ok"}"#.to_string(),
        r#"{"domain":"publication","op":"record_receipt","stage":1,"domain_id":31,"expect":"ok"}"#.to_string(),
        r#"{"domain":"publication","op":"publish","stage":1,"expected_gen":0,"cluster_epoch":1,"term":1,"inode":9,"write_epoch":1,"expect":"err:IncompleteProtection"}"#.to_string(),
        r#"{"domain":"publication","op":"record_receipt","stage":1,"domain_id":32,"expect":"ok"}"#.to_string(),
        r#"{"domain":"publication","op":"publish","stage":1,"expected_gen":0,"cluster_epoch":1,"term":1,"inode":9,"write_epoch":1,"expect":"ok"}"#.to_string(),
        format!(r#"{{"domain":"session","op":"open_session","client":"{c}","expires_at":100,"expect":"ok"}}"#),
        format!(r#"{{"domain":"session","op":"grant_capability","client":"{c}","fencing_epoch":1,"cap_id":0,"cap_kind":"FileWrite","object":9,"expires_at":90,"expect":"ok"}}"#),
        format!(r#"{{"domain":"session","op":"apply_publish","client":"{c}","fencing_epoch":1,"sequence":1,"cap_id":1,"term":1,"cap_kind":"FileWrite","object":9,"expires_at":90,"write_epoch":1,"manifest_hex":"aabb","expect":"outcome:Published"}}"#),
    ]
    .join("\n")
}

#[test]
fn replay_ndjson_covers_all_domains_and_deterministic_rereplay() {
    let rep = replay_ndjson_str(&sample_trace()).expect("sample trace succeeds");
    assert!(rep.passed);
    assert_eq!(rep.wal_events, 1);
    assert_eq!(rep.format_v2_events, 1);
    assert_eq!(rep.core_events, 1);
    assert_eq!(rep.namespace_events, 1);
    assert_eq!(rep.publication_events, 6);
    assert_eq!(rep.session_events, 3);
    assert_eq!(rep.rejections_verified, 1);
}

#[test]
fn replay_ndjson_rejects_tampered_expectation_or_lsn_regression() {
    let tampered = sample_trace().replace(
        r#""expect":"err:IncompleteProtection""#,
        r#""expect":"ok""#,
    );
    assert!(replay_ndjson_str(&tampered).is_err());

    let lsn_bad = format!(
        "{}\n{{\"domain\":\"wal\",\"op\":\"wal_append\",\"generation\":1,\"lsn\":0,\"active_slot\":0,\"payload_blake3\":\"{ZERO_HEX64}\",\"ok\":true,\"err\":\"none\"}}",
        sample_trace()
    );
    assert!(replay_ndjson_str(&lsn_bad).is_err());
}

#[test]
fn replay_ndjson_rejects_bad_frame_sizes_zero_digests_and_non_bool_fallback() {
    let base = sample_trace();
    for bad_fmt in [
        format!(r#"{{"domain":"format_v2","op":"hfsp","magic":"HFSP","frame_bytes":999,"feature_mask":15,"digest_hex":"{ZERO_HEX64}","ok":true,"err":"none"}}"#),
        format!(r#"{{"domain":"format_v2","op":"hfsr","magic":"HFSR","frame_bytes":241,"feature_mask":15,"digest_hex":"{ZERO_HEX64}","ok":true,"err":"none"}}"#),
        format!(r#"{{"domain":"format_v2","op":"hfvr","magic":"HFVR","frame_bytes":253,"feature_mask":15,"digest_hex":"{ZERO_HEX64}","ok":true,"err":"none"}}"#),
        format!(r#"{{"domain":"format_v2","op":"hfgp","magic":"HFGP","frame_bytes":20,"feature_mask":15,"digest_hex":"{ZERO_HEX64}","ok":true,"err":"none"}}"#),
        r#"{"domain":"format_v2","op":"hfsp","magic":"HFSP","frame_bytes":140,"feature_mask":15,"digest_hex":"0000000000000000000000000000000000000000000000000000000000000000","ok":true,"err":"none"}"#.to_string(),
    ] {
        assert!(replay_ndjson_str(&format!("{base}\n{bad_fmt}")).is_err(), "{bad_fmt}");
    }
    let hfgp_ok = format!(
        "{base}\n{{\"domain\":\"format_v2\",\"op\":\"hfgp\",\"magic\":\"HFGP\",\"frame_bytes\":208,\"feature_mask\":15,\"digest_hex\":\"{ZERO_HEX64}\",\"ok\":true,\"err\":\"none\"}}"
    );
    assert!(replay_ndjson_str(&hfgp_ok).is_ok());

    let zero_wal = format!(
        "{base}\n{{\"domain\":\"wal\",\"op\":\"wal_append\",\"generation\":1,\"lsn\":2,\"active_slot\":0,\"payload_blake3\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"ok\":true,\"err\":\"none\"}}"
    );
    assert!(replay_ndjson_str(&zero_wal).is_err());

    let bad_fb = format!(
        "{base}\n{{\"domain\":\"wal\",\"op\":\"superblock_load\",\"generation\":1,\"lsn\":0,\"active_slot\":0,\"fallback_used\":\"true\",\"payload_blake3\":\"{ZERO_HEX64}\",\"ok\":true,\"err\":\"none\"}}"
    );
    assert!(replay_ndjson_str(&bad_fb).is_err());
}
