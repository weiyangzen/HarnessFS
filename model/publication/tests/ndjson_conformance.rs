use harnessfs_model_publication::ndjson::PublicationTraceAdapter;
use harnessfs_model_publication::PublicationConfig;

#[test]
fn publication_ndjson_lifecycle_and_negative_gates() {
    let mut adapter = PublicationTraceAdapter::new(PublicationConfig::default()).unwrap();
    let lines = [
        r#"{"domain":"publication","op":"acquire_write","inode":9,"expect":"ok"}"#,
        r#"{"domain":"publication","op":"stage","inode":9,"manifest_hex":"aabbccdd","domains":[31,32],"expect":"ok"}"#,
        r#"{"domain":"publication","op":"record_receipt","stage":1,"domain_id":31,"expect":"ok"}"#,
        r#"{"domain":"publication","op":"publish","stage":1,"expected_gen":0,"cluster_epoch":1,"term":1,"inode":9,"write_epoch":1,"expect":"err:IncompleteProtection"}"#,
        r#"{"domain":"publication","op":"record_receipt","stage":1,"domain_id":32,"expect":"ok"}"#,
        r#"{"domain":"publication","op":"publish","stage":1,"expected_gen":0,"cluster_epoch":1,"term":1,"inode":9,"write_epoch":1,"expect":"ok"}"#,
        r#"{"domain":"publication","op":"open","inode":9,"expect":"ok"}"#,
        r#"{"domain":"publication","op":"stage","inode":9,"manifest_hex":"11223344","domains":[31,32],"expect":"ok"}"#,
        r#"{"domain":"publication","op":"record_receipt","stage":2,"domain_id":31,"expect":"ok"}"#,
        r#"{"domain":"publication","op":"record_receipt","stage":2,"domain_id":32,"expect":"ok"}"#,
        r#"{"domain":"publication","op":"publish","stage":2,"expected_gen":1,"cluster_epoch":1,"term":1,"inode":9,"write_epoch":1,"expect":"ok"}"#,
        r#"{"domain":"publication","op":"tombstone","inode":9,"data_gen":1,"cluster_epoch":1,"term":1,"expect":"ok"}"#,
        r#"{"domain":"publication","op":"commit_delete_intent","inode":9,"data_gen":1,"tombstone_seq":3,"cluster_epoch":1,"term":1,"expect":"err:GraceNotElapsed"}"#,
        r#"{"domain":"publication","op":"advance_sequence","proposed":4,"cluster_epoch":1,"term":1,"expect":"ok"}"#,
        r#"{"domain":"publication","op":"commit_delete_intent","inode":9,"data_gen":1,"tombstone_seq":3,"cluster_epoch":1,"term":1,"expect":"err:GenerationPinned"}"#,
        r#"{"domain":"publication","op":"close","open_pin_id":1,"expect":"ok"}"#,
        r#"{"domain":"publication","op":"commit_delete_intent","inode":9,"data_gen":1,"tombstone_seq":3,"cluster_epoch":1,"term":1,"expect":"ok"}"#,
        r#"{"domain":"publication","op":"apply_delete_intent","intent_id":1,"cluster_epoch":1,"term":1,"expect":"ok"}"#,
    ];
    for (idx, line) in lines.iter().enumerate() {
        adapter.apply_line(idx + 1, line).unwrap();
    }
    assert_eq!(adapter.events_applied, 15);
    assert_eq!(adapter.rejections_verified, 3);
    assert!(adapter.model.was_deleted(9, 1));
    assert_eq!(adapter.model.visible(9).unwrap().data_generation, 2);
}

#[test]
fn publication_ndjson_rejects_non_ascii_hex_without_panic_and_decodes_unicode_escapes() {
    let mut adapter = PublicationTraceAdapter::new(PublicationConfig::default()).unwrap();
    let non_ascii = r#"{"domain":"publication","op":"stage","inode":9,"manifest_hex":"aéb","domains":[31],"expect":"ok"}"#;
    assert!(adapter.apply_line(1, non_ascii).is_err());

    let escaped = r#"{"domain":"publication","op":"acquire\u005fwrite","inode":9,"expect":"ok"}"#;
    assert!(adapter.apply_line(2, escaped).is_ok());
}
