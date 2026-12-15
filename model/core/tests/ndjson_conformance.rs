use harnessfs_model_core::ndjson::CoreTraceAdapter;
use harnessfs_model_core::KernelConfig;

#[test]
fn core_ndjson_roundtrip_and_rejection_parity() {
    let mut adapter = CoreTraceAdapter::new(KernelConfig::new([0x11; 16], 100, 1)).unwrap();
    let lines = [
        r#"{"domain":"core","op":"put","client":"22222222222222222222222222222222","sequence":1,"key_hex":"6b31","val":{"t":"text","v":"alpha"},"expect":"applied"}"#,
        r#"{"domain":"core","op":"get","client":"22222222222222222222222222222222","sequence":2,"key_hex":"6b31","expect":"applied"}"#,
        r#"{"domain":"core","op":"cas","client":"22222222222222222222222222222222","sequence":3,"key_hex":"6b31","expected":{"t":"text","v":"wrong"},"replacement":{"t":"text","v":"beta"},"expect":"rejected:CompareMismatch"}"#,
        r#"{"domain":"core","op":"put","client":"22222222222222222222222222222222","sequence":1,"key_hex":"6b31","val":{"t":"text","v":"mutated"},"expect":"error:ConflictingRetry"}"#,
        r#"{"domain":"core","op":"get","client":"00000000000000000000000000000000","sequence":1,"key_hex":"6b31","expect":"error:InvalidClient"}"#,
    ];
    for (idx, line) in lines.iter().enumerate() {
        adapter.apply_line(idx + 1, line).unwrap();
    }
    assert_eq!(adapter.events_applied, 3);
    assert_eq!(adapter.rejections_verified, 3);
}

#[test]
fn core_ndjson_rejects_expectation_mismatch_and_duplicate_keys() {
    let mut adapter = CoreTraceAdapter::new(KernelConfig::new([0x11; 16], 100, 1)).unwrap();
    let bad = r#"{"domain":"core","op":"get","client":"22222222222222222222222222222222","sequence":1,"key_hex":"6b31","expect":"rejected:CompareMismatch"}"#;
    assert!(adapter.apply_line(1, bad).is_err());

    let dup = r#"{"domain":"core","op":"get","op":"put","client":"22222222222222222222222222222222","sequence":2,"key_hex":"6b31","expect":"applied"}"#;
    assert!(adapter.apply_line(2, dup).is_err());
}

#[test]
fn core_ndjson_decodes_utf8_and_unicode_escapes() {
    let mut adapter = CoreTraceAdapter::new(KernelConfig::new([0x11; 16], 100, 1)).unwrap();
    let line = r#"{"domain":"core","op":"put","client":"22222222222222222222222222222222","sequence":1,"key_hex":"6b31","val":{"t":"text","v":"日本語\u0041\u0001"},"expect":"applied"}"#;
    adapter.apply_line(1, line).unwrap();
    let line2 = r#"{"domain":"core","op":"cas","client":"22222222222222222222222222222222","sequence":2,"key_hex":"6b31","expected":{"t":"text","v":"日本語A\u0001"},"replacement":{"t":"text","v":"ok"},"expect":"applied"}"#;
    adapter.apply_line(2, line2).unwrap();
}
