use harnessfs_model_session::ndjson::SessionTraceAdapter;

#[test]
fn session_ndjson_lifecycle_and_fencing() {
    let mut adapter = SessionTraceAdapter::new(1, 0, 4).unwrap();
    let c1 = "33333333333333333333333333333333";
    let c2 = "44444444444444444444444444444444";
    let lines = [
        format!(r#"{{"domain":"session","op":"open_session","client":"{c1}","expires_at":100,"expect":"ok"}}"#),
        format!(r#"{{"domain":"session","op":"grant_capability","client":"{c1}","fencing_epoch":1,"cap_id":0,"cap_kind":"FileWrite","object":9,"expires_at":90,"expect":"ok"}}"#),
        format!(r#"{{"domain":"session","op":"apply_publish","client":"{c1}","fencing_epoch":1,"sequence":1,"cap_id":1,"term":1,"cap_kind":"FileWrite","object":9,"expires_at":90,"write_epoch":1,"manifest_hex":"aa11","expect":"outcome:Published"}}"#),
        format!(r#"{{"domain":"session","op":"recall","cap_id":1,"expect":"ok"}}"#),
        format!(r#"{{"domain":"session","op":"authorize","client":"{c1}","fencing_epoch":1,"cap_id":1,"term":1,"cap_kind":"FileWrite","object":9,"expires_at":90,"write_epoch":1,"expect":"auth_err:RecallInProgress"}}"#),
        format!(r#"{{"domain":"session","op":"ack_recall","cap_id":1,"expect":"ok"}}"#),
        format!(r#"{{"domain":"session","op":"open_session","client":"{c2}","expires_at":120,"expect":"ok"}}"#),
        format!(r#"{{"domain":"session","op":"grant_capability","client":"{c2}","fencing_epoch":1,"cap_id":0,"cap_kind":"FileWrite","object":9,"expires_at":110,"expect":"ok"}}"#),
        format!(r#"{{"domain":"session","op":"elect","proposed":2,"expect":"ok"}}"#),
        format!(r#"{{"domain":"session","op":"apply_publish","client":"{c2}","fencing_epoch":1,"sequence":1,"cap_id":2,"term":1,"cap_kind":"FileWrite","object":9,"expires_at":110,"write_epoch":2,"manifest_hex":"bb22","expect":"outcome:Rejected:StaleTerm"}}"#),
        format!(r#"{{"domain":"session","op":"acknowledge","client":"{c1}","fencing_epoch":1,"proposed":1,"expect":"ok"}}"#),
        format!(r#"{{"domain":"session","op":"compact_acked","client":"{c1}","fencing_epoch":1,"expect":"ok"}}"#),
        format!(r#"{{"domain":"session","op":"apply_publish","client":"{c1}","fencing_epoch":1,"sequence":1,"cap_id":1,"term":1,"cap_kind":"FileWrite","object":9,"expires_at":90,"write_epoch":1,"manifest_hex":"cc33","expect":"req_err:Acknowledged"}}"#),
    ];
    for (idx, line) in lines.iter().enumerate() {
        adapter.apply_line(idx + 1, line).unwrap();
    }
    assert_eq!(adapter.events_applied, 11);
    assert_eq!(adapter.rejections_verified, 3);
}
