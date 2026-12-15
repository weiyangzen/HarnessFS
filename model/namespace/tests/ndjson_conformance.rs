use harnessfs_model_namespace::ndjson::NamespaceTraceAdapter;
use harnessfs_model_namespace::NamespaceConfig;

#[test]
fn namespace_ndjson_exercises_all_12_ops_and_rejections() {
    let mut adapter = NamespaceTraceAdapter::new(NamespaceConfig::default()).unwrap();
    let c = "42424242424242424242424242424242";
    let lines = [
        format!(r#"{{"domain":"namespace","op":"get-quota","client":"{c}","sequence":1,"parent_ino":1,"parent_gen":1,"expect":"ok"}}"#),
        format!(r#"{{"domain":"namespace","op":"set-quota","client":"{c}","sequence":2,"parent_ino":1,"parent_gen":1,"logical_limit":100,"raw_limit":200,"expect":"ok"}}"#),
        format!(r#"{{"domain":"namespace","op":"create","client":"{c}","sequence":3,"parent_ino":1,"parent_gen":1,"name":"alpha","kind":"regular","mode":416,"uid":1000,"gid":1000,"logical_bytes":5,"raw_bytes":8,"expect":"ok"}}"#),
        format!(r#"{{"domain":"namespace","op":"lookup","client":"{c}","sequence":4,"parent_ino":1,"parent_gen":1,"name":"alpha","expect":"ok"}}"#),
        format!(r#"{{"domain":"namespace","op":"getattr","client":"{c}","sequence":5,"inode_ino":2,"inode_gen":2,"expect":"ok"}}"#),
        format!(r#"{{"domain":"namespace","op":"setattr","client":"{c}","sequence":6,"inode_ino":2,"inode_gen":2,"expected_attr_gen":1,"mode":384,"logical_bytes":7,"raw_bytes":10,"expect":"ok"}}"#),
        format!(r#"{{"domain":"namespace","op":"link","client":"{c}","sequence":7,"inode_ino":2,"inode_gen":2,"parent_ino":1,"parent_gen":1,"name":"beta","expect":"ok"}}"#),
        format!(r#"{{"domain":"namespace","op":"readdir","client":"{c}","sequence":8,"parent_ino":1,"parent_gen":1,"limit":10,"expect":"ok"}}"#),
        format!(r#"{{"domain":"namespace","op":"open","client":"{c}","sequence":9,"inode_ino":2,"inode_gen":2,"expect":"ok"}}"#),
        format!(r#"{{"domain":"namespace","op":"rename","client":"{c}","sequence":10,"parent_ino":1,"parent_gen":1,"name":"alpha","new_parent_ino":1,"new_parent_gen":1,"new_name":"gamma","rename_mode":"no_replace","expect":"ok"}}"#),
        format!(r#"{{"domain":"namespace","op":"unlink","client":"{c}","sequence":11,"parent_ino":1,"parent_gen":1,"name":"beta","expected_ino":2,"expected_gen":2,"expect":"ok"}}"#),
        format!(r#"{{"domain":"namespace","op":"close","client":"{c}","sequence":12,"pin_id":1,"inode_ino":2,"inode_gen":2,"expect":"ok"}}"#),
        format!(r#"{{"domain":"namespace","op":"getattr","client":"{c}","sequence":13,"inode_ino":2,"inode_gen":99,"expect":"err:Stale"}}"#),
        format!(r#"{{"domain":"namespace","op":"create","client":"{c}","sequence":3,"parent_ino":1,"parent_gen":1,"name":"alpha","kind":"regular","mode":416,"uid":1000,"gid":1000,"logical_bytes":5,"raw_bytes":8,"expect":"retry"}}"#),
        format!(r#"{{"domain":"namespace","op":"create","client":"{c}","sequence":3,"parent_ino":1,"parent_gen":1,"name":"conflict","kind":"regular","mode":416,"uid":1000,"gid":1000,"logical_bytes":5,"raw_bytes":8,"expect":"apply_err:ConflictingRetry"}}"#),
    ];
    for (idx, line) in lines.iter().enumerate() {
        adapter.apply_line(idx + 1, line).unwrap();
    }
    assert_eq!(adapter.events_applied, 14);
    assert_eq!(adapter.rejections_verified, 2);
}
