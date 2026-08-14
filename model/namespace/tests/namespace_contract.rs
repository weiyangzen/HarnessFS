use std::collections::BTreeSet;

use harnessfs_model_core::Identity;
use harnessfs_model_namespace::{
    replay, ApplyError, ApplyOutcome, AttributeChange, DirectoryCookie, InodeHandle,
    ModelError, Name, NamespaceConfig, NamespaceModel, NewInode, OpenPin, Operation,
    OperationKind, OperationResult, QuotaLimits, QuotaResource, RenameMode, Request,
};

fn client(byte: u8) -> Identity {
    Identity::from_bytes([byte; 16])
}

fn name(value: &str) -> Name {
    Name::try_from(value).unwrap()
}

fn request(sequence: u64, operation: Operation) -> Request {
    Request::new(client(0x42), sequence, operation)
}

fn apply(model: &mut NamespaceModel, sequence: u64, operation: Operation) -> harnessfs_model_namespace::Response {
    let outcome = model.apply(&request(sequence, operation)).unwrap();
    assert!(!outcome.is_retry());
    outcome.into_response()
}

fn success(response: harnessfs_model_namespace::Response) -> OperationResult {
    response.status.unwrap()
}

fn created(result: OperationResult) -> InodeHandle {
    match result {
        OperationResult::Created(attributes) => attributes.handle,
        other => panic!("expected create result, got {other:?}"),
    }
}

fn opened(result: OperationResult) -> OpenPin {
    match result {
        OperationResult::Opened(pin) => pin,
        other => panic!("expected open result, got {other:?}"),
    }
}

#[test]
fn every_declared_operation_has_a_nonempty_history_and_result_class_fixture() {
    let mut model = NamespaceModel::default();
    let root = model.root();
    let mut observed = BTreeSet::new();
    let mut sequence = 1;
    let mut run = |model: &mut NamespaceModel, operation: Operation| {
        observed.insert(operation.kind());
        let response = apply(model, sequence, operation);
        sequence += 1;
        response
    };

    success(run(&mut model, Operation::GetQuota { directory: root }));
    success(run(
        &mut model,
        Operation::SetQuota {
            directory: root,
            limits: QuotaLimits {
                logical_bytes: Some(100),
                raw_bytes: Some(200),
            },
        },
    ));
    let file = created(success(run(
        &mut model,
        Operation::Create {
            parent: root,
            name: name("alpha"),
            inode: NewInode::regular(0o640, 1000, 1000).with_usage(5, 8),
        },
    )));
    success(run(
        &mut model,
        Operation::Lookup {
            parent: root,
            name: name("alpha"),
        },
    ));
    success(run(&mut model, Operation::GetAttr { inode: file }));
    success(run(
        &mut model,
        Operation::SetAttr {
            inode: file,
            expected_attribute_generation: 1,
            change: AttributeChange {
                mode: Some(0o600),
                logical_bytes: Some(7),
                raw_bytes: Some(10),
                ..AttributeChange::default()
            },
        },
    ));
    success(run(
        &mut model,
        Operation::Link {
            inode: file,
            parent: root,
            name: name("beta"),
        },
    ));
    let directory = success(run(
        &mut model,
        Operation::ReadDir {
            directory: root,
            cookie: None,
            limit: 1,
        },
    ));
    assert!(matches!(directory, OperationResult::Directory(page) if page.next_cookie.is_some()));
    let pin = opened(success(run(&mut model, Operation::Open { inode: file })));
    success(run(
        &mut model,
        Operation::Rename {
            old_parent: root,
            old_name: name("alpha"),
            new_parent: root,
            new_name: name("gamma"),
            mode: RenameMode::NoReplace,
            expected_source: Some(file),
        },
    ));
    success(run(
        &mut model,
        Operation::Unlink {
            parent: root,
            name: name("beta"),
            expected: Some(file),
        },
    ));
    success(run(&mut model, Operation::Close { pin }));

    model.validate().unwrap();

    let stale = run(
        &mut model,
        Operation::GetAttr {
            inode: InodeHandle {
                ino: file.ino,
                generation: file.generation + 1,
            },
        },
    );
    assert!(matches!(stale.status, Err(ModelError::Stale { .. })));
    let conflict = run(
        &mut model,
        Operation::SetAttr {
            inode: file,
            expected_attribute_generation: 1,
            change: AttributeChange {
                uid: Some(7),
                ..AttributeChange::default()
            },
        },
    );
    assert!(matches!(conflict.status, Err(ModelError::Conflict { .. })));
    drop(run);
    assert_eq!(observed, OperationKind::ALL.into_iter().collect());

    let retry_request = request(1, Operation::GetQuota { directory: root });
    let retry = model.apply(&retry_request).unwrap();
    assert!(matches!(retry, ApplyOutcome::Retried(_)));
    assert!(matches!(
        model.apply(&request(1, Operation::GetAttr { inode: root })),
        Err(ApplyError::ConflictingRetry { .. })
    ));

    let declared = OperationKind::ALL
        .iter()
        .map(|kind| kind.as_str())
        .chain(["result:success", "result:stale", "result:conflict", "result:retry"])
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    assert_eq!(
        declared,
        include_str!("../../../tests/fixtures/model/namespace/operation_coverage_v1.txt")
    );
}

#[test]
fn replay_is_deterministic_and_cached_errors_do_not_mutate_namespace_state() {
    let root = InodeHandle { ino: 1, generation: 1 };
    let file = InodeHandle { ino: 2, generation: 2 };
    let history = vec![
        request(
            1,
            Operation::Create {
                parent: root,
                name: name("file"),
                inode: NewInode::regular(0o644, 10, 20).with_usage(4, 6),
            },
        ),
        request(
            2,
            Operation::SetAttr {
                inode: file,
                expected_attribute_generation: 99,
                change: AttributeChange {
                    mode: Some(0o600),
                    ..AttributeChange::default()
                },
            },
        ),
        request(3, Operation::Open { inode: file }),
        request(
            4,
            Operation::Rename {
                old_parent: root,
                old_name: name("file"),
                new_parent: root,
                new_name: name("renamed"),
                mode: RenameMode::Replace,
                expected_source: Some(file),
            },
        ),
    ];
    let (first, first_results) = replay(NamespaceConfig::default(), &history).unwrap();
    let (second, second_results) = replay(NamespaceConfig::default(), &history).unwrap();
    assert_eq!(first_results, second_results);
    assert_eq!(first.snapshot(), second.snapshot());
    assert!(matches!(
        first_results[1].response().status,
        Err(ModelError::Conflict { .. })
    ));
    assert_eq!(first_results[1].response().commit_sequence, None);
    first.validate().unwrap();

    let mut model = NamespaceModel::default();
    success(apply(&mut model, 1, history[0].operation.clone()));
    let before = model.snapshot();
    let rejected = apply(&mut model, 2, history[1].operation.clone());
    assert!(rejected.status.is_err());
    let after = model.snapshot();
    assert_eq!(before.inodes, after.inodes);
    assert_eq!(before.quotas, after.quotas);
    assert_eq!(before.next_commit_sequence, after.next_commit_sequence);
    assert_eq!(before.response_count + 1, after.response_count);
}

#[test]
fn links_rename_replacement_and_exchange_preserve_atomic_posix_state() {
    let mut model = NamespaceModel::default();
    let root = model.root();
    let left = created(success(apply(
        &mut model,
        1,
        Operation::Create {
            parent: root,
            name: name("left"),
            inode: NewInode::directory(0o755, 0, 0),
        },
    )));
    let right = created(success(apply(
        &mut model,
        2,
        Operation::Create {
            parent: root,
            name: name("right"),
            inode: NewInode::directory(0o755, 0, 0),
        },
    )));
    let file = created(success(apply(
        &mut model,
        3,
        Operation::Create {
            parent: left,
            name: name("file"),
            inode: NewInode::regular(0o600, 1, 1).with_usage(3, 5),
        },
    )));
    success(apply(
        &mut model,
        4,
        Operation::Link {
            inode: file,
            parent: right,
            name: name("hard"),
        },
    ));
    let no_replace = apply(
        &mut model,
        5,
        Operation::Rename {
            old_parent: left,
            old_name: name("file"),
            new_parent: right,
            new_name: name("hard"),
            mode: RenameMode::NoReplace,
            expected_source: Some(file),
        },
    );
    assert!(matches!(no_replace.status, Err(ModelError::AlreadyExists { .. })));

    // Replacing one hard link with another link to the same inode is a no-op.
    success(apply(
        &mut model,
        6,
        Operation::Rename {
            old_parent: left,
            old_name: name("file"),
            new_parent: right,
            new_name: name("hard"),
            mode: RenameMode::Replace,
            expected_source: Some(file),
        },
    ));
    success(apply(
        &mut model,
        8,
        Operation::Rename {
            old_parent: left,
            old_name: name("file"),
            new_parent: right,
            new_name: name("hard"),
            mode: RenameMode::Exchange,
            expected_source: Some(file),
        },
    ));
    assert!(matches!(
        success(apply(
            &mut model,
            7,
            Operation::Lookup {
                parent: left,
                name: name("file"),
            },
        )),
        OperationResult::Dentry(view) if view.handle == file
    ));

    let other = created(success(apply(
        &mut model,
        9,
        Operation::Create {
            parent: right,
            name: name("other"),
            inode: NewInode::regular(0o644, 2, 2).with_usage(7, 9),
        },
    )));
    success(apply(
        &mut model,
        10,
        Operation::Rename {
            old_parent: left,
            old_name: name("file"),
            new_parent: right,
            new_name: name("other"),
            mode: RenameMode::Exchange,
            expected_source: Some(file),
        },
    ));
    assert!(matches!(
        success(apply(&mut model, 11, Operation::Lookup { parent: left, name: name("file") })),
        OperationResult::Dentry(view) if view.handle == other
    ));
    assert!(matches!(
        success(apply(&mut model, 12, Operation::Lookup { parent: right, name: name("other") })),
        OperationResult::Dentry(view) if view.handle == file
    ));
    success(apply(
        &mut model,
        13,
        Operation::Rename {
            old_parent: left,
            old_name: name("file"),
            new_parent: right,
            new_name: name("hard"),
            mode: RenameMode::Replace,
            expected_source: Some(other),
        },
    ));
    assert!(matches!(
        success(apply(&mut model, 14, Operation::Lookup { parent: right, name: name("hard") })),
        OperationResult::Dentry(view) if view.handle == other
    ));
    assert!(matches!(
        success(apply(&mut model, 15, Operation::GetAttr { inode: file })),
        OperationResult::Attributes(attributes) if attributes.nlink == 1
    ));
    model.validate().unwrap();
}

#[test]
fn directory_rename_rejects_cycles_and_replacement_of_nonempty_directories() {
    let mut model = NamespaceModel::default();
    let root = model.root();
    let parent = created(success(apply(
        &mut model,
        1,
        Operation::Create {
            parent: root,
            name: name("parent"),
            inode: NewInode::directory(0o755, 0, 0),
        },
    )));
    let child = created(success(apply(
        &mut model,
        2,
        Operation::Create {
            parent,
            name: name("child"),
            inode: NewInode::directory(0o755, 0, 0),
        },
    )));
    let before = model.snapshot();
    let cycle = apply(
        &mut model,
        3,
        Operation::Rename {
            old_parent: root,
            old_name: name("parent"),
            new_parent: child,
            new_name: name("loop"),
            mode: RenameMode::Replace,
            expected_source: Some(parent),
        },
    );
    assert!(matches!(cycle.status, Err(ModelError::RenameCycle { .. })));
    assert_eq!(before.inodes, model.snapshot().inodes);

    let destination = created(success(apply(
        &mut model,
        4,
        Operation::Create {
            parent: root,
            name: name("destination"),
            inode: NewInode::directory(0o755, 0, 0),
        },
    )));
    success(apply(
        &mut model,
        5,
        Operation::Create {
            parent: destination,
            name: name("occupied"),
            inode: NewInode::regular(0o600, 0, 0),
        },
    ));
    let rejected = apply(
        &mut model,
        6,
        Operation::Rename {
            old_parent: parent,
            old_name: name("child"),
            new_parent: root,
            new_name: name("destination"),
            mode: RenameMode::Replace,
            expected_source: Some(child),
        },
    );
    assert!(matches!(rejected.status, Err(ModelError::DirectoryNotEmpty { .. })));
    model.validate().unwrap();
}

#[test]
fn open_pin_retains_unlinked_inode_then_close_reclaims_it_and_stale_handles_fail() {
    let mut model = NamespaceModel::default();
    let root = model.root();
    let inode = created(success(apply(
        &mut model,
        1,
        Operation::Create {
            parent: root,
            name: name("temporary"),
            inode: NewInode::regular(0o600, 1, 1).with_usage(11, 13),
        },
    )));
    let pin = opened(success(apply(&mut model, 2, Operation::Open { inode })));
    assert!(matches!(
        success(apply(
            &mut model,
            3,
            Operation::Unlink { parent: root, name: name("temporary"), expected: Some(inode) }
        )),
        OperationResult::Unlinked { reclaimed: false, .. }
    ));
    assert!(model.contains_inode(inode));
    model.validate().unwrap();
    assert!(matches!(
        success(apply(&mut model, 4, Operation::Close { pin })),
        OperationResult::Closed { reclaimed: true, .. }
    ));
    assert!(!model.contains_inode(inode));
    assert!(matches!(
        apply(&mut model, 5, Operation::GetAttr { inode }).status,
        Err(ModelError::Stale { .. })
    ));
    assert!(matches!(
        apply(&mut model, 6, Operation::Close { pin }).status,
        Err(ModelError::UnknownPin { .. })
    ));
    model.validate().unwrap();
}

#[test]
fn readdir_is_byte_sorted_and_cookie_becomes_stale_after_mutation() {
    let mut model = NamespaceModel::default();
    let root = model.root();
    for (sequence, entry) in [(1, "z"), (2, "a"), (3, "m")] {
        success(apply(
            &mut model,
            sequence,
            Operation::Create {
                parent: root,
                name: name(entry),
                inode: NewInode::regular(0o644, 0, 0),
            },
        ));
    }
    let first = success(apply(
        &mut model,
        4,
        Operation::ReadDir { directory: root, cookie: None, limit: 2 },
    ));
    let (names, cookie): (Vec<Vec<u8>>, DirectoryCookie) = match first {
        OperationResult::Directory(page) => (
            page.entries.iter().map(|entry| entry.name.as_bytes().to_vec()).collect(),
            page.next_cookie.unwrap(),
        ),
        _ => unreachable!(),
    };
    assert_eq!(names, [b"a".to_vec(), b"m".to_vec()]);
    let second = success(apply(
        &mut model,
        5,
        Operation::ReadDir { directory: root, cookie: Some(cookie.clone()), limit: 2 },
    ));
    assert!(matches!(second, OperationResult::Directory(page) if page.entries.len() == 1 && page.entries[0].name == name("z") && page.next_cookie.is_none()));

    success(apply(
        &mut model,
        6,
        Operation::Create {
            parent: root,
            name: name("b"),
            inode: NewInode::regular(0o644, 0, 0),
        },
    ));
    assert!(matches!(
        apply(
            &mut model,
            7,
            Operation::ReadDir { directory: root, cookie: Some(cookie), limit: 2 }
        ).status,
        Err(ModelError::StaleCookie { .. })
    ));
}

#[test]
fn quota_admission_is_pre_mutation_and_tracks_links_attributes_and_rename() {
    let mut model = NamespaceModel::default();
    let root = model.root();
    let limited = created(success(apply(
        &mut model,
        1,
        Operation::Create {
            parent: root,
            name: name("limited"),
            inode: NewInode::directory(0o755, 0, 0),
        },
    )));
    success(apply(
        &mut model,
        2,
        Operation::SetQuota {
            directory: limited,
            limits: QuotaLimits { logical_bytes: Some(10), raw_bytes: Some(15) },
        },
    ));
    let file = created(success(apply(
        &mut model,
        3,
        Operation::Create {
            parent: limited,
            name: name("file"),
            inode: NewInode::regular(0o600, 0, 0).with_usage(6, 8),
        },
    )));
    let before = model.snapshot();
    let full = apply(
        &mut model,
        4,
        Operation::Link { inode: file, parent: limited, name: name("second") },
    );
    assert!(matches!(
        full.status,
        Err(ModelError::QuotaExceeded { resource: QuotaResource::Logical, .. })
    ));
    assert_eq!(before.inodes, model.snapshot().inodes);
    assert_eq!(before.quotas, model.snapshot().quotas);

    let resize = apply(
        &mut model,
        5,
        Operation::SetAttr {
            inode: file,
            expected_attribute_generation: 1,
            change: AttributeChange {
                logical_bytes: Some(11),
                ..AttributeChange::default()
            },
        },
    );
    assert!(matches!(resize.status, Err(ModelError::QuotaExceeded { .. })));

    success(apply(
        &mut model,
        6,
        Operation::Rename {
            old_parent: limited,
            old_name: name("file"),
            new_parent: root,
            new_name: name("file"),
            mode: RenameMode::NoReplace,
            expected_source: Some(file),
        },
    ));
    assert!(matches!(
        success(apply(&mut model, 7, Operation::GetQuota { directory: limited })),
        OperationResult::Quota(status) if status.usage.logical_bytes == 0 && status.usage.raw_bytes == 0
    ));
    let too_low = apply(
        &mut model,
        8,
        Operation::SetQuota {
            directory: root,
            limits: QuotaLimits { logical_bytes: Some(5), raw_bytes: None },
        },
    );
    assert!(matches!(too_low.status, Err(ModelError::QuotaBelowUsage { .. })));
    model.validate().unwrap();
}

#[test]
fn retry_returns_exact_response_without_advancing_any_counter() {
    let mut model = NamespaceModel::default();
    let root = model.root();
    let original_request = request(
        9,
        Operation::Create {
            parent: root,
            name: name("once"),
            inode: NewInode::regular(0o644, 0, 0),
        },
    );
    let first = model.apply(&original_request).unwrap();
    let before_retry = model.snapshot();
    let second = model.apply(&original_request).unwrap();
    assert!(matches!(first, ApplyOutcome::Applied(_)));
    assert!(matches!(second, ApplyOutcome::Retried(_)));
    assert_eq!(first.response(), second.response());
    assert_eq!(before_retry, model.snapshot());

    let conflict = Request::new(
        original_request.client,
        original_request.sequence,
        Operation::GetAttr { inode: root },
    );
    assert!(matches!(
        model.apply(&conflict),
        Err(ApplyError::ConflictingRetry { .. })
    ));
    assert_eq!(before_retry, model.snapshot());
}

#[test]
fn names_and_invalid_requests_fail_closed() {
    assert!(Name::new(Vec::<u8>::new()).is_err());
    assert!(Name::new(b".".to_vec()).is_err());
    assert!(Name::new(b"..".to_vec()).is_err());
    assert!(Name::new(b"a/b".to_vec()).is_err());
    assert!(Name::new(b"a\0b".to_vec()).is_err());
    assert!(Name::new(vec![b'x'; 256]).is_err());
    assert!(Name::new(vec![0xff]).is_ok());

    let mut model = NamespaceModel::default();
    let root = model.root();
    let invalid = Request::new(Identity::NIL, 1, Operation::GetAttr { inode: root });
    assert_eq!(model.apply(&invalid), Err(ApplyError::InvalidClient));
    assert_eq!(model.response_count(), 0);
}
