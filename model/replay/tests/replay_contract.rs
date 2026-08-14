use harnessfs_model_replay::{
    core::{Command, Identity, Request as CoreRequest, Value},
    namespace::{
        AttributeChange, InodeHandle, Name, NewInode, OpenPin, Operation, OperationKind,
        QuotaLimits, RenameMode, Request as NamespaceRequest,
    },
    publication::{ControlAuthority, WriteAuthority},
    session::{
        CapabilityCredential, CapabilityScope, Mutation, Request as SessionRequest, SessionToken,
    },
    ApplyError, FROZEN_NAMESPACE_OPERATION_INVENTORY, HistoryEvent, PublicationOperation,
    ReplayConfig, ReplayError, ReplayFailure, ReplayModel, SessionOperation,
};

fn identity(byte: u8) -> Identity {
    Identity::from_bytes([byte; 16])
}

fn namespace(client: Identity, sequence: u64, operation: Operation) -> HistoryEvent {
    HistoryEvent::Namespace(NamespaceRequest::new(client, sequence, operation))
}

#[test]
fn frozen_namespace_inventory_is_complete_and_every_operation_replays() {
    let frozen: Vec<_> = include_str!(
        "../../../tests/fixtures/model/namespace/operation_coverage_v1.txt"
    )
    .lines()
    .filter(|line| !line.starts_with("result:"))
    .collect();
    let implemented: Vec<_> = OperationKind::ALL
        .iter()
        .map(|operation| operation.as_str())
        .collect();
    assert_eq!(frozen, FROZEN_NAMESPACE_OPERATION_INVENTORY);
    assert_eq!(implemented, FROZEN_NAMESPACE_OPERATION_INVENTORY);

    let client = identity(0x52);
    let root = InodeHandle { ino: 1, generation: 1 };
    let file = InodeHandle { ino: 2, generation: 2 };
    let name_a = Name::try_from("a").unwrap();
    let name_b = Name::try_from("b").unwrap();
    let name_c = Name::try_from("c").unwrap();
    let operations = vec![
        Operation::Create {
            parent: root,
            name: name_a.clone(),
            inode: NewInode::regular(0o644, 1000, 1000).with_usage(4, 8),
        },
        Operation::Lookup { parent: root, name: name_a.clone() },
        Operation::GetAttr { inode: file },
        Operation::SetAttr {
            inode: file,
            expected_attribute_generation: 1,
            change: AttributeChange {
                mode: Some(0o600),
                ..AttributeChange::default()
            },
        },
        Operation::Link { inode: file, parent: root, name: name_b.clone() },
        Operation::Open { inode: file },
        Operation::ReadDir { directory: root, cookie: None, limit: 10 },
        Operation::GetQuota { directory: root },
        Operation::SetQuota {
            directory: root,
            limits: QuotaLimits { logical_bytes: Some(100), raw_bytes: Some(200) },
        },
        Operation::Rename {
            old_parent: root,
            old_name: name_b,
            new_parent: root,
            new_name: name_c.clone(),
            mode: RenameMode::NoReplace,
            expected_source: Some(file),
        },
        Operation::Unlink { parent: root, name: name_c, expected: Some(file) },
        Operation::Close { pin: OpenPin { id: 1, inode: file } },
    ];
    let covered: std::collections::BTreeSet<_> =
        operations.iter().map(|operation| operation.kind()).collect();
    assert_eq!(covered.len(), OperationKind::ALL.len());

    let history: Vec<_> = operations
        .into_iter()
        .enumerate()
        .map(|(index, operation)| namespace(client, index as u64 + 1, operation))
        .collect();
    let replay = ReplayModel::replay(ReplayConfig::default(), &history).unwrap();
    replay.namespace().validate().unwrap();
    assert_eq!(replay.history().len(), OperationKind::ALL.len());
}

#[test]
fn arbitrary_combined_histories_replay_byte_identically() {
    let core_client = identity(0x11);
    let namespace_client = identity(0x22);
    let session_client = identity(0x33);
    let token = SessionToken { client: session_client, fencing_epoch: 1 };
    let credential = CapabilityCredential {
        id: 1,
        session: token,
        term: 1,
        scope: CapabilityScope::file_write(9),
        expires_at: 90,
        write_epoch: Some(1),
    };
    let write = WriteAuthority {
        cluster_epoch: 1,
        term: 1,
        inode: 9,
        write_epoch: 1,
    };
    let root = InodeHandle { ino: 1, generation: 1 };
    let history = vec![
        HistoryEvent::Core(CoreRequest::new(
            core_client,
            1,
            Command::Put { key: b"mode".to_vec(), value: Value::Bytes(b"combined".to_vec()) },
        )),
        HistoryEvent::Session(SessionOperation::OpenSession {
            client: session_client,
            expires_at: 100,
        }),
        namespace(
            namespace_client,
            1,
            Operation::Create {
                parent: root,
                name: Name::try_from("artifact").unwrap(),
                inode: NewInode::regular(0o644, 1000, 1000),
            },
        ),
        HistoryEvent::Publication(PublicationOperation::Stage {
            inode: 9,
            manifest: b"aggregate-v1".to_vec(),
            required_domains: vec![3, 1, 2],
        }),
        HistoryEvent::Session(SessionOperation::GrantCapability {
            token,
            scope: CapabilityScope::file_write(9),
            expires_at: 90,
        }),
        HistoryEvent::Publication(PublicationOperation::RecordReceipt { stage: 1, domain: 2 }),
        HistoryEvent::Session(SessionOperation::Apply(SessionRequest::new(
            token,
            1,
            Mutation::Publish {
                inode: 9,
                credential: credential.clone(),
                manifest: b"session-v1".to_vec(),
            },
        ))),
        HistoryEvent::Publication(PublicationOperation::AcquireWrite { inode: 9 }),
        HistoryEvent::Publication(PublicationOperation::RecordReceipt { stage: 1, domain: 1 }),
        HistoryEvent::Core(CoreRequest::new(
            core_client,
            2,
            Command::Increment { key: b"count".to_vec(), delta: 7 },
        )),
        HistoryEvent::Publication(PublicationOperation::RecordReceipt { stage: 1, domain: 3 }),
        HistoryEvent::Publication(PublicationOperation::Publish {
            stage: 1,
            expected_generation: 0,
            authority: write,
        }),
        HistoryEvent::Publication(PublicationOperation::CreateSnapshot),
        HistoryEvent::Publication(PublicationOperation::Open { inode: 9 }),
        namespace(
            namespace_client,
            2,
            Operation::Lookup {
                parent: root,
                name: Name::try_from("artifact").unwrap(),
            },
        ),
        HistoryEvent::Session(SessionOperation::Authorize { credential }),
    ];

    for rotation in 0..16 {
        // Prefixing independent core reads gives many different combined
        // histories while retaining the dependent order above.
        let mut variant = Vec::new();
        for index in 0..rotation {
            variant.push(HistoryEvent::Core(CoreRequest::new(
                identity(0x70 + index as u8),
                1,
                Command::Get { key: vec![index as u8] },
            )));
        }
        variant.extend(history.clone());
        let first = ReplayModel::replay(ReplayConfig::default(), &variant).unwrap();
        let second = ReplayModel::replay(ReplayConfig::default(), &variant).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.canonical_bytes(), second.canonical_bytes());
        assert_eq!(first.publication().visible(9).unwrap().manifest, b"aggregate-v1");
    }
}

#[test]
fn failed_combined_event_is_atomic_and_reports_its_exact_index() {
    let mut model = ReplayModel::new(ReplayConfig::default()).unwrap();
    let stage = HistoryEvent::Publication(PublicationOperation::Stage {
        inode: 4,
        manifest: b"pending".to_vec(),
        required_domains: vec![1, 2],
    });
    model.apply(&stage).unwrap();
    let before = model.canonical_bytes();
    let stale = HistoryEvent::Publication(PublicationOperation::Publish {
        stage: 1,
        expected_generation: 0,
        authority: WriteAuthority {
            cluster_epoch: 1,
            term: 1,
            inode: 4,
            write_epoch: 0,
        },
    });
    assert!(matches!(
        model.apply(&stale),
        Err(ApplyError::Publication(_))
    ));
    assert_eq!(model.canonical_bytes(), before);

    let error = ReplayModel::replay(ReplayConfig::default(), &[stage, stale]).unwrap_err();
    assert!(matches!(
        error,
        ReplayError::Event(ReplayFailure {
            index: 1,
            error: ApplyError::Publication(_),
        })
    ));
}

#[test]
fn aggregate_history_rejects_stale_cleanup_authority() {
    let history = vec![
        HistoryEvent::Publication(PublicationOperation::Elect { proposed: 2 }),
        HistoryEvent::Publication(PublicationOperation::AdvanceSequence {
            proposed: 5,
            authority: ControlAuthority { cluster_epoch: 1, term: 1 },
        }),
    ];
    assert!(matches!(
        ReplayModel::replay(ReplayConfig::default(), &history),
        Err(ReplayError::Event(ReplayFailure {
            index: 1,
            error: ApplyError::Publication(_),
        }))
    ));
}

#[test]
fn canonical_bytes_bind_future_affecting_initial_configuration() {
    let baseline = ReplayModel::new(ReplayConfig::default()).unwrap();
    let mut changed = ReplayConfig::default();
    changed.namespace.response_identity_seed = [0x99; 16];
    let changed = ReplayModel::new(changed).unwrap();
    assert_ne!(baseline.canonical_bytes(), changed.canonical_bytes());
}
