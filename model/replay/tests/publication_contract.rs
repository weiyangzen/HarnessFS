use harnessfs_model_replay::publication::{
    ControlAuthority, ModelError, PublicationConfig, PublicationModel, WriteAuthority,
};

fn protected_stage(model: &mut PublicationModel, inode: u64, manifest: &[u8]) -> u64 {
    let stage = model.stage(inode, manifest, [11, 12]).unwrap();
    assert!(model.record_receipt(stage.id, 12).unwrap());
    assert!(model.record_receipt(stage.id, 11).unwrap());
    assert!(!model.record_receipt(stage.id, 11).unwrap());
    stage.id
}

#[test]
fn publication_exposes_only_a_whole_protected_generation() {
    let mut model = PublicationModel::new(PublicationConfig::default()).unwrap();
    let authority = model.acquire_write(7).unwrap();
    let first = model.stage(7, b"manifest-one", [2, 1]).unwrap();

    assert_eq!(model.visible(7), None);
    model.record_receipt(first.id, 1).unwrap();
    let before_failed_commit = model.canonical_bytes();
    assert_eq!(
        model.publish(first.id, 0, authority),
        Err(ModelError::IncompleteProtection {
            stage: first.id,
            missing: vec![2],
        })
    );
    assert_eq!(model.canonical_bytes(), before_failed_commit);
    assert_eq!(model.visible(7), None);

    model.record_receipt(first.id, 2).unwrap();
    let generation_one = model.publish(first.id, 0, authority).unwrap();
    assert_eq!(generation_one.data_generation, 1);
    assert_eq!(model.visible(7).unwrap().manifest, b"manifest-one");

    let second = protected_stage(&mut model, 7, b"manifest-two");
    assert_eq!(model.visible(7).unwrap().data_generation, 1);
    let generation_two = model.publish(second, 1, authority).unwrap();
    assert_eq!(generation_two.data_generation, 2);
    assert_eq!(model.visible(7).unwrap().manifest, b"manifest-two");
    assert_eq!(model.generation(7, 1).unwrap().manifest, b"manifest-one");

    let orphan = model.stage(7, b"never-committed", [1, 2]).unwrap();
    assert_eq!(model.discard_stage(orphan.id).unwrap(), orphan);
    assert_eq!(model.visible(7).unwrap(), &generation_two);
}

#[test]
fn cleanup_waits_for_every_snapshot_and_open_pin_then_retries_after_election() {
    let config = PublicationConfig {
        cleanup_grace_sequences: 2,
        ..PublicationConfig::default()
    };
    let mut model = PublicationModel::new(config).unwrap();
    let writer = model.acquire_write(9).unwrap();
    let first = protected_stage(&mut model, 9, b"v1");
    model.publish(first, 0, writer).unwrap();

    let snapshot_one = model.create_snapshot().unwrap();
    let snapshot_two = model.create_snapshot().unwrap();
    let open_one = model.open(9).unwrap();
    let open_two = model.open(9).unwrap();

    let second = protected_stage(&mut model, 9, b"v2");
    model.publish(second, 1, writer).unwrap();
    let control = model.control_authority();
    let tombstone = model.tombstone(9, 1, control).unwrap();
    assert_eq!(
        model.commit_delete_intent(9, 1, tombstone.tombstone_sequence, control),
        Err(ModelError::GraceNotElapsed {
            current: tombstone.tombstone_sequence,
            not_before: tombstone.not_before_sequence,
        })
    );
    model
        .advance_sequence(tombstone.not_before_sequence, control)
        .unwrap();

    assert_eq!(
        model.commit_delete_intent(9, 1, tombstone.tombstone_sequence, control),
        Err(ModelError::GenerationPinned {
            snapshots: vec![snapshot_one.id, snapshot_two.id],
            opens: vec![open_one.id, open_two.id],
        })
    );
    model.delete_snapshot(snapshot_one.id, control).unwrap();
    model.close(open_one.id).unwrap();
    assert_eq!(
        model.commit_delete_intent(9, 1, tombstone.tombstone_sequence, control),
        Err(ModelError::GenerationPinned {
            snapshots: vec![snapshot_two.id],
            opens: vec![open_two.id],
        })
    );
    model.delete_snapshot(snapshot_two.id, control).unwrap();
    model.close(open_two.id).unwrap();

    let intent = model
        .commit_delete_intent(9, 1, tombstone.tombstone_sequence, control)
        .unwrap();
    model.elect(2).unwrap();
    assert_eq!(
        model.apply_delete_intent(intent.id, control),
        Err(ModelError::StaleTerm { issued: 1, current: 2 })
    );
    let current = model.control_authority();
    assert_eq!(
        model
            .commit_delete_intent(9, 1, tombstone.tombstone_sequence, current)
            .unwrap(),
        intent
    );
    assert_eq!(model.apply_delete_intent(intent.id, current), Ok(true));
    assert_eq!(model.apply_delete_intent(intent.id, current), Ok(false));
    assert_eq!(
        model
            .commit_delete_intent(9, 1, tombstone.tombstone_sequence, current)
            .unwrap(),
        intent
    );
    assert!(model.was_deleted(9, 1));
    assert_eq!(model.visible(9).unwrap().data_generation, 2);
}

#[test]
fn every_stale_authority_dimension_fails_without_mutation() {
    let mut model = PublicationModel::new(PublicationConfig::default()).unwrap();
    let first_writer = model.acquire_write(5).unwrap();
    let stage = protected_stage(&mut model, 5, b"new");
    let second_writer = model.acquire_write(5).unwrap();
    let before = model.canonical_bytes();
    assert_eq!(
        model.publish(stage, 0, first_writer),
        Err(ModelError::StaleWriteEpoch {
            inode: 5,
            issued: 1,
            current: 2,
        })
    );
    assert_eq!(model.canonical_bytes(), before);

    model.elect(2).unwrap();
    assert_eq!(
        model.publish(stage, 0, second_writer),
        Err(ModelError::StaleTerm { issued: 1, current: 2 })
    );
    let current_writer = model.acquire_write(5).unwrap();
    model.publish(stage, 0, current_writer).unwrap();

    let stale_control = model.control_authority();
    model.recover(2).unwrap();
    assert_eq!(
        model.advance_sequence(10, stale_control),
        Err(ModelError::StaleClusterEpoch { issued: 1, current: 2 })
    );
    assert_eq!(
        model.advance_sequence(
            10,
            ControlAuthority {
                cluster_epoch: 2,
                term: 1,
            },
        ),
        Err(ModelError::StaleTerm { issued: 1, current: 2 })
    );

    let wrong_inode = WriteAuthority {
        cluster_epoch: 2,
        term: 2,
        inode: 99,
        write_epoch: 1,
    };
    let other = protected_stage(&mut model, 5, b"other");
    assert_eq!(
        model.publish(other, 1, wrong_inode),
        Err(ModelError::WrongAuthorityInode {
            authority_inode: 99,
            staged_inode: 5,
        })
    );
}
