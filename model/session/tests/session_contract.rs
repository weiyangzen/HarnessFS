use std::fmt::Write;

use harnessfs_model_session::{
    AuthorityError, CapabilityKind, CapabilityScope, CapabilityState, ClientId, ControlError,
    FenceReason, Mutation, MutationRejection, Request, RequestError, RequestOutcome, SessionModel,
    SessionStatus, SessionToken,
};

fn client(tag: u8) -> ClientId {
    let mut bytes = [0; 16];
    bytes[15] = tag;
    ClientId::from_bytes(bytes)
}

fn publish(
    session: SessionToken,
    sequence: u64,
    inode: u64,
    credential: &harnessfs_model_session::CapabilityCredential,
    manifest: &[u8],
) -> Request {
    Request::new(
        session,
        sequence,
        Mutation::Publish {
            inode,
            credential: credential.clone(),
            manifest: manifest.to_vec(),
        },
    )
}

fn outcome_generation(result: &harnessfs_model_session::RequestResult) -> u64 {
    match result.outcome {
        RequestOutcome::Published {
            data_generation, ..
        } => data_generation,
        ref outcome => panic!("expected publication, got {outcome:?}"),
    }
}

#[test]
fn lost_reply_and_callback_loss_cannot_double_commit_or_reauthorize() {
    let mut model = SessionModel::new(1, 10, 4).unwrap();
    let old_session = model.open_session(client(1), 100).unwrap();
    let old_writer = model
        .grant_capability(old_session, CapabilityScope::file_write(41), 90)
        .unwrap();
    let request = publish(old_session, 1, 41, &old_writer, b"manifest-one");

    let committed = model.apply(&request).unwrap();
    assert_eq!(outcome_generation(&committed), 1);
    let after_commit = model.canonical_bytes();
    assert_eq!(model.apply(&request).unwrap(), committed);
    assert_eq!(model.canonical_bytes(), after_commit);
    assert_eq!(model.inode(41).unwrap().data_generation, 1);

    assert!(model.lose_callback(old_session).unwrap());
    let after_fence = model.canonical_bytes();
    // Dedup recovery is a read of committed state, not new authorization.
    assert_eq!(model.apply(&request).unwrap(), committed);
    assert_eq!(model.canonical_bytes(), after_fence);
    assert_eq!(
        model.apply(&publish(old_session, 2, 41, &old_writer, b"forbidden")),
        Err(RequestError::SessionFenced {
            reason: FenceReason::CallbackLost,
            committed_through: 1,
        })
    );
    assert_eq!(
        model.authorize(&old_writer),
        Err(AuthorityError::SessionFenced {
            reason: FenceReason::CallbackLost,
        })
    );

    let new_session = model.open_session(client(1), 150).unwrap();
    let new_writer = model
        .grant_capability(new_session, CapabilityScope::file_write(41), 140)
        .unwrap();
    assert_eq!(new_session.fencing_epoch, old_session.fencing_epoch + 1);
    assert_eq!(new_writer.write_epoch, Some(2));

    let stale = model
        .apply(&publish(new_session, 1, 41, &old_writer, b"stale"))
        .unwrap();
    assert_eq!(
        stale.outcome,
        RequestOutcome::Rejected(MutationRejection::Authorization(
            AuthorityError::SessionFenced {
                reason: FenceReason::CallbackLost,
            }
        ))
    );
    assert_eq!(model.inode(41).unwrap().data_generation, 1);

    let second = model
        .apply(&publish(new_session, 2, 41, &new_writer, b"manifest-two"))
        .unwrap();
    assert_eq!(outcome_generation(&second), 2);
    assert_eq!(model.inode(41).unwrap().manifest, b"manifest-two");
}

#[test]
fn ack_floor_bounds_the_window_and_compaction_never_reexecutes() {
    let mut model = SessionModel::new(1, 0, 2).unwrap();
    let session = model.open_session(client(2), 100).unwrap();
    let writer = model
        .grant_capability(session, CapabilityScope::file_write(7), 90)
        .unwrap();
    let first_request = publish(session, 1, 7, &writer, b"a");
    let first = model.apply(&first_request).unwrap();
    model.apply(&publish(session, 2, 7, &writer, b"b")).unwrap();

    assert_eq!(
        model.apply(&publish(session, 3, 7, &writer, b"c")),
        Err(RequestError::WindowFull {
            ack_floor: 0,
            capacity: 2,
        })
    );
    assert!(model.acknowledge(session, 1).unwrap());
    let third = model
        .apply(&publish(session, 3, 7, &writer, b"c"))
        .unwrap();
    assert_eq!(outcome_generation(&third), 3);

    // ACK is durable before physical result compaction, so exact recovery is
    // still allowed in this intermediate state.
    assert_eq!(model.apply(&first_request).unwrap(), first);
    assert_eq!(model.compact_acked(session).unwrap(), 1);
    let before_retry = model.canonical_bytes();
    assert_eq!(
        model.apply(&first_request),
        Err(RequestError::Acknowledged {
            sequence: 1,
            ack_floor: 1,
        })
    );
    assert_eq!(model.canonical_bytes(), before_retry);
    assert_eq!(model.inode(7).unwrap().data_generation, 3);

    assert_eq!(
        model.acknowledge(session, 0),
        Err(ControlError::AckRegressed {
            current: 1,
            proposed: 0,
        })
    );
    assert_eq!(
        model.acknowledge(session, 4),
        Err(ControlError::AckBeyondCommitted {
            committed_through: 3,
            proposed: 4,
        })
    );
    assert!(model.acknowledge(session, 3).unwrap());
    assert_eq!(model.compact_acked(session).unwrap(), 2);
    assert_eq!(model.session(session).unwrap().exact_result_count, 0);
}

#[test]
fn expiry_commits_a_tombstone_but_preserves_unacked_result_identity() {
    let mut model = SessionModel::new(3, 50, 3).unwrap();
    let session = model.open_session(client(3), 80).unwrap();
    let writer = model
        .grant_capability(session, CapabilityScope::file_write(9), 80)
        .unwrap();
    let request = publish(session, 1, 9, &writer, b"durable");
    let committed = model.apply(&request).unwrap();

    assert!(model.advance_time(79).unwrap().is_empty());
    assert_eq!(model.advance_time(80).unwrap(), vec![session]);
    assert_eq!(
        model.session(session).unwrap().status,
        SessionStatus::Tombstoned {
            reason: FenceReason::Expired,
            fenced_at: 80,
        }
    );
    assert_eq!(model.capability_state(writer.id), Some(CapabilityState::Revoked));
    assert_eq!(model.apply(&request).unwrap(), committed);
    assert_eq!(
        model.apply(&publish(session, 2, 9, &writer, b"late")),
        Err(RequestError::SessionFenced {
            reason: FenceReason::Expired,
            committed_through: 1,
        })
    );
    assert_eq!(
        model.acknowledge(session, 1),
        Err(ControlError::SessionFenced {
            reason: FenceReason::Expired,
        })
    );
    assert_eq!(model.inode(9).unwrap().data_generation, 1);
}

#[test]
fn election_rejects_old_term_credentials_while_dedup_remains_stable() {
    let mut model = SessionModel::new(5, 0, 5).unwrap();
    let session = model.open_session(client(4), 200).unwrap();
    let term_five = model
        .grant_capability(session, CapabilityScope::file_write(12), 150)
        .unwrap();
    let first_request = publish(session, 1, 12, &term_five, b"term-five");
    let first = model.apply(&first_request).unwrap();

    model.elect(8).unwrap();
    let after_election = model.canonical_bytes();
    assert_eq!(model.apply(&first_request).unwrap(), first);
    assert_eq!(model.canonical_bytes(), after_election);
    assert_eq!(
        model.authorize(&term_five),
        Err(AuthorityError::StaleTerm {
            issued: 5,
            current: 8,
        })
    );

    let rejected_request = publish(session, 2, 12, &term_five, b"old-leader");
    let rejected = model.apply(&rejected_request).unwrap();
    assert_eq!(
        rejected.outcome,
        RequestOutcome::Rejected(MutationRejection::Authorization(
            AuthorityError::StaleTerm {
                issued: 5,
                current: 8,
            }
        ))
    );
    assert_eq!(model.apply(&rejected_request).unwrap(), rejected);
    assert_eq!(model.inode(12).unwrap().data_generation, 1);

    // Old-term grants do not block the newly elected leader. The successor's
    // write epoch independently fences the former writer.
    let term_eight = model
        .grant_capability(session, CapabilityScope::file_write(12), 160)
        .unwrap();
    assert_eq!(term_eight.term, 8);
    assert_eq!(term_eight.write_epoch, Some(2));
    let current = model
        .apply(&publish(session, 3, 12, &term_eight, b"term-eight"))
        .unwrap();
    assert_eq!(outcome_generation(&current), 2);
}

#[test]
fn recall_is_break_before_make_and_write_epochs_are_monotonic() {
    let mut model = SessionModel::new(1, 0, 4).unwrap();
    let first_session = model.open_session(client(5), 100).unwrap();
    let second_session = model.open_session(client(6), 100).unwrap();
    let first = model
        .grant_capability(first_session, CapabilityScope::file_write(88), 90)
        .unwrap();

    assert_eq!(
        model.grant_capability(second_session, CapabilityScope::file_write(88), 90),
        Err(ControlError::CapabilityConflict { holder: first.id })
    );
    assert!(model.recall(first.id).unwrap());
    assert_eq!(
        model.authorize(&first),
        Err(AuthorityError::RecallInProgress { id: first.id })
    );
    assert_eq!(
        model.grant_capability(second_session, CapabilityScope::file_write(88), 90),
        Err(ControlError::CapabilityConflict { holder: first.id })
    );

    assert!(model.ack_recall(first.id).unwrap());
    let second = model
        .grant_capability(second_session, CapabilityScope::file_write(88), 90)
        .unwrap();
    assert_eq!(second.write_epoch, Some(2));
    assert_eq!(
        model.authorize(&first),
        Err(AuthorityError::WriteEpochFenced {
            issued: 1,
            current: 2,
        })
    );
    assert_eq!(model.authorize(&second), Ok(()));

    let mut tampered = second.clone();
    tampered.expires_at -= 1;
    assert_eq!(
        model.authorize(&tampered),
        Err(AuthorityError::CredentialMismatch { id: second.id })
    );
}

#[test]
fn publication_waits_for_conflicting_cache_recall_ack() {
    let mut model = SessionModel::new(1, 0, 4).unwrap();
    let reader_session = model.open_session(client(10), 100).unwrap();
    let writer_session = model.open_session(client(11), 100).unwrap();
    let reader = model
        .grant_capability(
            reader_session,
            CapabilityScope::new(CapabilityKind::Data, 22),
            90,
        )
        .unwrap();
    let writer = model
        .grant_capability(writer_session, CapabilityScope::file_write(22), 90)
        .unwrap();

    let blocked = model
        .apply(&publish(writer_session, 1, 22, &writer, b"blocked"))
        .unwrap();
    assert_eq!(
        blocked.outcome,
        RequestOutcome::Rejected(MutationRejection::RecallPending { holder: reader.id })
    );
    assert_eq!(model.inode(22).unwrap().data_generation, 0);

    assert!(model.recall(reader.id).unwrap());
    let draining = model
        .apply(&publish(writer_session, 2, 22, &writer, b"draining"))
        .unwrap();
    assert_eq!(
        draining.outcome,
        RequestOutcome::Rejected(MutationRejection::RecallPending { holder: reader.id })
    );
    assert!(model.ack_recall(reader.id).unwrap());
    let committed = model
        .apply(&publish(writer_session, 3, 22, &writer, b"committed"))
        .unwrap();
    assert_eq!(outcome_generation(&committed), 1);
    assert_eq!(model.inode(22).unwrap().manifest, b"committed");
}

#[test]
fn capability_and_session_expiry_have_distinct_stable_results() {
    let mut model = SessionModel::new(1, 10, 3).unwrap();
    let session = model.open_session(client(7), 200).unwrap();
    let writer = model
        .grant_capability(session, CapabilityScope::file_write(5), 100)
        .unwrap();
    model.advance_time(100).unwrap();
    assert_eq!(
        model.authorize(&writer),
        Err(AuthorityError::LeaseExpired {
            expires_at: 100,
            now: 100,
        })
    );
    let request = publish(session, 1, 5, &writer, b"expired-capability");
    let rejection = model.apply(&request).unwrap();
    assert_eq!(
        rejection.outcome,
        RequestOutcome::Rejected(MutationRejection::Authorization(
            AuthorityError::LeaseExpired {
                expires_at: 100,
                now: 100,
            }
        ))
    );
    model.elect(2).unwrap();
    assert_eq!(model.apply(&request).unwrap(), rejection);
    assert_eq!(model.inode(5).unwrap().data_generation, 0);
}

#[test]
fn bounded_renewal_preserves_write_epoch_but_not_old_authority() {
    let mut model = SessionModel::new(1, 10, 3).unwrap();
    let session = model.open_session(client(9), 100).unwrap();
    let original = model
        .grant_capability(session, CapabilityScope::file_write(15), 50)
        .unwrap();
    let renewed = model.renew_capability(&original, 90).unwrap();

    assert_ne!(renewed.id, original.id);
    assert_eq!(renewed.write_epoch, original.write_epoch);
    assert_eq!(renewed.write_epoch, Some(1));
    assert_eq!(
        model.authorize(&original),
        Err(AuthorityError::Revoked { id: original.id })
    );
    assert_eq!(model.authorize(&renewed), Ok(()));
    assert_eq!(
        model.grant_capability(session, CapabilityScope::file_write(15), 90),
        Err(ControlError::CapabilityConflict { holder: renewed.id })
    );
    assert_eq!(
        model.renew_capability(&renewed, 101),
        Err(ControlError::InvalidExpiry {
            expires_at: 101,
            now: 10,
        })
    );

    model.elect(2).unwrap();
    assert_eq!(
        model.renew_capability(&renewed, 95),
        Err(ControlError::Authorization(AuthorityError::StaleTerm {
            issued: 1,
            current: 2,
        }))
    );
}

#[test]
fn sequence_and_session_errors_are_explicit_and_nonmutating() {
    assert_eq!(
        SessionModel::new(0, 0, 1),
        Err(ControlError::InvalidTerm)
    );
    assert_eq!(
        SessionModel::new(1, 0, 0),
        Err(ControlError::InvalidWindowCapacity)
    );

    let mut model = SessionModel::new(1, 0, 3).unwrap();
    assert_eq!(
        model.open_session(ClientId::NIL, 10),
        Err(ControlError::InvalidClient)
    );
    let session = model.open_session(client(8), 100).unwrap();
    let writer = model
        .grant_capability(session, CapabilityScope::file_write(1), 90)
        .unwrap();
    let before = model.canonical_bytes();
    assert_eq!(
        model.apply(&publish(session, 0, 1, &writer, b"zero")),
        Err(RequestError::InvalidSequence)
    );
    assert_eq!(
        model.apply(&publish(session, 2, 1, &writer, b"gap")),
        Err(RequestError::OutOfOrder {
            sequence: 2,
            expected: 1,
        })
    );
    assert_eq!(model.canonical_bytes(), before);

    let original = publish(session, 1, 1, &writer, b"original");
    model.apply(&original).unwrap();
    assert_eq!(
        model.apply(&publish(session, 1, 1, &writer, b"different")),
        Err(RequestError::ConflictingRetry { sequence: 1 })
    );

    let replacement = model.open_session(client(8), 200).unwrap();
    assert_eq!(replacement.fencing_epoch, 2);
    assert_eq!(
        model.session(session).unwrap().status,
        SessionStatus::Tombstoned {
            reason: FenceReason::Replaced,
            fenced_at: 0,
        }
    );
    assert_eq!(model.apply(&original).unwrap().sequence, 1);
    assert_eq!(
        model.apply(&publish(session, 2, 1, &writer, b"old-incarnation")),
        Err(RequestError::SessionFenced {
            reason: FenceReason::Replaced,
            committed_through: 1,
        })
    );
}

fn fixture_history() -> SessionModel {
    let mut model = SessionModel::new(7, 50, 2).unwrap();
    let first = model.open_session(client(1), 100).unwrap();
    let writer = model
        .grant_capability(first, CapabilityScope::file_write(9), 90)
        .unwrap();
    model
        .apply(&publish(first, 1, 9, &writer, b"root-a"))
        .unwrap();
    model.acknowledge(first, 1).unwrap();
    model.compact_acked(first).unwrap();
    model.elect(8).unwrap();
    model.lose_callback(first).unwrap();
    let second = model.open_session(client(2), 120).unwrap();
    model
        .grant_capability(second, CapabilityScope::new(CapabilityKind::Data, 9), 110)
        .unwrap();
    model
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut output, "{byte:02x}").unwrap();
    }
    output
}

#[test]
fn canonical_state_is_deterministic_and_matches_the_file_fixture() {
    let first = fixture_history();
    let second = fixture_history();
    assert_eq!(first, second);
    assert_eq!(first.canonical_bytes(), second.canonical_bytes());
    assert_eq!(&first.canonical_bytes()[..6], b"HFSM\0\x01");
    assert_eq!(
        hex(&first.canonical_bytes()),
        include_str!("../../../tests/fixtures/model/session/history_v1.hex").trim()
    );
}
