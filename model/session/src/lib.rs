//! Deterministic reference model for HarnessFS sessions and write fencing.
//!
//! Time, elections, callback loss, acknowledgements, and compaction are all
//! explicit inputs. An identical history therefore has identical results and
//! [`SessionModel::canonical_bytes`] on every run.

#![forbid(unsafe_code)]

mod canonical;
pub mod ndjson;

pub use canonical::FORMAT_VERSION;

use std::collections::BTreeMap;
use std::fmt;

pub use harnessfs_model_core::Identity as ClientId;

/// A particular incarnation of a client session. Epochs are never reused.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SessionToken {
    pub client: ClientId,
    pub fencing_epoch: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FenceReason {
    Expired,
    CallbackLost,
    Administrative,
    Replaced,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionStatus {
    Active,
    Tombstoned { reason: FenceReason, fenced_at: u64 },
}

/// The six capability classes in the namespace design.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CapabilityKind {
    Lookup,
    DirEnum,
    IAttr,
    Data,
    DirWrite,
    FileWrite,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CapabilityScope {
    pub kind: CapabilityKind,
    /// Inode or directory selected by the capability.
    pub object: u64,
}

impl CapabilityScope {
    pub const fn new(kind: CapabilityKind, object: u64) -> Self {
        Self { kind, object }
    }

    pub const fn file_write(inode: u64) -> Self {
        Self::new(CapabilityKind::FileWrite, inode)
    }
}

/// All authority-bearing fields are copied into the credential and compared
/// against committed state. Altering any field is a credential mismatch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityCredential {
    pub id: u64,
    pub session: SessionToken,
    pub term: u64,
    pub scope: CapabilityScope,
    pub expires_at: u64,
    pub write_epoch: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapabilityState {
    Active,
    Recalling,
    Revoked,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthorityError {
    UnknownCapability { id: u64 },
    CredentialMismatch { id: u64 },
    SessionFenced { reason: FenceReason },
    StaleTerm { issued: u64, current: u64 },
    LeaseExpired { expires_at: u64, now: u64 },
    RecallInProgress { id: u64 },
    Revoked { id: u64 },
    WriteEpochFenced { issued: u64, current: u64 },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Mutation {
    /// Publish one immutable generation while holding FILEWRITE.
    Publish {
        inode: u64,
        credential: CapabilityCredential,
        manifest: Vec<u8>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    pub session: SessionToken,
    pub sequence: u64,
    pub mutation: Mutation,
}

impl Request {
    pub const fn new(session: SessionToken, sequence: u64, mutation: Mutation) -> Self {
        Self {
            session,
            sequence,
            mutation,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MutationRejection {
    Authorization(AuthorityError),
    WrongCapability {
        expected: CapabilityScope,
        presented: CapabilityScope,
    },
    DataGenerationExhausted { inode: u64 },
    RecallPending { holder: u64 },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RequestOutcome {
    Published {
        inode: u64,
        data_generation: u64,
        write_epoch: u64,
        manifest: Vec<u8>,
    },
    Rejected(MutationRejection),
}

/// A result is committed in the same transition as its mutation. Rejected
/// mutations are committed results too, making their retries byte-stable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestResult {
    pub sequence: u64,
    pub commit_revision: u64,
    pub outcome: RequestOutcome,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RequestError {
    UnknownSession { session: SessionToken },
    InvalidSequence,
    Acknowledged { sequence: u64, ack_floor: u64 },
    ConflictingRetry { sequence: u64 },
    OutOfOrder { sequence: u64, expected: u64 },
    WindowFull { ack_floor: u64, capacity: u64 },
    SessionFenced {
        reason: FenceReason,
        committed_through: u64,
    },
    SequenceExhausted,
    ModelExhausted,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ControlError {
    InvalidClient,
    InvalidExpiry { expires_at: u64, now: u64 },
    UnknownSession { session: SessionToken },
    SessionFenced { reason: FenceReason },
    TimeWentBackwards { current: u64, proposed: u64 },
    TermNotIncreasing { current: u64, proposed: u64 },
    InvalidTerm,
    InvalidWindowCapacity,
    Authorization(AuthorityError),
    CounterExhausted { counter: &'static str },
    CapabilityConflict { holder: u64 },
    UnknownCapability { id: u64 },
    RecallNotStarted { id: u64 },
    AckRegressed { current: u64, proposed: u64 },
    AckBeyondCommitted { committed_through: u64, proposed: u64 },
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ControlError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InodeState {
    pub write_epoch: u64,
    pub data_generation: u64,
    pub manifest: Vec<u8>,
}

impl Default for InodeState {
    fn default() -> Self {
        Self {
            write_epoch: 0,
            data_generation: 0,
            manifest: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionView {
    pub token: SessionToken,
    pub expires_at: u64,
    pub status: SessionStatus,
    pub ack_floor: u64,
    pub committed_through: u64,
    pub exact_result_count: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct StoredResult {
    mutation: Mutation,
    result: RequestResult,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Session {
    token: SessionToken,
    expires_at: u64,
    status: SessionStatus,
    ack_floor: u64,
    committed_through: u64,
    results: BTreeMap<u64, StoredResult>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CapabilityRecord {
    credential: CapabilityCredential,
    state: CapabilityState,
}

/// Complete deterministic state of the reference model.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionModel {
    result_window_capacity: u64,
    term: u64,
    now: u64,
    revision: u64,
    next_capability_id: u64,
    client_epochs: BTreeMap<ClientId, u64>,
    sessions: BTreeMap<SessionToken, Session>,
    capabilities: BTreeMap<u64, CapabilityRecord>,
    inodes: BTreeMap<u64, InodeState>,
}

impl SessionModel {
    pub fn new(
        initial_term: u64,
        initial_time: u64,
        result_window_capacity: u64,
    ) -> Result<Self, ControlError> {
        if initial_term == 0 {
            return Err(ControlError::InvalidTerm);
        }
        if result_window_capacity == 0 {
            return Err(ControlError::InvalidWindowCapacity);
        }
        Ok(Self {
            result_window_capacity,
            term: initial_term,
            now: initial_time,
            revision: 0,
            next_capability_id: 1,
            client_epochs: BTreeMap::new(),
            sessions: BTreeMap::new(),
            capabilities: BTreeMap::new(),
            inodes: BTreeMap::new(),
        })
    }

    pub const fn term(&self) -> u64 {
        self.term
    }

    pub const fn now(&self) -> u64 {
        self.now
    }

    pub const fn revision(&self) -> u64 {
        self.revision
    }

    pub const fn result_window_capacity(&self) -> u64 {
        self.result_window_capacity
    }

    pub fn inode(&self, inode: u64) -> Option<&InodeState> {
        self.inodes.get(&inode)
    }

    pub fn session(&self, token: SessionToken) -> Option<SessionView> {
        self.sessions.get(&token).map(|session| SessionView {
            token: session.token,
            expires_at: session.expires_at,
            status: session.status,
            ack_floor: session.ack_floor,
            committed_through: session.committed_through,
            exact_result_count: session.results.len(),
        })
    }

    pub fn capability_state(&self, id: u64) -> Option<CapabilityState> {
        self.capabilities.get(&id).map(|record| record.state)
    }

    /// Open a new incarnation, tombstoning any still-active incarnation of the
    /// same client before the new token becomes visible.
    pub fn open_session(
        &mut self,
        client: ClientId,
        expires_at: u64,
    ) -> Result<SessionToken, ControlError> {
        if client == ClientId::NIL {
            return Err(ControlError::InvalidClient);
        }
        self.validate_expiry(expires_at)?;
        let previous_epoch = self.client_epochs.get(&client).copied().unwrap_or(0);
        let fencing_epoch = previous_epoch
            .checked_add(1)
            .ok_or(ControlError::CounterExhausted {
                counter: "session fencing epoch",
            })?;
        let revision = self.next_revision()?;

        if previous_epoch != 0 {
            let previous = SessionToken {
                client,
                fencing_epoch: previous_epoch,
            };
            self.fence_internal(previous, FenceReason::Replaced);
        }
        let token = SessionToken {
            client,
            fencing_epoch,
        };
        self.client_epochs.insert(client, fencing_epoch);
        self.sessions.insert(
            token,
            Session {
                token,
                expires_at,
                status: SessionStatus::Active,
                ack_floor: 0,
                committed_through: 0,
                results: BTreeMap::new(),
            },
        );
        self.revision = revision;
        Ok(token)
    }

    pub fn renew_session(
        &mut self,
        token: SessionToken,
        expires_at: u64,
    ) -> Result<(), ControlError> {
        self.validate_expiry(expires_at)?;
        self.require_active(token)?;
        let revision = self.next_revision()?;
        self.sessions.get_mut(&token).expect("checked session").expires_at = expires_at;
        self.revision = revision;
        Ok(())
    }

    /// Move logical time and atomically tombstone every expired session.
    pub fn advance_time(&mut self, proposed: u64) -> Result<Vec<SessionToken>, ControlError> {
        if proposed < self.now {
            return Err(ControlError::TimeWentBackwards {
                current: self.now,
                proposed,
            });
        }
        if proposed == self.now {
            return Ok(Vec::new());
        }
        let revision = self.next_revision()?;
        self.now = proposed;
        let expired: Vec<_> = self
            .sessions
            .values()
            .filter(|session| {
                session.status == SessionStatus::Active && session.expires_at <= proposed
            })
            .map(|session| session.token)
            .collect();
        for token in &expired {
            self.fence_internal(*token, FenceReason::Expired);
        }
        self.revision = revision;
        Ok(expired)
    }

    /// Commit a strictly newer leadership term. Existing credentials retain
    /// their bytes but immediately fail authorization as stale-term grants.
    pub fn elect(&mut self, proposed: u64) -> Result<(), ControlError> {
        if proposed <= self.term {
            return Err(ControlError::TermNotIncreasing {
                current: self.term,
                proposed,
            });
        }
        let revision = self.next_revision()?;
        self.term = proposed;
        self.revision = revision;
        Ok(())
    }

    pub fn lose_callback(&mut self, token: SessionToken) -> Result<bool, ControlError> {
        self.fence(token, FenceReason::CallbackLost)
    }

    pub fn fence_session(&mut self, token: SessionToken) -> Result<bool, ControlError> {
        self.fence(token, FenceReason::Administrative)
    }

    fn fence(&mut self, token: SessionToken, reason: FenceReason) -> Result<bool, ControlError> {
        let session = self
            .sessions
            .get(&token)
            .ok_or(ControlError::UnknownSession { session: token })?;
        if !matches!(session.status, SessionStatus::Active) {
            return Ok(false);
        }
        let revision = self.next_revision()?;
        self.fence_internal(token, reason);
        self.revision = revision;
        Ok(true)
    }

    fn fence_internal(&mut self, token: SessionToken, reason: FenceReason) {
        if let Some(session) = self.sessions.get_mut(&token) {
            if matches!(session.status, SessionStatus::Active) {
                session.status = SessionStatus::Tombstoned {
                    reason,
                    fenced_at: self.now,
                };
                for capability in self.capabilities.values_mut() {
                    if capability.credential.session == token {
                        capability.state = CapabilityState::Revoked;
                    }
                }
            }
        }
    }

    /// Grant a bounded, term- and session-bound capability. FILEWRITE grants
    /// also allocate the next monotonic per-inode write epoch.
    pub fn grant_capability(
        &mut self,
        token: SessionToken,
        scope: CapabilityScope,
        expires_at: u64,
    ) -> Result<CapabilityCredential, ControlError> {
        self.validate_expiry(expires_at)?;
        let session = self.require_active(token)?;
        if expires_at > session.expires_at {
            return Err(ControlError::InvalidExpiry {
                expires_at,
                now: self.now,
            });
        }
        if Self::exclusive(scope.kind) {
            if let Some(holder) = self.conflicting_holder(scope) {
                return Err(ControlError::CapabilityConflict { holder });
            }
        }
        let id = self.next_capability_id;
        let next_id = id.checked_add(1).ok_or(ControlError::CounterExhausted {
            counter: "capability id",
        })?;
        let write_epoch = if scope.kind == CapabilityKind::FileWrite {
            Some(
                self.inodes
                    .get(&scope.object)
                    .map_or(0, |inode| inode.write_epoch)
                    .checked_add(1)
                    .ok_or(ControlError::CounterExhausted {
                        counter: "write epoch",
                    })?,
            )
        } else {
            None
        };
        let revision = self.next_revision()?;
        let credential = CapabilityCredential {
            id,
            session: token,
            term: self.term,
            scope,
            expires_at,
            write_epoch,
        };
        if let Some(write_epoch) = write_epoch {
            self.inodes.entry(scope.object).or_default().write_epoch = write_epoch;
        }
        self.capabilities.insert(
            id,
            CapabilityRecord {
                credential: credential.clone(),
                state: CapabilityState::Active,
            },
        );
        self.next_capability_id = next_id;
        self.revision = revision;
        Ok(credential)
    }

    /// Atomically replace a valid capability with a bounded renewal. A
    /// FILEWRITE renewal preserves its write epoch; it does not create a new
    /// writer or reopen authority from an old term.
    pub fn renew_capability(
        &mut self,
        credential: &CapabilityCredential,
        expires_at: u64,
    ) -> Result<CapabilityCredential, ControlError> {
        self.validate_expiry(expires_at)?;
        self.authorize(credential)
            .map_err(ControlError::Authorization)?;
        let session = self.require_active(credential.session)?;
        if expires_at > session.expires_at {
            return Err(ControlError::InvalidExpiry {
                expires_at,
                now: self.now,
            });
        }
        let id = self.next_capability_id;
        let next_id = id.checked_add(1).ok_or(ControlError::CounterExhausted {
            counter: "capability id",
        })?;
        let revision = self.next_revision()?;
        let renewed = CapabilityCredential {
            id,
            session: credential.session,
            term: self.term,
            scope: credential.scope,
            expires_at,
            write_epoch: credential.write_epoch,
        };
        self.capabilities
            .get_mut(&credential.id)
            .expect("authorized capability")
            .state = CapabilityState::Revoked;
        self.capabilities.insert(
            id,
            CapabilityRecord {
                credential: renewed.clone(),
                state: CapabilityState::Active,
            },
        );
        self.next_capability_id = next_id;
        self.revision = revision;
        Ok(renewed)
    }

    /// Begin break-before-make recall. New authorization stops immediately,
    /// while an exclusive successor remains blocked until [`Self::ack_recall`].
    pub fn recall(&mut self, id: u64) -> Result<bool, ControlError> {
        let state = self
            .capabilities
            .get(&id)
            .ok_or(ControlError::UnknownCapability { id })?
            .state;
        match state {
            CapabilityState::Active => {
                let revision = self.next_revision()?;
                self.capabilities.get_mut(&id).expect("checked capability").state =
                    CapabilityState::Recalling;
                self.revision = revision;
                Ok(true)
            }
            CapabilityState::Recalling | CapabilityState::Revoked => Ok(false),
        }
    }

    pub fn ack_recall(&mut self, id: u64) -> Result<bool, ControlError> {
        let state = self
            .capabilities
            .get(&id)
            .ok_or(ControlError::UnknownCapability { id })?
            .state;
        match state {
            CapabilityState::Active => Err(ControlError::RecallNotStarted { id }),
            CapabilityState::Recalling => {
                let revision = self.next_revision()?;
                self.capabilities.get_mut(&id).expect("checked capability").state =
                    CapabilityState::Revoked;
                self.revision = revision;
                Ok(true)
            }
            CapabilityState::Revoked => Ok(false),
        }
    }

    pub fn authorize(
        &self,
        credential: &CapabilityCredential,
    ) -> Result<(), AuthorityError> {
        let record = self
            .capabilities
            .get(&credential.id)
            .ok_or(AuthorityError::UnknownCapability { id: credential.id })?;
        if record.credential != *credential {
            return Err(AuthorityError::CredentialMismatch { id: credential.id });
        }
        let session = self.sessions.get(&credential.session).ok_or(
            AuthorityError::SessionFenced {
                reason: FenceReason::Administrative,
            },
        )?;
        if let SessionStatus::Tombstoned { reason, .. } = session.status {
            return Err(AuthorityError::SessionFenced { reason });
        }
        if credential.term != self.term {
            return Err(AuthorityError::StaleTerm {
                issued: credential.term,
                current: self.term,
            });
        }
        if let Some(issued) = credential.write_epoch {
            let current = self
                .inodes
                .get(&credential.scope.object)
                .map_or(0, |inode| inode.write_epoch);
            if issued != current {
                return Err(AuthorityError::WriteEpochFenced { issued, current });
            }
        }
        if credential.expires_at <= self.now {
            return Err(AuthorityError::LeaseExpired {
                expires_at: credential.expires_at,
                now: self.now,
            });
        }
        match record.state {
            CapabilityState::Active => {}
            CapabilityState::Recalling => {
                return Err(AuthorityError::RecallInProgress { id: credential.id })
            }
            CapabilityState::Revoked => {
                return Err(AuthorityError::Revoked { id: credential.id })
            }
        }
        Ok(())
    }

    /// Apply a request exactly once. Deduplication precedes authorization so a
    /// committed result remains retrievable after election or fencing without
    /// allowing any new state transition under stale authority.
    pub fn apply(&mut self, request: &Request) -> Result<RequestResult, RequestError> {
        if request.sequence == 0 {
            return Err(RequestError::InvalidSequence);
        }
        let session = self
            .sessions
            .get(&request.session)
            .ok_or(RequestError::UnknownSession {
                session: request.session,
            })?;
        if let Some(stored) = session.results.get(&request.sequence) {
            if stored.mutation == request.mutation {
                return Ok(stored.result.clone());
            }
            return Err(RequestError::ConflictingRetry {
                sequence: request.sequence,
            });
        }
        if request.sequence <= session.ack_floor {
            return Err(RequestError::Acknowledged {
                sequence: request.sequence,
                ack_floor: session.ack_floor,
            });
        }
        let expected = session
            .committed_through
            .checked_add(1)
            .ok_or(RequestError::SequenceExhausted)?;
        if request.sequence != expected {
            return Err(RequestError::OutOfOrder {
                sequence: request.sequence,
                expected,
            });
        }
        if let SessionStatus::Tombstoned { reason, .. } = session.status {
            return Err(RequestError::SessionFenced {
                reason,
                committed_through: session.committed_through,
            });
        }
        let outstanding = session.committed_through - session.ack_floor;
        if outstanding >= self.result_window_capacity {
            return Err(RequestError::WindowFull {
                ack_floor: session.ack_floor,
                capacity: self.result_window_capacity,
            });
        }
        let revision = self
            .revision
            .checked_add(1)
            .ok_or(RequestError::ModelExhausted)?;
        let outcome = self.evaluate(&request.mutation);
        let result = RequestResult {
            sequence: request.sequence,
            commit_revision: revision,
            outcome,
        };
        let session = self
            .sessions
            .get_mut(&request.session)
            .expect("checked session");
        session.committed_through = request.sequence;
        session.results.insert(
            request.sequence,
            StoredResult {
                mutation: request.mutation.clone(),
                result: result.clone(),
            },
        );
        self.revision = revision;
        Ok(result)
    }

    fn evaluate(&mut self, mutation: &Mutation) -> RequestOutcome {
        match mutation {
            Mutation::Publish {
                inode,
                credential,
                manifest,
            } => {
                let expected = CapabilityScope::file_write(*inode);
                if credential.scope != expected {
                    return RequestOutcome::Rejected(MutationRejection::WrongCapability {
                        expected,
                        presented: credential.scope,
                    });
                }
                if let Err(error) = self.authorize(credential) {
                    return RequestOutcome::Rejected(MutationRejection::Authorization(error));
                }
                if let Some(holder) = self.publication_conflict(*inode, credential.id) {
                    return RequestOutcome::Rejected(MutationRejection::RecallPending { holder });
                }
                let inode_state = self.inodes.entry(*inode).or_default();
                let Some(data_generation) = inode_state.data_generation.checked_add(1) else {
                    return RequestOutcome::Rejected(
                        MutationRejection::DataGenerationExhausted { inode: *inode },
                    );
                };
                inode_state.data_generation = data_generation;
                inode_state.manifest = manifest.clone();
                RequestOutcome::Published {
                    inode: *inode,
                    data_generation,
                    write_epoch: credential.write_epoch.expect("FILEWRITE has write epoch"),
                    manifest: manifest.clone(),
                }
            }
        }
    }

    /// Durably raise the client's contiguous ACK floor. ACK does not itself
    /// erase exact results; compaction is a separate explicit transition.
    pub fn acknowledge(
        &mut self,
        token: SessionToken,
        proposed: u64,
    ) -> Result<bool, ControlError> {
        let session = self.require_active(token)?;
        if proposed < session.ack_floor {
            return Err(ControlError::AckRegressed {
                current: session.ack_floor,
                proposed,
            });
        }
        if proposed > session.committed_through {
            return Err(ControlError::AckBeyondCommitted {
                committed_through: session.committed_through,
                proposed,
            });
        }
        if proposed == session.ack_floor {
            return Ok(false);
        }
        let revision = self.next_revision()?;
        self.sessions.get_mut(&token).expect("checked session").ack_floor = proposed;
        self.revision = revision;
        Ok(true)
    }

    /// Remove only results proven safe by a durable ACK. A retry for an erased
    /// sequence returns `Acknowledged`, and can never execute a second time.
    pub fn compact_acked(&mut self, token: SessionToken) -> Result<usize, ControlError> {
        let ack_floor = self
            .sessions
            .get(&token)
            .ok_or(ControlError::UnknownSession { session: token })?
            .ack_floor;
        let removable = self
            .sessions
            .get(&token)
            .expect("checked session")
            .results
            .range(..=ack_floor)
            .count();
        if removable == 0 {
            return Ok(0);
        }
        let revision = self.next_revision()?;
        self.sessions
            .get_mut(&token)
            .expect("checked session")
            .results
            .retain(|sequence, _| *sequence > ack_floor);
        self.revision = revision;
        Ok(removable)
    }

    fn require_active(&self, token: SessionToken) -> Result<&Session, ControlError> {
        let session = self
            .sessions
            .get(&token)
            .ok_or(ControlError::UnknownSession { session: token })?;
        match session.status {
            SessionStatus::Active => Ok(session),
            SessionStatus::Tombstoned { reason, .. } => {
                Err(ControlError::SessionFenced { reason })
            }
        }
    }

    fn validate_expiry(&self, expires_at: u64) -> Result<(), ControlError> {
        if expires_at <= self.now {
            Err(ControlError::InvalidExpiry {
                expires_at,
                now: self.now,
            })
        } else {
            Ok(())
        }
    }

    fn next_revision(&self) -> Result<u64, ControlError> {
        self.revision
            .checked_add(1)
            .ok_or(ControlError::CounterExhausted {
                counter: "model revision",
            })
    }

    const fn exclusive(kind: CapabilityKind) -> bool {
        matches!(kind, CapabilityKind::DirWrite | CapabilityKind::FileWrite)
    }

    fn conflicting_holder(&self, scope: CapabilityScope) -> Option<u64> {
        self.capabilities
            .iter()
            .find(|(_, record)| {
                record.credential.scope == scope
                    && record.credential.term == self.term
                    && record.credential.expires_at > self.now
                    && matches!(
                        record.state,
                        CapabilityState::Active | CapabilityState::Recalling
                    )
                    && self
                        .sessions
                        .get(&record.credential.session)
                        .is_some_and(|session| session.status == SessionStatus::Active)
            })
            .map(|(id, _)| *id)
    }

    fn publication_conflict(&self, inode: u64, writer: u64) -> Option<u64> {
        self.capabilities
            .iter()
            .find(|(id, record)| {
                **id != writer
                    && record.credential.scope.object == inode
                    && matches!(
                        record.credential.scope.kind,
                        CapabilityKind::Data | CapabilityKind::IAttr | CapabilityKind::FileWrite
                    )
                    && record.credential.term == self.term
                    && record.credential.expires_at > self.now
                    && matches!(
                        record.state,
                        CapabilityState::Active | CapabilityState::Recalling
                    )
                    && self
                        .sessions
                        .get(&record.credential.session)
                        .is_some_and(|session| session.status == SessionStatus::Active)
            })
            .map(|(id, _)| *id)
    }
}
