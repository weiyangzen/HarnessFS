//! Deterministic aggregate replay across every independent model operation.

#![forbid(unsafe_code)]

pub mod ndjson;

use std::fmt;

pub use harnessfs_model_core as core;
pub use harnessfs_model_namespace as namespace;
pub use harnessfs_model_publication as publication;
pub use harnessfs_model_session as session;

const MAGIC: [u8; 4] = *b"HFSR";
pub const FORMAT_VERSION: u16 = 1;

/// Names frozen by `operation_coverage_v1.txt`.
pub const FROZEN_NAMESPACE_OPERATION_INVENTORY: [&str; 12] = [
    "lookup",
    "create",
    "getattr",
    "setattr",
    "link",
    "unlink",
    "rename",
    "open",
    "close",
    "readdir",
    "get-quota",
    "set-quota",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplayConfig {
    pub core: core::KernelConfig,
    pub namespace: namespace::NamespaceConfig,
    pub publication: publication::PublicationConfig,
    pub session_term: u64,
    pub session_time: u64,
    pub session_result_window: u64,
}

impl Default for ReplayConfig {
    fn default() -> Self {
        Self {
            core: core::KernelConfig::new([0x41; 16], 100, 1),
            namespace: namespace::NamespaceConfig::default(),
            publication: publication::PublicationConfig::default(),
            session_term: 1,
            session_time: 0,
            session_result_window: 64,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SessionOperation {
    OpenSession { client: session::ClientId, expires_at: u64 },
    RenewSession { token: session::SessionToken, expires_at: u64 },
    AdvanceTime { proposed: u64 },
    Elect { proposed: u64 },
    LoseCallback { token: session::SessionToken },
    FenceSession { token: session::SessionToken },
    GrantCapability {
        token: session::SessionToken,
        scope: session::CapabilityScope,
        expires_at: u64,
    },
    RenewCapability {
        credential: session::CapabilityCredential,
        expires_at: u64,
    },
    Recall { id: u64 },
    AckRecall { id: u64 },
    Authorize { credential: session::CapabilityCredential },
    Apply(session::Request),
    Acknowledge { token: session::SessionToken, proposed: u64 },
    CompactAcknowledged { token: session::SessionToken },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PublicationOperation {
    Stage { inode: u64, manifest: Vec<u8>, required_domains: Vec<u64> },
    RecordReceipt { stage: u64, domain: u64 },
    DiscardStage { stage: u64 },
    AcquireWrite { inode: u64 },
    Elect { proposed: u64 },
    Recover { proposed_epoch: u64 },
    Publish {
        stage: u64,
        expected_generation: u64,
        authority: publication::WriteAuthority,
    },
    CreateSnapshot,
    DeleteSnapshot { id: u64, authority: publication::ControlAuthority },
    Open { inode: u64 },
    Close { id: u64 },
    Tombstone {
        inode: u64,
        data_generation: u64,
        authority: publication::ControlAuthority,
    },
    AdvanceSequence { proposed: u64, authority: publication::ControlAuthority },
    CommitDeleteIntent {
        inode: u64,
        data_generation: u64,
        tombstone_sequence: u64,
        authority: publication::ControlAuthority,
    },
    ApplyDeleteIntent { id: u64, authority: publication::ControlAuthority },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HistoryEvent {
    Core(core::Request),
    Namespace(namespace::Request),
    Session(SessionOperation),
    Publication(PublicationOperation),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InitError {
    Core(core::ReplayClockError),
    Namespace(core::ReplayClockError),
    Session(session::ControlError),
    Publication(publication::ModelError),
}

impl fmt::Display for InitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for InitError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApplyError {
    Core(core::ApplyError),
    Namespace(namespace::ApplyError),
    SessionControl(session::ControlError),
    SessionRequest(session::RequestError),
    SessionAuthority(session::AuthorityError),
    Publication(publication::ModelError),
}

impl fmt::Display for ApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ApplyError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplayFailure {
    pub index: usize,
    pub error: ApplyError,
}

impl fmt::Display for ReplayFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "history event {} failed: {}", self.index, self.error)
    }
}

impl std::error::Error for ReplayFailure {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplayError {
    Init(InitError),
    Event(ReplayFailure),
}

impl fmt::Display for ReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Init(error) => write!(f, "replay initialization failed: {error}"),
            Self::Event(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ReplayError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplayModel {
    config: ReplayConfig,
    core: core::Kernel,
    namespace: namespace::NamespaceModel,
    session: session::SessionModel,
    publication: publication::PublicationModel,
    history: Vec<HistoryEvent>,
}

impl ReplayModel {
    pub fn new(config: ReplayConfig) -> Result<Self, InitError> {
        let core = core::Kernel::new(config.core.clone()).map_err(InitError::Core)?;
        let namespace = namespace::NamespaceModel::new(config.namespace.clone())
            .map_err(InitError::Namespace)?;
        let session = session::SessionModel::new(
            config.session_term,
            config.session_time,
            config.session_result_window,
        )
        .map_err(InitError::Session)?;
        let publication = publication::PublicationModel::new(config.publication)
            .map_err(InitError::Publication)?;
        Ok(Self {
            config,
            core,
            namespace,
            session,
            publication,
            history: Vec::new(),
        })
    }

    pub fn replay(
        config: ReplayConfig,
        history: &[HistoryEvent],
    ) -> Result<Self, ReplayError> {
        let mut model = Self::new(config).map_err(ReplayError::Init)?;
        for (index, event) in history.iter().enumerate() {
            model
                .apply(event)
                .map_err(|error| ReplayError::Event(ReplayFailure { index, error }))?;
        }
        Ok(model)
    }

    /// Apply one whole event or leave every component and the history unchanged.
    pub fn apply(&mut self, event: &HistoryEvent) -> Result<(), ApplyError> {
        let mut staged = self.clone();
        staged.apply_inner(event)?;
        staged.history.push(event.clone());
        *self = staged;
        Ok(())
    }

    pub fn core(&self) -> &core::Kernel {
        &self.core
    }

    pub fn namespace(&self) -> &namespace::NamespaceModel {
        &self.namespace
    }

    pub fn session(&self) -> &session::SessionModel {
        &self.session
    }

    pub fn publication(&self) -> &publication::PublicationModel {
        &self.publication
    }

    pub fn history(&self) -> &[HistoryEvent] {
        &self.history
    }

    pub fn config(&self) -> &ReplayConfig {
        &self.config
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        encode_config(&mut e, &self.config);
        e.bytes(&self.core.encode());
        encode_namespace_snapshot(&mut e, &self.namespace.snapshot());
        e.bytes(&self.session.canonical_bytes());
        e.bytes(&self.publication.canonical_bytes());
        e.len(self.history.len());
        for event in &self.history {
            e.bytes(&event_bytes(event));
        }
        e.finish()
    }

    fn apply_inner(&mut self, event: &HistoryEvent) -> Result<(), ApplyError> {
        match event {
            HistoryEvent::Core(request) => {
                self.core.apply(request).map_err(ApplyError::Core)?;
            }
            HistoryEvent::Namespace(request) => {
                self.namespace.apply(request).map_err(ApplyError::Namespace)?;
            }
            HistoryEvent::Session(operation) => self.apply_session(operation)?,
            HistoryEvent::Publication(operation) => self.apply_publication(operation)?,
        }
        Ok(())
    }

    fn apply_session(&mut self, operation: &SessionOperation) -> Result<(), ApplyError> {
        use SessionOperation::*;
        match operation {
            OpenSession { client, expires_at } => {
                self.session.open_session(*client, *expires_at)
                    .map_err(ApplyError::SessionControl)?;
            }
            RenewSession { token, expires_at } => {
                self.session.renew_session(*token, *expires_at)
                    .map_err(ApplyError::SessionControl)?;
            }
            AdvanceTime { proposed } => {
                self.session.advance_time(*proposed)
                    .map_err(ApplyError::SessionControl)?;
            }
            Elect { proposed } => {
                self.session.elect(*proposed).map_err(ApplyError::SessionControl)?;
            }
            LoseCallback { token } => {
                self.session.lose_callback(*token).map_err(ApplyError::SessionControl)?;
            }
            FenceSession { token } => {
                self.session.fence_session(*token).map_err(ApplyError::SessionControl)?;
            }
            GrantCapability { token, scope, expires_at } => {
                self.session.grant_capability(*token, *scope, *expires_at)
                    .map_err(ApplyError::SessionControl)?;
            }
            RenewCapability { credential, expires_at } => {
                self.session.renew_capability(credential, *expires_at)
                    .map_err(ApplyError::SessionControl)?;
            }
            Recall { id } => {
                self.session.recall(*id).map_err(ApplyError::SessionControl)?;
            }
            AckRecall { id } => {
                self.session.ack_recall(*id).map_err(ApplyError::SessionControl)?;
            }
            Authorize { credential } => {
                self.session.authorize(credential).map_err(ApplyError::SessionAuthority)?;
            }
            Apply(request) => {
                self.session.apply(request).map_err(ApplyError::SessionRequest)?;
            }
            Acknowledge { token, proposed } => {
                self.session.acknowledge(*token, *proposed)
                    .map_err(ApplyError::SessionControl)?;
            }
            CompactAcknowledged { token } => {
                self.session.compact_acked(*token).map_err(ApplyError::SessionControl)?;
            }
        }
        Ok(())
    }

    fn apply_publication(&mut self, operation: &PublicationOperation) -> Result<(), ApplyError> {
        use PublicationOperation::*;
        let result = match operation {
            Stage { inode, manifest, required_domains } => self
                .publication
                .stage(*inode, manifest.clone(), required_domains.iter().copied())
                .map(|_| ()),
            RecordReceipt { stage, domain } => {
                self.publication.record_receipt(*stage, *domain).map(|_| ())
            }
            DiscardStage { stage } => self.publication.discard_stage(*stage).map(|_| ()),
            AcquireWrite { inode } => self.publication.acquire_write(*inode).map(|_| ()),
            Elect { proposed } => self.publication.elect(*proposed),
            Recover { proposed_epoch } => self.publication.recover(*proposed_epoch),
            Publish { stage, expected_generation, authority } => self
                .publication
                .publish(*stage, *expected_generation, *authority)
                .map(|_| ()),
            CreateSnapshot => self.publication.create_snapshot().map(|_| ()),
            DeleteSnapshot { id, authority } => {
                self.publication.delete_snapshot(*id, *authority).map(|_| ())
            }
            Open { inode } => self.publication.open(*inode).map(|_| ()),
            Close { id } => self.publication.close(*id).map(|_| ()),
            Tombstone { inode, data_generation, authority } => self
                .publication
                .tombstone(*inode, *data_generation, *authority)
                .map(|_| ()),
            AdvanceSequence { proposed, authority } => {
                self.publication.advance_sequence(*proposed, *authority)
            }
            CommitDeleteIntent {
                inode,
                data_generation,
                tombstone_sequence,
                authority,
            } => self
                .publication
                .commit_delete_intent(
                    *inode,
                    *data_generation,
                    *tombstone_sequence,
                    *authority,
                )
                .map(|_| ()),
            ApplyDeleteIntent { id, authority } => self
                .publication
                .apply_delete_intent(*id, *authority)
                .map(|_| ()),
        };
        result.map_err(ApplyError::Publication)
    }
}

fn encode_config(e: &mut Encoder, config: &ReplayConfig) {
    e.0.extend_from_slice(&config.core.identity_seed);
    e.u64(config.core.clock_start);
    e.u64(config.core.clock_step);
    e.0.extend_from_slice(&config.namespace.response_identity_seed);
    e.u64(config.namespace.clock_start);
    e.u64(config.namespace.clock_step);
    e.u32(config.namespace.root_mode);
    e.u32(config.namespace.root_uid);
    e.u32(config.namespace.root_gid);
    e.u64(config.publication.cluster_epoch);
    e.u64(config.publication.term);
    e.u64(config.publication.cleanup_grace_sequences);
    e.u64(config.session_term);
    e.u64(config.session_time);
    e.u64(config.session_result_window);
}

fn event_bytes(event: &HistoryEvent) -> Vec<u8> {
    let mut e = Encoder::body();
    match event {
        HistoryEvent::Core(request) => {
            e.u8(0);
            e.bytes(&request.encode());
        }
        HistoryEvent::Namespace(request) => {
            e.u8(1);
            e.identity(request.client);
            e.u64(request.sequence);
            encode_namespace_operation(&mut e, &request.operation);
        }
        HistoryEvent::Session(operation) => {
            e.u8(2);
            encode_session_operation(&mut e, operation);
        }
        HistoryEvent::Publication(operation) => {
            e.u8(3);
            encode_publication_operation(&mut e, operation);
        }
    }
    e.finish()
}

fn encode_namespace_operation(e: &mut Encoder, operation: &namespace::Operation) {
    use namespace::Operation::*;
    match operation {
        Lookup { parent, name } => {
            e.u8(0);
            e.handle(*parent);
            e.bytes(name.as_bytes());
        }
        Create { parent, name, inode } => {
            e.u8(1);
            e.handle(*parent);
            e.bytes(name.as_bytes());
            e.inode_kind(inode.kind);
            e.u32(inode.mode);
            e.u32(inode.uid);
            e.u32(inode.gid);
            e.u64(inode.logical_bytes);
            e.u64(inode.raw_bytes);
        }
        GetAttr { inode } => {
            e.u8(2);
            e.handle(*inode);
        }
        SetAttr { inode, expected_attribute_generation, change } => {
            e.u8(3);
            e.handle(*inode);
            e.u64(*expected_attribute_generation);
            e.option_u32(change.mode);
            e.option_u32(change.uid);
            e.option_u32(change.gid);
            e.option_u64(change.logical_bytes);
            e.option_u64(change.raw_bytes);
        }
        Link { inode, parent, name } => {
            e.u8(4);
            e.handle(*inode);
            e.handle(*parent);
            e.bytes(name.as_bytes());
        }
        Unlink { parent, name, expected } => {
            e.u8(5);
            e.handle(*parent);
            e.bytes(name.as_bytes());
            e.option_handle(*expected);
        }
        Rename {
            old_parent,
            old_name,
            new_parent,
            new_name,
            mode,
            expected_source,
        } => {
            e.u8(6);
            e.handle(*old_parent);
            e.bytes(old_name.as_bytes());
            e.handle(*new_parent);
            e.bytes(new_name.as_bytes());
            e.u8(match mode {
                namespace::RenameMode::Replace => 0,
                namespace::RenameMode::NoReplace => 1,
                namespace::RenameMode::Exchange => 2,
            });
            e.option_handle(*expected_source);
        }
        Open { inode } => {
            e.u8(7);
            e.handle(*inode);
        }
        Close { pin } => {
            e.u8(8);
            e.u64(pin.id);
            e.handle(pin.inode);
        }
        ReadDir { directory, cookie, limit } => {
            e.u8(9);
            e.handle(*directory);
            match cookie {
                None => e.u8(0),
                Some(cookie) => {
                    e.u8(1);
                    e.handle(cookie.directory);
                    e.u64(cookie.generation);
                    e.bytes(cookie.after.as_bytes());
                }
            }
            e.u32(*limit);
        }
        GetQuota { directory } => {
            e.u8(10);
            e.handle(*directory);
        }
        SetQuota { directory, limits } => {
            e.u8(11);
            e.handle(*directory);
            e.option_u64(limits.logical_bytes);
            e.option_u64(limits.raw_bytes);
        }
    }
}

fn encode_session_operation(e: &mut Encoder, operation: &SessionOperation) {
    use SessionOperation::*;
    match operation {
        OpenSession { client, expires_at } => {
            e.u8(0);
            e.identity(*client);
            e.u64(*expires_at);
        }
        RenewSession { token, expires_at } => {
            e.u8(1);
            e.token(*token);
            e.u64(*expires_at);
        }
        AdvanceTime { proposed } => {
            e.u8(2);
            e.u64(*proposed);
        }
        Elect { proposed } => {
            e.u8(3);
            e.u64(*proposed);
        }
        LoseCallback { token } => {
            e.u8(4);
            e.token(*token);
        }
        FenceSession { token } => {
            e.u8(5);
            e.token(*token);
        }
        GrantCapability { token, scope, expires_at } => {
            e.u8(6);
            e.token(*token);
            e.scope(*scope);
            e.u64(*expires_at);
        }
        RenewCapability { credential, expires_at } => {
            e.u8(7);
            e.credential(credential);
            e.u64(*expires_at);
        }
        Recall { id } => {
            e.u8(8);
            e.u64(*id);
        }
        AckRecall { id } => {
            e.u8(9);
            e.u64(*id);
        }
        Authorize { credential } => {
            e.u8(10);
            e.credential(credential);
        }
        Apply(request) => {
            e.u8(11);
            e.token(request.session);
            e.u64(request.sequence);
            match &request.mutation {
                session::Mutation::Publish { inode, credential, manifest } => {
                    e.u8(0);
                    e.u64(*inode);
                    e.credential(credential);
                    e.bytes(manifest);
                }
            }
        }
        Acknowledge { token, proposed } => {
            e.u8(12);
            e.token(*token);
            e.u64(*proposed);
        }
        CompactAcknowledged { token } => {
            e.u8(13);
            e.token(*token);
        }
    }
}

fn encode_publication_operation(e: &mut Encoder, operation: &PublicationOperation) {
    use PublicationOperation::*;
    match operation {
        Stage { inode, manifest, required_domains } => {
            e.u8(0);
            e.u64(*inode);
            e.bytes(manifest);
            e.len(required_domains.len());
            for domain in required_domains {
                e.u64(*domain);
            }
        }
        RecordReceipt { stage, domain } => {
            e.u8(1);
            e.u64(*stage);
            e.u64(*domain);
        }
        DiscardStage { stage } => {
            e.u8(2);
            e.u64(*stage);
        }
        AcquireWrite { inode } => {
            e.u8(3);
            e.u64(*inode);
        }
        Elect { proposed } => {
            e.u8(4);
            e.u64(*proposed);
        }
        Recover { proposed_epoch } => {
            e.u8(5);
            e.u64(*proposed_epoch);
        }
        Publish { stage, expected_generation, authority } => {
            e.u8(6);
            e.u64(*stage);
            e.u64(*expected_generation);
            e.write_authority(*authority);
        }
        CreateSnapshot => e.u8(7),
        DeleteSnapshot { id, authority } => {
            e.u8(8);
            e.u64(*id);
            e.control_authority(*authority);
        }
        Open { inode } => {
            e.u8(9);
            e.u64(*inode);
        }
        Close { id } => {
            e.u8(10);
            e.u64(*id);
        }
        Tombstone { inode, data_generation, authority } => {
            e.u8(11);
            e.u64(*inode);
            e.u64(*data_generation);
            e.control_authority(*authority);
        }
        AdvanceSequence { proposed, authority } => {
            e.u8(12);
            e.u64(*proposed);
            e.control_authority(*authority);
        }
        CommitDeleteIntent {
            inode,
            data_generation,
            tombstone_sequence,
            authority,
        } => {
            e.u8(13);
            e.u64(*inode);
            e.u64(*data_generation);
            e.u64(*tombstone_sequence);
            e.control_authority(*authority);
        }
        ApplyDeleteIntent { id, authority } => {
            e.u8(14);
            e.u64(*id);
            e.control_authority(*authority);
        }
    }
}

fn encode_namespace_snapshot(e: &mut Encoder, snapshot: &namespace::NamespaceSnapshot) {
    e.len(snapshot.inodes.len());
    for inode in &snapshot.inodes {
        e.attributes(&inode.attributes);
        e.len(inode.links.len());
        for (parent, name) in &inode.links {
            e.handle(*parent);
            e.bytes(name.as_bytes());
        }
    }
    e.len(snapshot.pins.len());
    for pin in &snapshot.pins {
        e.u64(pin.id);
        e.handle(pin.inode);
    }
    e.len(snapshot.quotas.len());
    for quota in &snapshot.quotas {
        e.handle(quota.directory);
        e.option_u64(quota.limits.logical_bytes);
        e.option_u64(quota.limits.raw_bytes);
        e.u64(quota.usage.logical_bytes);
        e.u64(quota.usage.raw_bytes);
    }
    e.u64(snapshot.next_inode);
    e.u64(snapshot.next_generation);
    e.u64(snapshot.next_pin);
    e.u64(snapshot.next_commit_sequence);
    e.len(snapshot.response_count);
}

struct Encoder(Vec<u8>);

impl Encoder {
    fn new() -> Self {
        let mut value = Vec::from(MAGIC);
        value.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
        Self(value)
    }

    fn body() -> Self {
        Self(Vec::new())
    }

    fn u8(&mut self, value: u8) {
        self.0.push(value);
    }

    fn u32(&mut self, value: u32) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    fn len(&mut self, value: usize) {
        self.u64(u64::try_from(value).expect("model collection length fits u64"));
    }

    fn bytes(&mut self, value: &[u8]) {
        self.len(value.len());
        self.0.extend_from_slice(value);
    }

    fn identity(&mut self, value: core::Identity) {
        self.0.extend_from_slice(value.as_bytes());
    }

    fn handle(&mut self, value: namespace::InodeHandle) {
        self.u64(value.ino);
        self.u64(value.generation);
    }

    fn option_handle(&mut self, value: Option<namespace::InodeHandle>) {
        match value {
            None => self.u8(0),
            Some(value) => {
                self.u8(1);
                self.handle(value);
            }
        }
    }

    fn inode_kind(&mut self, value: namespace::InodeKind) {
        self.u8(match value {
            namespace::InodeKind::Regular => 0,
            namespace::InodeKind::Directory => 1,
            namespace::InodeKind::Symlink => 2,
        });
    }

    fn option_u32(&mut self, value: Option<u32>) {
        match value {
            None => self.u8(0),
            Some(value) => {
                self.u8(1);
                self.u32(value);
            }
        }
    }

    fn option_u64(&mut self, value: Option<u64>) {
        match value {
            None => self.u8(0),
            Some(value) => {
                self.u8(1);
                self.u64(value);
            }
        }
    }

    fn attributes(&mut self, value: &namespace::Attributes) {
        self.handle(value.handle);
        self.inode_kind(value.kind);
        self.u32(value.mode);
        self.u32(value.uid);
        self.u32(value.gid);
        self.u64(value.nlink);
        self.u64(value.logical_bytes);
        self.u64(value.raw_bytes);
        self.u64(value.attribute_generation);
        self.option_u64(value.directory_generation);
        self.u64(value.changed_at_sequence);
        self.u64(value.open_pins);
    }

    fn token(&mut self, value: session::SessionToken) {
        self.identity(value.client);
        self.u64(value.fencing_epoch);
    }

    fn scope(&mut self, value: session::CapabilityScope) {
        self.u8(match value.kind {
            session::CapabilityKind::Lookup => 0,
            session::CapabilityKind::DirEnum => 1,
            session::CapabilityKind::IAttr => 2,
            session::CapabilityKind::Data => 3,
            session::CapabilityKind::DirWrite => 4,
            session::CapabilityKind::FileWrite => 5,
        });
        self.u64(value.object);
    }

    fn credential(&mut self, value: &session::CapabilityCredential) {
        self.u64(value.id);
        self.token(value.session);
        self.u64(value.term);
        self.scope(value.scope);
        self.u64(value.expires_at);
        self.option_u64(value.write_epoch);
    }

    fn control_authority(&mut self, value: publication::ControlAuthority) {
        self.u64(value.cluster_epoch);
        self.u64(value.term);
    }

    fn write_authority(&mut self, value: publication::WriteAuthority) {
        self.u64(value.cluster_epoch);
        self.u64(value.term);
        self.u64(value.inode);
        self.u64(value.write_epoch);
    }

    fn finish(self) -> Vec<u8> {
        self.0
    }
}
