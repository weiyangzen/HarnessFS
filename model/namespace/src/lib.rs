//! Deterministic reference semantics for the HarnessFS metadata namespace.
//!
//! Mutations are staged against a clone of the complete state, which makes
//! rename, quota admission, generation changes, and retry recording atomic.

#![forbid(unsafe_code)]

pub mod ndjson;

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use harnessfs_model_core::{Identity, IdentityAllocator, IdentityError, ReplayClock, ReplayClockError};

pub const ROOT_INO: u64 = 1;
pub const ROOT_GENERATION: u64 = 1;
pub const MAX_NAME_BYTES: usize = 255;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Name(Vec<u8>);

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NameError {
    Empty,
    TooLong { length: usize, maximum: usize },
    Reserved,
    Slash,
    Nul,
}

impl fmt::Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("a dentry name must not be empty"),
            Self::TooLong { length, maximum } => {
                write!(f, "dentry name has {length} bytes; maximum is {maximum}")
            }
            Self::Reserved => f.write_str("dot and dot-dot are reserved dentry names"),
            Self::Slash => f.write_str("a dentry name must not contain slash"),
            Self::Nul => f.write_str("a dentry name must not contain NUL"),
        }
    }
}

impl std::error::Error for NameError {}

impl Name {
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, NameError> {
        let bytes = bytes.into();
        if bytes.is_empty() {
            return Err(NameError::Empty);
        }
        if bytes.len() > MAX_NAME_BYTES {
            return Err(NameError::TooLong {
                length: bytes.len(),
                maximum: MAX_NAME_BYTES,
            });
        }
        if bytes == b"." || bytes == b".." {
            return Err(NameError::Reserved);
        }
        if bytes.contains(&b'/') {
            return Err(NameError::Slash);
        }
        if bytes.contains(&0) {
            return Err(NameError::Nul);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl TryFrom<&str> for Name {
    type Error = NameError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value.as_bytes())
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct InodeHandle {
    pub ino: u64,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InodeKind {
    Regular,
    Directory,
    Symlink,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Attributes {
    pub handle: InodeHandle,
    pub kind: InodeKind,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u64,
    pub logical_bytes: u64,
    pub raw_bytes: u64,
    pub attribute_generation: u64,
    pub directory_generation: Option<u64>,
    pub changed_at_sequence: u64,
    pub open_pins: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NewInode {
    pub kind: InodeKind,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub logical_bytes: u64,
    pub raw_bytes: u64,
}

impl NewInode {
    pub const fn regular(mode: u32, uid: u32, gid: u32) -> Self {
        Self {
            kind: InodeKind::Regular,
            mode,
            uid,
            gid,
            logical_bytes: 0,
            raw_bytes: 0,
        }
    }

    pub const fn directory(mode: u32, uid: u32, gid: u32) -> Self {
        Self {
            kind: InodeKind::Directory,
            mode,
            uid,
            gid,
            logical_bytes: 0,
            raw_bytes: 0,
        }
    }

    pub const fn symlink(mode: u32, uid: u32, gid: u32, bytes: u64) -> Self {
        Self {
            kind: InodeKind::Symlink,
            mode,
            uid,
            gid,
            logical_bytes: bytes,
            raw_bytes: bytes,
        }
    }

    pub const fn with_usage(mut self, logical_bytes: u64, raw_bytes: u64) -> Self {
        self.logical_bytes = logical_bytes;
        self.raw_bytes = raw_bytes;
        self
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AttributeChange {
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub logical_bytes: Option<u64>,
    pub raw_bytes: Option<u64>,
}

impl AttributeChange {
    fn is_empty(&self) -> bool {
        self.mode.is_none()
            && self.uid.is_none()
            && self.gid.is_none()
            && self.logical_bytes.is_none()
            && self.raw_bytes.is_none()
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QuotaLimits {
    pub logical_bytes: Option<u64>,
    pub raw_bytes: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QuotaUsage {
    pub logical_bytes: u64,
    pub raw_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuotaStatus {
    pub directory: InodeHandle,
    pub limits: QuotaLimits,
    pub usage: QuotaUsage,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuotaResource {
    Logical,
    Raw,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DentryView {
    pub name: Name,
    pub handle: InodeHandle,
    pub kind: InodeKind,
    pub observed_directory_generation: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectoryCookie {
    pub directory: InodeHandle,
    pub generation: u64,
    pub after: Name,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectoryPage {
    pub directory: InodeHandle,
    pub generation: u64,
    pub entries: Vec<DentryView>,
    pub next_cookie: Option<DirectoryCookie>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenPin {
    pub id: u64,
    pub inode: InodeHandle,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RenameMode {
    Replace,
    NoReplace,
    Exchange,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum OperationKind {
    Lookup,
    Create,
    GetAttr,
    SetAttr,
    Link,
    Unlink,
    Rename,
    Open,
    Close,
    ReadDir,
    GetQuota,
    SetQuota,
}

impl OperationKind {
    pub const ALL: [Self; 12] = [
        Self::Lookup,
        Self::Create,
        Self::GetAttr,
        Self::SetAttr,
        Self::Link,
        Self::Unlink,
        Self::Rename,
        Self::Open,
        Self::Close,
        Self::ReadDir,
        Self::GetQuota,
        Self::SetQuota,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lookup => "lookup",
            Self::Create => "create",
            Self::GetAttr => "getattr",
            Self::SetAttr => "setattr",
            Self::Link => "link",
            Self::Unlink => "unlink",
            Self::Rename => "rename",
            Self::Open => "open",
            Self::Close => "close",
            Self::ReadDir => "readdir",
            Self::GetQuota => "get-quota",
            Self::SetQuota => "set-quota",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Operation {
    Lookup { parent: InodeHandle, name: Name },
    Create { parent: InodeHandle, name: Name, inode: NewInode },
    GetAttr { inode: InodeHandle },
    SetAttr {
        inode: InodeHandle,
        expected_attribute_generation: u64,
        change: AttributeChange,
    },
    Link { inode: InodeHandle, parent: InodeHandle, name: Name },
    Unlink {
        parent: InodeHandle,
        name: Name,
        expected: Option<InodeHandle>,
    },
    Rename {
        old_parent: InodeHandle,
        old_name: Name,
        new_parent: InodeHandle,
        new_name: Name,
        mode: RenameMode,
        expected_source: Option<InodeHandle>,
    },
    Open { inode: InodeHandle },
    Close { pin: OpenPin },
    ReadDir {
        directory: InodeHandle,
        cookie: Option<DirectoryCookie>,
        limit: u32,
    },
    GetQuota { directory: InodeHandle },
    SetQuota { directory: InodeHandle, limits: QuotaLimits },
}

impl Operation {
    pub const fn kind(&self) -> OperationKind {
        match self {
            Self::Lookup { .. } => OperationKind::Lookup,
            Self::Create { .. } => OperationKind::Create,
            Self::GetAttr { .. } => OperationKind::GetAttr,
            Self::SetAttr { .. } => OperationKind::SetAttr,
            Self::Link { .. } => OperationKind::Link,
            Self::Unlink { .. } => OperationKind::Unlink,
            Self::Rename { .. } => OperationKind::Rename,
            Self::Open { .. } => OperationKind::Open,
            Self::Close { .. } => OperationKind::Close,
            Self::ReadDir { .. } => OperationKind::ReadDir,
            Self::GetQuota { .. } => OperationKind::GetQuota,
            Self::SetQuota { .. } => OperationKind::SetQuota,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    pub client: Identity,
    pub sequence: u64,
    pub operation: Operation,
}

impl Request {
    pub const fn new(client: Identity, sequence: u64, operation: Operation) -> Self {
        Self { client, sequence, operation }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OperationResult {
    Dentry(DentryView),
    Created(Attributes),
    Attributes(Attributes),
    AttributesChanged(Attributes),
    Linked { inode: InodeHandle, nlink: u64 },
    Unlinked { inode: InodeHandle, reclaimed: bool },
    Renamed { inode: InodeHandle, replaced: Option<InodeHandle> },
    Opened(OpenPin),
    Closed { inode: InodeHandle, reclaimed: bool },
    Directory(DirectoryPage),
    Quota(QuotaStatus),
    QuotaChanged(QuotaStatus),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ModelError {
    Stale { handle: InodeHandle },
    NotFound { parent: InodeHandle, name: Name },
    NotDirectory { handle: InodeHandle },
    AlreadyExists { parent: InodeHandle, name: Name },
    TypeMismatch { source: InodeKind, target: InodeKind },
    DirectoryNotEmpty { handle: InodeHandle },
    DirectoryHardLink { handle: InodeHandle },
    RootMutation,
    RenameCycle { directory: InodeHandle, new_parent: InodeHandle },
    Conflict { resource: &'static str, expected: u64, actual: u64 },
    StaleCookie { expected_generation: u64, actual_generation: u64 },
    UnknownPin { pin: u64 },
    InvalidDirectoryLimit,
    EmptyAttributeChange,
    DirectorySizeChange { handle: InodeHandle },
    QuotaExceeded {
        directory: InodeHandle,
        resource: QuotaResource,
        limit: u64,
        requested: u64,
    },
    QuotaBelowUsage {
        directory: InodeHandle,
        resource: QuotaResource,
        usage: u64,
        requested_limit: u64,
    },
    CounterExhausted { counter: &'static str },
}

impl fmt::Display for ModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ModelError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Response {
    pub identity: Identity,
    pub timestamp: u64,
    pub commit_sequence: Option<u64>,
    pub status: Result<OperationResult, ModelError>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApplyOutcome {
    Applied(Response),
    Retried(Response),
}

impl ApplyOutcome {
    pub const fn is_retry(&self) -> bool {
        matches!(self, Self::Retried(_))
    }

    pub const fn response(&self) -> &Response {
        match self {
            Self::Applied(response) | Self::Retried(response) => response,
        }
    }

    pub fn into_response(self) -> Response {
        match self {
            Self::Applied(response) | Self::Retried(response) => response,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApplyError {
    InvalidClient,
    ConflictingRetry { client: Identity, sequence: u64 },
    Clock(ReplayClockError),
    Identity(IdentityError),
}

impl fmt::Display for ApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidClient => f.write_str("request client identity must not be nil"),
            Self::ConflictingRetry { client, sequence } => {
                write!(f, "request {client}/{sequence} conflicts with its cached operation")
            }
            Self::Clock(error) => write!(f, "replay clock failed: {error}"),
            Self::Identity(error) => write!(f, "response identity allocation failed: {error}"),
        }
    }
}

impl std::error::Error for ApplyError {}

impl From<ReplayClockError> for ApplyError {
    fn from(value: ReplayClockError) -> Self { Self::Clock(value) }
}

impl From<IdentityError> for ApplyError {
    fn from(value: IdentityError) -> Self { Self::Identity(value) }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NamespaceConfig {
    pub response_identity_seed: [u8; 16],
    pub clock_start: u64,
    pub clock_step: u64,
    pub root_mode: u32,
    pub root_uid: u32,
    pub root_gid: u32,
}

impl Default for NamespaceConfig {
    fn default() -> Self {
        Self {
            response_identity_seed: [0x63; 16],
            clock_start: 1_000,
            clock_step: 1,
            root_mode: 0o755,
            root_uid: 0,
            root_gid: 0,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct DentryKey {
    parent: u64,
    name: Name,
}

impl Ord for DentryKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.parent.cmp(&other.parent).then_with(|| self.name.cmp(&other.name))
    }
}

impl PartialOrd for DentryKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(other)) }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct InodeRecord {
    attributes: Attributes,
    directory_parent: Option<u64>,
    links: BTreeSet<DentryKey>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct QuotaRecord {
    limits: QuotaLimits,
    usage: QuotaUsage,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CachedResponse {
    operation: Operation,
    response: Response,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InodeSnapshot {
    pub attributes: Attributes,
    pub links: Vec<(InodeHandle, Name)>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NamespaceSnapshot {
    pub inodes: Vec<InodeSnapshot>,
    pub pins: Vec<OpenPin>,
    pub quotas: Vec<QuotaStatus>,
    pub next_inode: u64,
    pub next_generation: u64,
    pub next_pin: u64,
    pub next_commit_sequence: u64,
    pub response_count: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvariantError {
    pub what: &'static str,
}

impl fmt::Display for InvariantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.what)
    }
}

impl std::error::Error for InvariantError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NamespaceModel {
    clock: ReplayClock,
    response_identities: IdentityAllocator,
    inodes: BTreeMap<u64, InodeRecord>,
    dentries: BTreeMap<DentryKey, InodeHandle>,
    quotas: BTreeMap<u64, QuotaRecord>,
    pins: BTreeMap<u64, InodeHandle>,
    responses: BTreeMap<(Identity, u64), CachedResponse>,
    next_inode: u64,
    next_generation: u64,
    next_pin: u64,
    next_commit_sequence: u64,
}

impl NamespaceModel {
    pub fn new(config: NamespaceConfig) -> Result<Self, ReplayClockError> {
        let root = InodeHandle { ino: ROOT_INO, generation: ROOT_GENERATION };
        let attributes = Attributes {
            handle: root,
            kind: InodeKind::Directory,
            mode: config.root_mode,
            uid: config.root_uid,
            gid: config.root_gid,
            nlink: 2,
            logical_bytes: 0,
            raw_bytes: 0,
            attribute_generation: 1,
            directory_generation: Some(1),
            changed_at_sequence: 0,
            open_pins: 0,
        };
        Ok(Self {
            clock: ReplayClock::new(config.clock_start, config.clock_step)?,
            response_identities: IdentityAllocator::new(config.response_identity_seed),
            inodes: BTreeMap::from([(ROOT_INO, InodeRecord {
                attributes,
                directory_parent: None,
                links: BTreeSet::new(),
            })]),
            dentries: BTreeMap::new(),
            quotas: BTreeMap::from([(ROOT_INO, QuotaRecord {
                limits: QuotaLimits::default(),
                usage: QuotaUsage::default(),
            })]),
            pins: BTreeMap::new(),
            responses: BTreeMap::new(),
            next_inode: ROOT_INO + 1,
            next_generation: ROOT_GENERATION + 1,
            next_pin: 1,
            next_commit_sequence: 1,
        })
    }

    pub const fn root(&self) -> InodeHandle {
        InodeHandle { ino: ROOT_INO, generation: ROOT_GENERATION }
    }

    pub fn response_count(&self) -> usize { self.responses.len() }

    pub fn inode_count(&self) -> usize { self.inodes.len() }

    pub fn contains_inode(&self, handle: InodeHandle) -> bool {
        self.inodes.get(&handle.ino).is_some_and(|record| record.attributes.handle == handle)
    }

    pub fn snapshot(&self) -> NamespaceSnapshot {
        let inodes = self.inodes.values().map(|record| InodeSnapshot {
            attributes: record.attributes.clone(),
            links: record.links.iter().map(|key| {
                let parent = self.inodes.get(&key.parent).expect("dentry parent invariant");
                (parent.attributes.handle, key.name.clone())
            }).collect(),
        }).collect();
        let pins = self.pins.iter().map(|(id, inode)| OpenPin { id: *id, inode: *inode }).collect();
        let quotas = self.quotas.iter().map(|(ino, record)| QuotaStatus {
            directory: self.inodes.get(ino).expect("quota directory invariant").attributes.handle,
            limits: record.limits,
            usage: record.usage,
        }).collect();
        NamespaceSnapshot {
            inodes,
            pins,
            quotas,
            next_inode: self.next_inode,
            next_generation: self.next_generation,
            next_pin: self.next_pin,
            next_commit_sequence: self.next_commit_sequence,
            response_count: self.responses.len(),
        }
    }

    pub fn validate(&self) -> Result<(), InvariantError> {
        let root = self.inodes.get(&ROOT_INO).ok_or(InvariantError {
            what: "root inode is missing",
        })?;
        if root.attributes.handle
            != (InodeHandle {
                ino: ROOT_INO,
                generation: ROOT_GENERATION,
            })
            || root.attributes.kind != InodeKind::Directory
            || root.directory_parent.is_some()
        {
            return Err(InvariantError {
                what: "root inode identity or type is invalid",
            });
        }

        for (key, child) in &self.dentries {
            let parent = self.inodes.get(&key.parent).ok_or(InvariantError {
                what: "dentry parent is missing",
            })?;
            if parent.attributes.kind != InodeKind::Directory {
                return Err(InvariantError {
                    what: "dentry parent is not a directory",
                });
            }
            let record = self.inodes.get(&child.ino).ok_or(InvariantError {
                what: "dentry child is missing",
            })?;
            if record.attributes.handle != *child || !record.links.contains(key) {
                return Err(InvariantError {
                    what: "dentry and inode links disagree",
                });
            }
        }

        let mut expected_pin_counts = BTreeMap::<u64, u64>::new();
        for inode in self.pins.values() {
            let record = self.inodes.get(&inode.ino).ok_or(InvariantError {
                what: "open pin inode is missing",
            })?;
            if record.attributes.handle != *inode {
                return Err(InvariantError {
                    what: "open pin generation is stale",
                });
            }
            *expected_pin_counts.entry(inode.ino).or_default() += 1;
        }

        for (ino, record) in &self.inodes {
            for key in &record.links {
                if self.dentries.get(key) != Some(&record.attributes.handle) {
                    return Err(InvariantError {
                        what: "inode link and dentry disagree",
                    });
                }
            }
            if record.attributes.open_pins != expected_pin_counts.get(ino).copied().unwrap_or(0) {
                return Err(InvariantError {
                    what: "inode pin count disagrees with pin table",
                });
            }
            if record.attributes.kind == InodeKind::Directory {
                if record.attributes.directory_generation.is_none()
                    || !self.quotas.contains_key(ino)
                {
                    return Err(InvariantError {
                        what: "directory generation or quota is missing",
                    });
                }
                if *ino != ROOT_INO && record.attributes.nlink != 0 {
                    if record.links.len() != 1
                        || record.directory_parent != record.links.iter().next().map(|key| key.parent)
                    {
                        return Err(InvariantError {
                            what: "directory has invalid parent links",
                        });
                    }
                }
                if record.attributes.nlink != 0 {
                    let children = self
                        .dentries
                        .iter()
                        .filter(|(key, child)| {
                            key.parent == *ino
                                && self.inodes[&child.ino].attributes.kind
                                    == InodeKind::Directory
                        })
                        .count() as u64;
                    if record.attributes.nlink != 2 + children {
                        return Err(InvariantError {
                            what: "directory link count is invalid",
                        });
                    }
                } else if !record.links.is_empty() || record.attributes.open_pins == 0 {
                    return Err(InvariantError {
                        what: "unlinked directory is not retained by a pin",
                    });
                }
            } else {
                if record.attributes.directory_generation.is_some()
                    || self.quotas.contains_key(ino)
                    || record.attributes.nlink != record.links.len() as u64
                {
                    return Err(InvariantError {
                        what: "non-directory generation, quota, or link count is invalid",
                    });
                }
                if record.attributes.nlink == 0 && record.attributes.open_pins == 0 {
                    return Err(InvariantError {
                        what: "unlinked unpinned inode was not reclaimed",
                    });
                }
            }
        }

        for (directory, quota) in &self.quotas {
            let record = self.inodes.get(directory).ok_or(InvariantError {
                what: "quota directory is missing",
            })?;
            if record.attributes.kind != InodeKind::Directory {
                return Err(InvariantError {
                    what: "quota is attached to a non-directory",
                });
            }
            let mut expected = QuotaUsage::default();
            for (key, child) in &self.dentries {
                if key.parent == *directory {
                    let attributes = &self.inodes[&child.ino].attributes;
                    expected.logical_bytes = expected
                        .logical_bytes
                        .checked_add(attributes.logical_bytes)
                        .ok_or(InvariantError {
                            what: "logical quota invariant overflow",
                        })?;
                    expected.raw_bytes = expected
                        .raw_bytes
                        .checked_add(attributes.raw_bytes)
                        .ok_or(InvariantError {
                            what: "raw quota invariant overflow",
                        })?;
                }
            }
            if expected != quota.usage {
                return Err(InvariantError {
                    what: "quota usage disagrees with dentries",
                });
            }
        }
        Ok(())
    }

    pub fn apply(&mut self, request: &Request) -> Result<ApplyOutcome, ApplyError> {
        if request.client == Identity::NIL {
            return Err(ApplyError::InvalidClient);
        }
        let key = (request.client, request.sequence);
        if let Some(cached) = self.responses.get(&key) {
            if cached.operation == request.operation {
                return Ok(ApplyOutcome::Retried(cached.response.clone()));
            }
            return Err(ApplyError::ConflictingRetry {
                client: request.client,
                sequence: request.sequence,
            });
        }

        // Response time/identity are consumed for cacheable model rejections,
        // while namespace mutations are committed only from execution_state.
        let mut response_state = self.clone();
        let timestamp = response_state.clock.issue()?;
        let identity = response_state.response_identities.allocate()?;
        let mut execution_state = response_state.clone();
        let execution = execution_state.execute(&request.operation);
        let (commit_sequence, status) = match execution {
            Ok((result, sequence)) => {
                response_state = execution_state;
                (sequence, Ok(result))
            }
            Err(error) => (None, Err(error)),
        };
        let response = Response { identity, timestamp, commit_sequence, status };
        response_state.responses.insert(key, CachedResponse {
            operation: request.operation.clone(),
            response: response.clone(),
        });
        *self = response_state;
        Ok(ApplyOutcome::Applied(response))
    }

    fn execute(&mut self, operation: &Operation) -> Result<(OperationResult, Option<u64>), ModelError> {
        match operation {
            Operation::Lookup { parent, name } => self.lookup(*parent, name).map(|v| (v, None)),
            Operation::Create { parent, name, inode } => self.create(*parent, name, inode),
            Operation::GetAttr { inode } => self.getattr(*inode).map(|v| (v, None)),
            Operation::SetAttr { inode, expected_attribute_generation, change } => {
                self.setattr(*inode, *expected_attribute_generation, change)
            }
            Operation::Link { inode, parent, name } => self.link(*inode, *parent, name),
            Operation::Unlink { parent, name, expected } => self.unlink(*parent, name, *expected),
            Operation::Rename { old_parent, old_name, new_parent, new_name, mode, expected_source } => {
                self.rename(*old_parent, old_name, *new_parent, new_name, *mode, *expected_source)
            }
            Operation::Open { inode } => self.open(*inode),
            Operation::Close { pin } => self.close(*pin),
            Operation::ReadDir { directory, cookie, limit } => {
                self.readdir(*directory, cookie.as_ref(), *limit).map(|v| (v, None))
            }
            Operation::GetQuota { directory } => self.get_quota(*directory).map(|v| (v, None)),
            Operation::SetQuota { directory, limits } => self.set_quota(*directory, *limits),
        }
    }

    fn inode(&self, handle: InodeHandle) -> Result<&InodeRecord, ModelError> {
        match self.inodes.get(&handle.ino) {
            Some(record) if record.attributes.handle == handle => Ok(record),
            _ => Err(ModelError::Stale { handle }),
        }
    }

    fn directory(&self, handle: InodeHandle) -> Result<&InodeRecord, ModelError> {
        let record = self.inode(handle)?;
        if record.attributes.kind != InodeKind::Directory {
            return Err(ModelError::NotDirectory { handle });
        }
        Ok(record)
    }

    fn key(parent: InodeHandle, name: &Name) -> DentryKey {
        DentryKey { parent: parent.ino, name: name.clone() }
    }

    fn issue_commit(&mut self) -> Result<u64, ModelError> {
        let sequence = self.next_commit_sequence;
        self.next_commit_sequence = sequence.checked_add(1)
            .ok_or(ModelError::CounterExhausted { counter: "commit sequence" })?;
        Ok(sequence)
    }

    fn allocate_inode(&mut self) -> Result<InodeHandle, ModelError> {
        let handle = InodeHandle { ino: self.next_inode, generation: self.next_generation };
        self.next_inode = self.next_inode.checked_add(1)
            .ok_or(ModelError::CounterExhausted { counter: "inode number" })?;
        self.next_generation = self.next_generation.checked_add(1)
            .ok_or(ModelError::CounterExhausted { counter: "inode generation" })?;
        Ok(handle)
    }

    fn bump(value: &mut u64, counter: &'static str) -> Result<(), ModelError> {
        *value = value.checked_add(1).ok_or(ModelError::CounterExhausted { counter })?;
        Ok(())
    }

    fn touch_inode(&mut self, ino: u64, sequence: u64) -> Result<(), ModelError> {
        let record = self.inodes.get_mut(&ino).expect("live inode invariant");
        Self::bump(&mut record.attributes.attribute_generation, "attribute generation")?;
        record.attributes.changed_at_sequence = sequence;
        Ok(())
    }

    fn touch_directory(&mut self, ino: u64, nlink_delta: i8, sequence: u64) -> Result<(), ModelError> {
        let record = self.inodes.get_mut(&ino).expect("live directory invariant");
        let generation = record.attributes.directory_generation.as_mut()
            .expect("directory generation invariant");
        Self::bump(generation, "directory generation")?;
        Self::bump(&mut record.attributes.attribute_generation, "attribute generation")?;
        record.attributes.nlink = if nlink_delta >= 0 {
            record.attributes.nlink.checked_add(nlink_delta as u64)
        } else {
            record.attributes.nlink.checked_sub((-nlink_delta) as u64)
        }.ok_or(ModelError::CounterExhausted { counter: "directory link count" })?;
        record.attributes.changed_at_sequence = sequence;
        Ok(())
    }

    fn check_quota_value(
        directory: InodeHandle,
        resource: QuotaResource,
        limit: Option<u64>,
        requested: u64,
    ) -> Result<(), ModelError> {
        if let Some(limit) = limit {
            if requested > limit {
                return Err(ModelError::QuotaExceeded { directory, resource, limit, requested });
            }
        }
        Ok(())
    }

    fn add_charge(&mut self, parent: InodeHandle, logical: u64, raw: u64) -> Result<(), ModelError> {
        let quota = self.quotas.get(&parent.ino).expect("directory quota invariant");
        let requested_logical = quota.usage.logical_bytes.checked_add(logical)
            .ok_or(ModelError::CounterExhausted { counter: "logical quota usage" })?;
        let requested_raw = quota.usage.raw_bytes.checked_add(raw)
            .ok_or(ModelError::CounterExhausted { counter: "raw quota usage" })?;
        Self::check_quota_value(parent, QuotaResource::Logical, quota.limits.logical_bytes, requested_logical)?;
        Self::check_quota_value(parent, QuotaResource::Raw, quota.limits.raw_bytes, requested_raw)?;
        let quota = self.quotas.get_mut(&parent.ino).expect("directory quota invariant");
        quota.usage.logical_bytes = requested_logical;
        quota.usage.raw_bytes = requested_raw;
        Ok(())
    }

    fn release_charge(&mut self, parent: u64, logical: u64, raw: u64) {
        let quota = self.quotas.get_mut(&parent).expect("directory quota invariant");
        quota.usage.logical_bytes = quota.usage.logical_bytes.checked_sub(logical)
            .expect("logical quota accounting invariant");
        quota.usage.raw_bytes = quota.usage.raw_bytes.checked_sub(raw)
            .expect("raw quota accounting invariant");
    }

    fn dentry_view(&self, parent: InodeHandle, name: &Name, child: InodeHandle) -> DentryView {
        let directory_generation = self.inodes[&parent.ino].attributes.directory_generation
            .expect("directory generation invariant");
        DentryView {
            name: name.clone(),
            handle: child,
            kind: self.inodes[&child.ino].attributes.kind,
            observed_directory_generation: directory_generation,
        }
    }

    fn lookup(&self, parent: InodeHandle, name: &Name) -> Result<OperationResult, ModelError> {
        self.directory(parent)?;
        let key = Self::key(parent, name);
        let child = self.dentries.get(&key).copied()
            .ok_or_else(|| ModelError::NotFound { parent, name: name.clone() })?;
        Ok(OperationResult::Dentry(self.dentry_view(parent, name, child)))
    }

    fn getattr(&self, inode: InodeHandle) -> Result<OperationResult, ModelError> {
        Ok(OperationResult::Attributes(self.inode(inode)?.attributes.clone()))
    }

    fn create(
        &mut self,
        parent: InodeHandle,
        name: &Name,
        inode: &NewInode,
    ) -> Result<(OperationResult, Option<u64>), ModelError> {
        self.directory(parent)?;
        let key = Self::key(parent, name);
        if self.dentries.contains_key(&key) {
            return Err(ModelError::AlreadyExists { parent, name: name.clone() });
        }
        if inode.kind == InodeKind::Directory && (inode.logical_bytes != 0 || inode.raw_bytes != 0) {
            return Err(ModelError::DirectorySizeChange { handle: parent });
        }
        self.add_charge(parent, inode.logical_bytes, inode.raw_bytes)?;
        let handle = self.allocate_inode()?;
        let sequence = self.issue_commit()?;
        let attributes = Attributes {
            handle,
            kind: inode.kind,
            mode: inode.mode,
            uid: inode.uid,
            gid: inode.gid,
            nlink: if inode.kind == InodeKind::Directory { 2 } else { 1 },
            logical_bytes: inode.logical_bytes,
            raw_bytes: inode.raw_bytes,
            attribute_generation: 1,
            directory_generation: (inode.kind == InodeKind::Directory).then_some(1),
            changed_at_sequence: sequence,
            open_pins: 0,
        };
        self.inodes.insert(handle.ino, InodeRecord {
            attributes: attributes.clone(),
            directory_parent: (inode.kind == InodeKind::Directory).then_some(parent.ino),
            links: BTreeSet::from([key.clone()]),
        });
        self.dentries.insert(key, handle);
        if inode.kind == InodeKind::Directory {
            self.quotas.insert(handle.ino, QuotaRecord {
                limits: QuotaLimits::default(),
                usage: QuotaUsage::default(),
            });
        }
        self.touch_directory(parent.ino, if inode.kind == InodeKind::Directory { 1 } else { 0 }, sequence)?;
        Ok((OperationResult::Created(attributes), Some(sequence)))
    }

    fn validate_attribute_quota(
        &self,
        record: &InodeRecord,
        new_logical: u64,
        new_raw: u64,
    ) -> Result<BTreeMap<u64, QuotaUsage>, ModelError> {
        let mut link_counts = BTreeMap::<u64, u64>::new();
        for key in &record.links {
            let count = link_counts.entry(key.parent).or_default();
            *count = count.checked_add(1)
                .ok_or(ModelError::CounterExhausted { counter: "quota link count" })?;
        }
        let mut replacements = BTreeMap::new();
        for (parent_ino, count) in link_counts {
            let quota = &self.quotas[&parent_ino];
            let old_logical = record.attributes.logical_bytes.checked_mul(count)
                .ok_or(ModelError::CounterExhausted { counter: "logical quota usage" })?;
            let old_raw = record.attributes.raw_bytes.checked_mul(count)
                .ok_or(ModelError::CounterExhausted { counter: "raw quota usage" })?;
            let new_logical = new_logical.checked_mul(count)
                .ok_or(ModelError::CounterExhausted { counter: "logical quota usage" })?;
            let new_raw = new_raw.checked_mul(count)
                .ok_or(ModelError::CounterExhausted { counter: "raw quota usage" })?;
            let requested_logical = quota.usage.logical_bytes.checked_sub(old_logical)
                .and_then(|base| base.checked_add(new_logical))
                .ok_or(ModelError::CounterExhausted { counter: "logical quota usage" })?;
            let requested_raw = quota.usage.raw_bytes.checked_sub(old_raw)
                .and_then(|base| base.checked_add(new_raw))
                .ok_or(ModelError::CounterExhausted { counter: "raw quota usage" })?;
            let directory = self.inodes[&parent_ino].attributes.handle;
            Self::check_quota_value(directory, QuotaResource::Logical, quota.limits.logical_bytes, requested_logical)?;
            Self::check_quota_value(directory, QuotaResource::Raw, quota.limits.raw_bytes, requested_raw)?;
            replacements.insert(parent_ino, QuotaUsage {
                logical_bytes: requested_logical,
                raw_bytes: requested_raw,
            });
        }
        Ok(replacements)
    }

    fn setattr(
        &mut self,
        inode: InodeHandle,
        expected_generation: u64,
        change: &AttributeChange,
    ) -> Result<(OperationResult, Option<u64>), ModelError> {
        let record = self.inode(inode)?;
        if record.attributes.attribute_generation != expected_generation {
            return Err(ModelError::Conflict {
                resource: "attribute generation",
                expected: expected_generation,
                actual: record.attributes.attribute_generation,
            });
        }
        if change.is_empty() {
            return Err(ModelError::EmptyAttributeChange);
        }
        if record.attributes.kind == InodeKind::Directory
            && (change.logical_bytes.is_some() || change.raw_bytes.is_some())
        {
            return Err(ModelError::DirectorySizeChange { handle: inode });
        }
        let new_logical = change.logical_bytes.unwrap_or(record.attributes.logical_bytes);
        let new_raw = change.raw_bytes.unwrap_or(record.attributes.raw_bytes);
        let quota_replacements = self.validate_attribute_quota(record, new_logical, new_raw)?;
        let sequence = self.issue_commit()?;
        for (parent, usage) in quota_replacements {
            self.quotas.get_mut(&parent).expect("directory quota invariant").usage = usage;
        }
        let record = self.inodes.get_mut(&inode.ino).expect("live inode invariant");
        if let Some(mode) = change.mode { record.attributes.mode = mode; }
        if let Some(uid) = change.uid { record.attributes.uid = uid; }
        if let Some(gid) = change.gid { record.attributes.gid = gid; }
        record.attributes.logical_bytes = new_logical;
        record.attributes.raw_bytes = new_raw;
        Self::bump(&mut record.attributes.attribute_generation, "attribute generation")?;
        record.attributes.changed_at_sequence = sequence;
        Ok((OperationResult::AttributesChanged(record.attributes.clone()), Some(sequence)))
    }

    fn link(
        &mut self,
        inode: InodeHandle,
        parent: InodeHandle,
        name: &Name,
    ) -> Result<(OperationResult, Option<u64>), ModelError> {
        let child = self.inode(inode)?;
        if child.attributes.kind == InodeKind::Directory {
            return Err(ModelError::DirectoryHardLink { handle: inode });
        }
        let logical = child.attributes.logical_bytes;
        let raw = child.attributes.raw_bytes;
        self.directory(parent)?;
        let key = Self::key(parent, name);
        if self.dentries.contains_key(&key) {
            return Err(ModelError::AlreadyExists { parent, name: name.clone() });
        }
        self.add_charge(parent, logical, raw)?;
        let sequence = self.issue_commit()?;
        self.dentries.insert(key.clone(), inode);
        let child = self.inodes.get_mut(&inode.ino).expect("live inode invariant");
        child.links.insert(key);
        child.attributes.nlink = child.attributes.nlink.checked_add(1)
            .ok_or(ModelError::CounterExhausted { counter: "inode link count" })?;
        Self::bump(&mut child.attributes.attribute_generation, "attribute generation")?;
        child.attributes.changed_at_sequence = sequence;
        let nlink = child.attributes.nlink;
        self.touch_directory(parent.ino, 0, sequence)?;
        Ok((OperationResult::Linked { inode, nlink }, Some(sequence)))
    }

    fn unlink(
        &mut self,
        parent: InodeHandle,
        name: &Name,
        expected: Option<InodeHandle>,
    ) -> Result<(OperationResult, Option<u64>), ModelError> {
        self.directory(parent)?;
        let key = Self::key(parent, name);
        let child = self.dentries.get(&key).copied()
            .ok_or_else(|| ModelError::NotFound { parent, name: name.clone() })?;
        if let Some(expected) = expected {
            if expected != child {
                let (resource, expected, actual) = if expected.ino != child.ino {
                    ("dentry inode", expected.ino, child.ino)
                } else {
                    ("dentry inode generation", expected.generation, child.generation)
                };
                return Err(ModelError::Conflict { resource, expected, actual });
            }
        }
        let child_record = self.inode(child)?;
        if child_record.attributes.kind == InodeKind::Directory
            && self.dentries.keys().any(|candidate| candidate.parent == child.ino)
        {
            return Err(ModelError::DirectoryNotEmpty { handle: child });
        }
        let kind = child_record.attributes.kind;
        let logical = child_record.attributes.logical_bytes;
        let raw = child_record.attributes.raw_bytes;
        let sequence = self.issue_commit()?;
        self.dentries.remove(&key);
        self.release_charge(parent.ino, logical, raw);
        let child_record = self.inodes.get_mut(&child.ino).expect("live inode invariant");
        child_record.links.remove(&key);
        child_record.attributes.nlink = if kind == InodeKind::Directory {
            0
        } else {
            child_record.attributes.nlink.checked_sub(1)
                .expect("inode link count invariant")
        };
        Self::bump(&mut child_record.attributes.attribute_generation, "attribute generation")?;
        child_record.attributes.changed_at_sequence = sequence;
        self.touch_directory(parent.ino, if kind == InodeKind::Directory { -1 } else { 0 }, sequence)?;
        let reclaimed = self.reclaim_if_unlinked(child.ino);
        Ok((OperationResult::Unlinked { inode: child, reclaimed }, Some(sequence)))
    }

    fn is_descendant_or_self(&self, mut candidate: u64, ancestor: u64) -> bool {
        for _ in 0..=self.inodes.len() {
            if candidate == ancestor {
                return true;
            }
            let Some(parent) = self.inodes.get(&candidate).and_then(|record| record.directory_parent) else {
                return false;
            };
            candidate = parent;
        }
        // A pre-existing parent cycle is an invariant violation; reject any
        // operation that encounters one rather than extending it.
        true
    }

    fn rename(
        &mut self,
        old_parent: InodeHandle,
        old_name: &Name,
        new_parent: InodeHandle,
        new_name: &Name,
        mode: RenameMode,
        expected_source: Option<InodeHandle>,
    ) -> Result<(OperationResult, Option<u64>), ModelError> {
        self.directory(old_parent)?;
        self.directory(new_parent)?;
        let old_key = Self::key(old_parent, old_name);
        let new_key = Self::key(new_parent, new_name);
        let source = self.dentries.get(&old_key).copied()
            .ok_or_else(|| ModelError::NotFound { parent: old_parent, name: old_name.clone() })?;
        if let Some(expected) = expected_source {
            if expected != source {
                let (resource, expected, actual) = if expected.ino != source.ino {
                    ("rename source inode", expected.ino, source.ino)
                } else {
                    ("rename source generation", expected.generation, source.generation)
                };
                return Err(ModelError::Conflict { resource, expected, actual });
            }
        }
        let target = self.dentries.get(&new_key).copied();
        if mode == RenameMode::NoReplace && target.is_some() {
            return Err(ModelError::AlreadyExists { parent: new_parent, name: new_name.clone() });
        }
        if mode == RenameMode::Exchange && target.is_none() {
            return Err(ModelError::NotFound { parent: new_parent, name: new_name.clone() });
        }

        // POSIX treats renaming a path to itself, or one hard link over another
        // link to the same inode, as a successful namespace no-op.
        if old_key == new_key || target == Some(source) {
            let sequence = self.issue_commit()?;
            return Ok((OperationResult::Renamed { inode: source, replaced: None }, Some(sequence)));
        }

        let source_record = self.inode(source)?;
        let source_kind = source_record.attributes.kind;
        let source_logical = source_record.attributes.logical_bytes;
        let source_raw = source_record.attributes.raw_bytes;
        if source_kind == InodeKind::Directory
            && self.is_descendant_or_self(new_parent.ino, source.ino)
        {
            return Err(ModelError::RenameCycle { directory: source, new_parent });
        }

        let target_properties = target.map(|handle| {
            let record = self.inode(handle).expect("live dentry invariant");
            (handle, record.attributes.kind, record.attributes.logical_bytes, record.attributes.raw_bytes)
        });
        if let Some((target_handle, target_kind, _, _)) = target_properties {
            if mode == RenameMode::Replace {
                if (source_kind == InodeKind::Directory) != (target_kind == InodeKind::Directory) {
                    return Err(ModelError::TypeMismatch { source: source_kind, target: target_kind });
                }
                if target_kind == InodeKind::Directory
                    && self.dentries.keys().any(|key| key.parent == target_handle.ino)
                {
                    return Err(ModelError::DirectoryNotEmpty { handle: target_handle });
                }
            }
            if mode == RenameMode::Exchange
                && target_kind == InodeKind::Directory
                && self.is_descendant_or_self(old_parent.ino, target_handle.ino)
            {
                return Err(ModelError::RenameCycle { directory: target_handle, new_parent: old_parent });
            }
        }

        // Transfer all direct-dentry quota charges before changing namespace
        // state. The outer staging transaction discards these writes on error.
        self.release_charge(old_parent.ino, source_logical, source_raw);
        if let Some((_, _, target_logical, target_raw)) = target_properties {
            self.release_charge(new_parent.ino, target_logical, target_raw);
            if mode == RenameMode::Exchange {
                self.add_charge(old_parent, target_logical, target_raw)?;
            }
        }
        self.add_charge(new_parent, source_logical, source_raw)?;

        let sequence = self.issue_commit()?;
        self.dentries.remove(&old_key);
        self.dentries.remove(&new_key);

        let mut parent_deltas = BTreeMap::<u64, i8>::new();
        parent_deltas.insert(old_parent.ino, 0);
        parent_deltas.insert(new_parent.ino, 0);
        if source_kind == InodeKind::Directory && old_parent.ino != new_parent.ino {
            *parent_deltas.get_mut(&old_parent.ino).expect("parent delta invariant") -= 1;
            *parent_deltas.get_mut(&new_parent.ino).expect("parent delta invariant") += 1;
        }

        {
            let source_record = self.inodes.get_mut(&source.ino).expect("live inode invariant");
            source_record.links.remove(&old_key);
            source_record.links.insert(new_key.clone());
            if source_kind == InodeKind::Directory {
                source_record.directory_parent = Some(new_parent.ino);
            }
        }
        self.dentries.insert(new_key.clone(), source);

        let mut replaced = None;
        let mut reclaimed_target = None;
        if let Some((target_handle, target_kind, _, _)) = target_properties {
            if mode == RenameMode::Exchange {
                let target_record = self.inodes.get_mut(&target_handle.ino)
                    .expect("live inode invariant");
                target_record.links.remove(&new_key);
                target_record.links.insert(old_key.clone());
                if target_kind == InodeKind::Directory {
                    target_record.directory_parent = Some(old_parent.ino);
                    if old_parent.ino != new_parent.ino {
                        *parent_deltas.get_mut(&new_parent.ino).expect("parent delta invariant") -= 1;
                        *parent_deltas.get_mut(&old_parent.ino).expect("parent delta invariant") += 1;
                    }
                }
                self.dentries.insert(old_key.clone(), target_handle);
                self.touch_inode(target_handle.ino, sequence)?;
                replaced = Some(target_handle);
            } else {
                let target_record = self.inodes.get_mut(&target_handle.ino)
                    .expect("live inode invariant");
                target_record.links.remove(&new_key);
                target_record.attributes.nlink = if target_kind == InodeKind::Directory {
                    0
                } else {
                    target_record.attributes.nlink.checked_sub(1)
                        .expect("inode link count invariant")
                };
                Self::bump(&mut target_record.attributes.attribute_generation, "attribute generation")?;
                target_record.attributes.changed_at_sequence = sequence;
                if target_kind == InodeKind::Directory {
                    *parent_deltas.get_mut(&new_parent.ino).expect("parent delta invariant") -= 1;
                }
                replaced = Some(target_handle);
                reclaimed_target = Some(target_handle.ino);
            }
        }
        self.touch_inode(source.ino, sequence)?;
        for (parent, delta) in parent_deltas {
            self.touch_directory(parent, delta, sequence)?;
        }
        if let Some(target_ino) = reclaimed_target {
            self.reclaim_if_unlinked(target_ino);
        }
        Ok((OperationResult::Renamed { inode: source, replaced }, Some(sequence)))
    }

    fn open(&mut self, inode: InodeHandle) -> Result<(OperationResult, Option<u64>), ModelError> {
        self.inode(inode)?;
        let pin_id = self.next_pin;
        self.next_pin = pin_id.checked_add(1)
            .ok_or(ModelError::CounterExhausted { counter: "open pin" })?;
        let sequence = self.issue_commit()?;
        let pin = OpenPin { id: pin_id, inode };
        self.pins.insert(pin_id, inode);
        let record = self.inodes.get_mut(&inode.ino).expect("live inode invariant");
        record.attributes.open_pins = record.attributes.open_pins.checked_add(1)
            .ok_or(ModelError::CounterExhausted { counter: "inode open pins" })?;
        Ok((OperationResult::Opened(pin), Some(sequence)))
    }

    fn close(&mut self, pin: OpenPin) -> Result<(OperationResult, Option<u64>), ModelError> {
        let Some(inode) = self.pins.get(&pin.id).copied() else {
            return Err(ModelError::UnknownPin { pin: pin.id });
        };
        if inode != pin.inode {
            let (resource, expected, actual) = if inode.ino != pin.inode.ino {
                ("open pin inode", pin.inode.ino, inode.ino)
            } else {
                ("open pin generation", pin.inode.generation, inode.generation)
            };
            return Err(ModelError::Conflict { resource, expected, actual });
        }
        let sequence = self.issue_commit()?;
        self.pins.remove(&pin.id);
        let record = self.inodes.get_mut(&inode.ino).expect("pinned inode invariant");
        record.attributes.open_pins = record.attributes.open_pins.checked_sub(1)
            .expect("open pin count invariant");
        let reclaimed = self.reclaim_if_unlinked(inode.ino);
        Ok((OperationResult::Closed { inode, reclaimed }, Some(sequence)))
    }

    fn readdir(
        &self,
        directory: InodeHandle,
        cookie: Option<&DirectoryCookie>,
        limit: u32,
    ) -> Result<OperationResult, ModelError> {
        let record = self.directory(directory)?;
        if limit == 0 {
            return Err(ModelError::InvalidDirectoryLimit);
        }
        let generation = record.attributes.directory_generation
            .expect("directory generation invariant");
        let after = if let Some(cookie) = cookie {
            if cookie.directory != directory {
                return Err(ModelError::Stale { handle: cookie.directory });
            }
            if cookie.generation != generation {
                return Err(ModelError::StaleCookie {
                    expected_generation: cookie.generation,
                    actual_generation: generation,
                });
            }
            Some(&cookie.after)
        } else {
            None
        };
        let mut matching = self.dentries.iter().filter(|(key, _)| {
            key.parent == directory.ino && after.map_or(true, |name| key.name > *name)
        });
        let mut entries = Vec::new();
        for _ in 0..limit {
            let Some((key, child)) = matching.next() else { break };
            entries.push(self.dentry_view(directory, &key.name, *child));
        }
        let has_more = matching.next().is_some();
        let next_cookie = if has_more {
            entries.last().map(|entry| DirectoryCookie {
                directory,
                generation,
                after: entry.name.clone(),
            })
        } else {
            None
        };
        Ok(OperationResult::Directory(DirectoryPage {
            directory,
            generation,
            entries,
            next_cookie,
        }))
    }

    fn quota_status(&self, directory: InodeHandle) -> QuotaStatus {
        let quota = &self.quotas[&directory.ino];
        QuotaStatus { directory, limits: quota.limits, usage: quota.usage }
    }

    fn get_quota(&self, directory: InodeHandle) -> Result<OperationResult, ModelError> {
        self.directory(directory)?;
        Ok(OperationResult::Quota(self.quota_status(directory)))
    }

    fn set_quota(
        &mut self,
        directory: InodeHandle,
        limits: QuotaLimits,
    ) -> Result<(OperationResult, Option<u64>), ModelError> {
        self.directory(directory)?;
        let quota = &self.quotas[&directory.ino];
        for (resource, limit, usage) in [
            (QuotaResource::Logical, limits.logical_bytes, quota.usage.logical_bytes),
            (QuotaResource::Raw, limits.raw_bytes, quota.usage.raw_bytes),
        ] {
            if let Some(requested_limit) = limit {
                if requested_limit < usage {
                    return Err(ModelError::QuotaBelowUsage {
                        directory,
                        resource,
                        usage,
                        requested_limit,
                    });
                }
            }
        }
        let sequence = self.issue_commit()?;
        self.quotas.get_mut(&directory.ino).expect("directory quota invariant").limits = limits;
        Ok((OperationResult::QuotaChanged(self.quota_status(directory)), Some(sequence)))
    }

    fn reclaim_if_unlinked(&mut self, ino: u64) -> bool {
        let reclaim = self.inodes.get(&ino).is_some_and(|record| {
            record.attributes.nlink == 0 && record.attributes.open_pins == 0
        });
        if reclaim {
            let record = self.inodes.remove(&ino).expect("reclaim inode invariant");
            debug_assert!(record.links.is_empty());
            self.quotas.remove(&ino);
        }
        reclaim
    }
}

impl Default for NamespaceModel {
    fn default() -> Self {
        Self::new(NamespaceConfig::default()).expect("default namespace clock is valid")
    }
}

pub fn replay(
    config: NamespaceConfig,
    requests: &[Request],
) -> Result<(NamespaceModel, Vec<ApplyOutcome>), ApplyError> {
    let mut model = NamespaceModel::new(config).map_err(ApplyError::Clock)?;
    let mut outcomes = Vec::with_capacity(requests.len());
    for request in requests {
        outcomes.push(model.apply(request)?);
    }
    Ok((model, outcomes))
}
