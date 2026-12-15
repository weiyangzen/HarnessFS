//! Atomic publication, pin retention, and proof-gated cleanup model.

#![forbid(unsafe_code)]

pub mod ndjson;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const FORMAT_VERSION: u16 = 1;
const MAGIC: [u8; 4] = *b"HFSP";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicationConfig {
    pub cluster_epoch: u64,
    pub term: u64,
    /// Number of committed namespace sequences between tombstone and intent.
    pub cleanup_grace_sequences: u64,
}

impl Default for PublicationConfig {
    fn default() -> Self {
        Self {
            cluster_epoch: 1,
            term: 1,
            cleanup_grace_sequences: 1,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ControlAuthority {
    pub cluster_epoch: u64,
    pub term: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WriteAuthority {
    pub cluster_epoch: u64,
    pub term: u64,
    pub inode: u64,
    pub write_epoch: u64,
}

impl WriteAuthority {
    pub const fn control(self) -> ControlAuthority {
        ControlAuthority {
            cluster_epoch: self.cluster_epoch,
            term: self.term,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StagedGeneration {
    pub id: u64,
    pub inode: u64,
    pub manifest: Vec<u8>,
    pub required_domains: BTreeSet<u64>,
    pub durable_receipts: BTreeSet<u64>,
}

impl StagedGeneration {
    pub fn is_fully_protected(&self) -> bool {
        self.required_domains == self.durable_receipts
    }

    pub fn missing_domains(&self) -> Vec<u64> {
        self.required_domains
            .difference(&self.durable_receipts)
            .copied()
            .collect()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileGeneration {
    pub inode: u64,
    pub data_generation: u64,
    pub manifest: Vec<u8>,
    pub published_at_sequence: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SnapshotPin {
    pub id: u64,
    pub namespace_sequence: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenPin {
    pub id: u64,
    pub inode: u64,
    pub data_generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tombstone {
    pub inode: u64,
    pub data_generation: u64,
    pub tombstone_sequence: u64,
    pub not_before_sequence: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeleteIntent {
    pub id: u64,
    pub inode: u64,
    pub data_generation: u64,
    pub tombstone_sequence: u64,
    pub committed_at_sequence: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ModelError {
    InvalidConfig(&'static str),
    InvalidInode,
    EmptyManifest,
    EmptyProtectionSet,
    InvalidProtectionDomain,
    UnknownStage { id: u64 },
    UnexpectedReceipt { stage: u64, domain: u64 },
    IncompleteProtection { stage: u64, missing: Vec<u64> },
    StaleClusterEpoch { issued: u64, current: u64 },
    StaleTerm { issued: u64, current: u64 },
    StaleWriteEpoch { inode: u64, issued: u64, current: u64 },
    WrongAuthorityInode { authority_inode: u64, staged_inode: u64 },
    TermNotIncreasing { current: u64, proposed: u64 },
    ClusterEpochNotIncreasing { current: u64, proposed: u64 },
    GenerationConflict { inode: u64, expected: u64, current: u64 },
    NoVisibleGeneration { inode: u64 },
    UnknownGeneration { inode: u64, data_generation: u64 },
    CurrentGeneration { inode: u64, data_generation: u64 },
    UnknownSnapshot { id: u64 },
    UnknownOpenPin { id: u64 },
    AlreadyTombstoned { inode: u64, data_generation: u64 },
    UnknownTombstone { inode: u64, data_generation: u64 },
    TombstoneMismatch { expected: u64, presented: u64 },
    GraceNotElapsed { current: u64, not_before: u64 },
    GenerationPinned { snapshots: Vec<u64>, opens: Vec<u64> },
    IntentAlreadyCommitted { inode: u64, data_generation: u64 },
    UnknownDeleteIntent { id: u64 },
    CounterExhausted { counter: &'static str },
}

impl fmt::Display for ModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ModelError {}

/// Complete deterministic publication state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicationModel {
    cluster_epoch: u64,
    term: u64,
    cleanup_grace_sequences: u64,
    namespace_sequence: u64,
    next_stage: u64,
    next_snapshot: u64,
    next_open_pin: u64,
    next_delete_intent: u64,
    write_epochs: BTreeMap<u64, u64>,
    staging: BTreeMap<u64, StagedGeneration>,
    generations: BTreeMap<u64, BTreeMap<u64, FileGeneration>>,
    snapshots: BTreeMap<u64, SnapshotPin>,
    open_pins: BTreeMap<u64, OpenPin>,
    tombstones: BTreeMap<(u64, u64), Tombstone>,
    delete_intents: BTreeMap<u64, DeleteIntent>,
    deleted: BTreeSet<(u64, u64)>,
}

impl PublicationModel {
    pub fn new(config: PublicationConfig) -> Result<Self, ModelError> {
        if config.cluster_epoch == 0 {
            return Err(ModelError::InvalidConfig("cluster epoch must not be zero"));
        }
        if config.term == 0 {
            return Err(ModelError::InvalidConfig("term must not be zero"));
        }
        Ok(Self {
            cluster_epoch: config.cluster_epoch,
            term: config.term,
            cleanup_grace_sequences: config.cleanup_grace_sequences,
            namespace_sequence: 0,
            next_stage: 1,
            next_snapshot: 1,
            next_open_pin: 1,
            next_delete_intent: 1,
            write_epochs: BTreeMap::new(),
            staging: BTreeMap::new(),
            generations: BTreeMap::new(),
            snapshots: BTreeMap::new(),
            open_pins: BTreeMap::new(),
            tombstones: BTreeMap::new(),
            delete_intents: BTreeMap::new(),
            deleted: BTreeSet::new(),
        })
    }

    pub const fn cluster_epoch(&self) -> u64 {
        self.cluster_epoch
    }

    pub const fn term(&self) -> u64 {
        self.term
    }

    pub const fn namespace_sequence(&self) -> u64 {
        self.namespace_sequence
    }

    pub const fn control_authority(&self) -> ControlAuthority {
        ControlAuthority {
            cluster_epoch: self.cluster_epoch,
            term: self.term,
        }
    }

    pub fn stage(
        &mut self,
        inode: u64,
        manifest: impl Into<Vec<u8>>,
        required_domains: impl IntoIterator<Item = u64>,
    ) -> Result<StagedGeneration, ModelError> {
        if inode == 0 {
            return Err(ModelError::InvalidInode);
        }
        let manifest = manifest.into();
        if manifest.is_empty() {
            return Err(ModelError::EmptyManifest);
        }
        let required_domains: BTreeSet<_> = required_domains.into_iter().collect();
        if required_domains.is_empty() {
            return Err(ModelError::EmptyProtectionSet);
        }
        if required_domains.contains(&0) {
            return Err(ModelError::InvalidProtectionDomain);
        }
        let id = self.next_stage;
        let next_stage = id
            .checked_add(1)
            .ok_or(ModelError::CounterExhausted { counter: "stage id" })?;
        let staged = StagedGeneration {
            id,
            inode,
            manifest,
            required_domains,
            durable_receipts: BTreeSet::new(),
        };
        self.next_stage = next_stage;
        self.staging.insert(id, staged.clone());
        Ok(staged)
    }

    pub fn stage_state(&self, id: u64) -> Option<&StagedGeneration> {
        self.staging.get(&id)
    }

    /// Record a verified, durable receipt. Repeating the same receipt is safe.
    pub fn record_receipt(&mut self, stage: u64, domain: u64) -> Result<bool, ModelError> {
        let staged = self
            .staging
            .get_mut(&stage)
            .ok_or(ModelError::UnknownStage { id: stage })?;
        if !staged.required_domains.contains(&domain) {
            return Err(ModelError::UnexpectedReceipt { stage, domain });
        }
        Ok(staged.durable_receipts.insert(domain))
    }

    /// Delete an uncommitted orphan. It was never namespace-visible.
    pub fn discard_stage(&mut self, id: u64) -> Result<StagedGeneration, ModelError> {
        self.staging
            .remove(&id)
            .ok_or(ModelError::UnknownStage { id })
    }

    pub fn acquire_write(&mut self, inode: u64) -> Result<WriteAuthority, ModelError> {
        if inode == 0 {
            return Err(ModelError::InvalidInode);
        }
        let current = self.write_epochs.get(&inode).copied().unwrap_or(0);
        let write_epoch = current
            .checked_add(1)
            .ok_or(ModelError::CounterExhausted { counter: "write epoch" })?;
        self.write_epochs.insert(inode, write_epoch);
        Ok(WriteAuthority {
            cluster_epoch: self.cluster_epoch,
            term: self.term,
            inode,
            write_epoch,
        })
    }

    pub fn elect(&mut self, proposed_term: u64) -> Result<(), ModelError> {
        if proposed_term <= self.term {
            return Err(ModelError::TermNotIncreasing {
                current: self.term,
                proposed: proposed_term,
            });
        }
        self.term = proposed_term;
        Ok(())
    }

    pub fn recover(&mut self, proposed_epoch: u64) -> Result<(), ModelError> {
        if proposed_epoch <= self.cluster_epoch {
            return Err(ModelError::ClusterEpochNotIncreasing {
                current: self.cluster_epoch,
                proposed: proposed_epoch,
            });
        }
        self.cluster_epoch = proposed_epoch;
        Ok(())
    }

    /// Atomically make one fully protected staged manifest visible.
    pub fn publish(
        &mut self,
        stage: u64,
        expected_generation: u64,
        authority: WriteAuthority,
    ) -> Result<FileGeneration, ModelError> {
        let staged = self
            .staging
            .get(&stage)
            .ok_or(ModelError::UnknownStage { id: stage })?;
        self.validate_write(authority, staged.inode)?;
        if !staged.is_fully_protected() {
            return Err(ModelError::IncompleteProtection {
                stage,
                missing: staged.missing_domains(),
            });
        }
        let current = self.visible_generation_number(staged.inode);
        if current != expected_generation {
            return Err(ModelError::GenerationConflict {
                inode: staged.inode,
                expected: expected_generation,
                current,
            });
        }
        let data_generation = current
            .checked_add(1)
            .ok_or(ModelError::CounterExhausted { counter: "data generation" })?;
        let published_at_sequence = self.next_sequence()?;
        let staged = self.staging.remove(&stage).expect("stage validated above");
        let generation = FileGeneration {
            inode: staged.inode,
            data_generation,
            manifest: staged.manifest,
            published_at_sequence,
        };
        self.namespace_sequence = published_at_sequence;
        self.generations
            .entry(generation.inode)
            .or_default()
            .insert(data_generation, generation.clone());
        Ok(generation)
    }

    pub fn visible(&self, inode: u64) -> Option<&FileGeneration> {
        self.generations.get(&inode)?.last_key_value().map(|(_, value)| value)
    }

    pub fn generation(&self, inode: u64, data_generation: u64) -> Option<&FileGeneration> {
        self.generations.get(&inode)?.get(&data_generation)
    }

    pub fn create_snapshot(&mut self) -> Result<SnapshotPin, ModelError> {
        let id = self.next_snapshot;
        let next_snapshot = id
            .checked_add(1)
            .ok_or(ModelError::CounterExhausted { counter: "snapshot id" })?;
        let committed_sequence = self.next_sequence()?;
        let pin = SnapshotPin {
            id,
            namespace_sequence: self.namespace_sequence,
        };
        self.next_snapshot = next_snapshot;
        self.namespace_sequence = committed_sequence;
        self.snapshots.insert(id, pin);
        Ok(pin)
    }

    pub fn delete_snapshot(
        &mut self,
        id: u64,
        authority: ControlAuthority,
    ) -> Result<SnapshotPin, ModelError> {
        self.validate_control(authority)?;
        if !self.snapshots.contains_key(&id) {
            return Err(ModelError::UnknownSnapshot { id });
        }
        let committed_sequence = self.next_sequence()?;
        let pin = self.snapshots.remove(&id).expect("snapshot validated above");
        self.namespace_sequence = committed_sequence;
        Ok(pin)
    }

    pub fn snapshot(&self, id: u64) -> Option<SnapshotPin> {
        self.snapshots.get(&id).copied()
    }

    pub fn open(&mut self, inode: u64) -> Result<OpenPin, ModelError> {
        let generation = self
            .visible(inode)
            .ok_or(ModelError::NoVisibleGeneration { inode })?
            .data_generation;
        let id = self.next_open_pin;
        let next_open_pin = id
            .checked_add(1)
            .ok_or(ModelError::CounterExhausted { counter: "open pin id" })?;
        let pin = OpenPin {
            id,
            inode,
            data_generation: generation,
        };
        self.next_open_pin = next_open_pin;
        self.open_pins.insert(id, pin);
        Ok(pin)
    }

    pub fn close(&mut self, id: u64) -> Result<OpenPin, ModelError> {
        self.open_pins
            .remove(&id)
            .ok_or(ModelError::UnknownOpenPin { id })
    }

    pub fn open_pin(&self, id: u64) -> Option<OpenPin> {
        self.open_pins.get(&id).copied()
    }

    pub fn tombstone(
        &mut self,
        inode: u64,
        data_generation: u64,
        authority: ControlAuthority,
    ) -> Result<Tombstone, ModelError> {
        self.validate_control(authority)?;
        self.ensure_retired_generation(inode, data_generation)?;
        let key = (inode, data_generation);
        if self.tombstones.contains_key(&key) {
            return Err(ModelError::AlreadyTombstoned { inode, data_generation });
        }
        let tombstone_sequence = self.next_sequence()?;
        let not_before_sequence = tombstone_sequence
            .checked_add(self.cleanup_grace_sequences)
            .ok_or(ModelError::CounterExhausted { counter: "cleanup grace sequence" })?;
        let tombstone = Tombstone {
            inode,
            data_generation,
            tombstone_sequence,
            not_before_sequence,
        };
        self.namespace_sequence = tombstone_sequence;
        self.tombstones.insert(key, tombstone);
        Ok(tombstone)
    }

    /// Model unrelated committed metadata so a cleanup grace can elapse.
    pub fn advance_sequence(
        &mut self,
        proposed: u64,
        authority: ControlAuthority,
    ) -> Result<(), ModelError> {
        self.validate_control(authority)?;
        if proposed <= self.namespace_sequence {
            return Err(ModelError::GenerationConflict {
                inode: 0,
                expected: self.namespace_sequence.saturating_add(1),
                current: proposed,
            });
        }
        self.namespace_sequence = proposed;
        Ok(())
    }

    pub fn commit_delete_intent(
        &mut self,
        inode: u64,
        data_generation: u64,
        tombstone_sequence: u64,
        authority: ControlAuthority,
    ) -> Result<DeleteIntent, ModelError> {
        self.validate_control(authority)?;
        if let Some(intent) = self.delete_intents.values().find(|intent| {
            intent.inode == inode && intent.data_generation == data_generation
        }) {
            if intent.tombstone_sequence == tombstone_sequence {
                return Ok(*intent);
            }
            return Err(ModelError::IntentAlreadyCommitted { inode, data_generation });
        }
        self.ensure_retired_generation(inode, data_generation)?;
        let tombstone = self
            .tombstones
            .get(&(inode, data_generation))
            .copied()
            .ok_or(ModelError::UnknownTombstone { inode, data_generation })?;
        if tombstone.tombstone_sequence != tombstone_sequence {
            return Err(ModelError::TombstoneMismatch {
                expected: tombstone.tombstone_sequence,
                presented: tombstone_sequence,
            });
        }
        if self.namespace_sequence < tombstone.not_before_sequence {
            return Err(ModelError::GraceNotElapsed {
                current: self.namespace_sequence,
                not_before: tombstone.not_before_sequence,
            });
        }
        let (snapshots, opens) = self.pins_for(inode, data_generation);
        if !snapshots.is_empty() || !opens.is_empty() {
            return Err(ModelError::GenerationPinned { snapshots, opens });
        }
        let id = self.next_delete_intent;
        let next_id = id.checked_add(1).ok_or(ModelError::CounterExhausted {
            counter: "delete intent id",
        })?;
        let committed_at_sequence = self.next_sequence()?;
        let intent = DeleteIntent {
            id,
            inode,
            data_generation,
            tombstone_sequence,
            committed_at_sequence,
        };
        self.next_delete_intent = next_id;
        self.namespace_sequence = committed_at_sequence;
        self.delete_intents.insert(id, intent);
        Ok(intent)
    }

    /// Apply a committed intent at a target. Reapplication is idempotent.
    pub fn apply_delete_intent(
        &mut self,
        id: u64,
        authority: ControlAuthority,
    ) -> Result<bool, ModelError> {
        self.validate_control(authority)?;
        let intent = self
            .delete_intents
            .get(&id)
            .copied()
            .ok_or(ModelError::UnknownDeleteIntent { id })?;
        let key = (intent.inode, intent.data_generation);
        if self.deleted.contains(&key) {
            return Ok(false);
        }
        let removed = self
            .generations
            .get_mut(&intent.inode)
            .and_then(|versions| versions.remove(&intent.data_generation));
        if removed.is_none() {
            return Err(ModelError::UnknownGeneration {
                inode: intent.inode,
                data_generation: intent.data_generation,
            });
        }
        self.deleted.insert(key);
        Ok(true)
    }

    pub fn delete_intent(&self, id: u64) -> Option<DeleteIntent> {
        self.delete_intents.get(&id).copied()
    }

    pub fn was_deleted(&self, inode: u64, data_generation: u64) -> bool {
        self.deleted.contains(&(inode, data_generation))
    }

    pub fn pins_for(&self, inode: u64, data_generation: u64) -> (Vec<u64>, Vec<u64>) {
        let snapshots = self
            .snapshots
            .values()
            .filter(|snapshot| {
                self.generation_at(inode, snapshot.namespace_sequence)
                    .is_some_and(|generation| generation.data_generation == data_generation)
            })
            .map(|snapshot| snapshot.id)
            .collect();
        let opens = self
            .open_pins
            .values()
            .filter(|pin| pin.inode == inode && pin.data_generation == data_generation)
            .map(|pin| pin.id)
            .collect();
        (snapshots, opens)
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.u64(self.cluster_epoch);
        e.u64(self.term);
        e.u64(self.cleanup_grace_sequences);
        e.u64(self.namespace_sequence);
        e.u64(self.next_stage);
        e.u64(self.next_snapshot);
        e.u64(self.next_open_pin);
        e.u64(self.next_delete_intent);

        e.len(self.write_epochs.len());
        for (inode, epoch) in &self.write_epochs {
            e.u64(*inode);
            e.u64(*epoch);
        }
        e.len(self.staging.len());
        for (id, stage) in &self.staging {
            e.u64(*id);
            e.u64(stage.inode);
            e.bytes(&stage.manifest);
            e.set(&stage.required_domains);
            e.set(&stage.durable_receipts);
        }
        e.len(self.generations.len());
        for (inode, versions) in &self.generations {
            e.u64(*inode);
            e.len(versions.len());
            for (generation, value) in versions {
                e.u64(*generation);
                e.bytes(&value.manifest);
                e.u64(value.published_at_sequence);
            }
        }
        e.len(self.snapshots.len());
        for (id, pin) in &self.snapshots {
            e.u64(*id);
            e.u64(pin.namespace_sequence);
        }
        e.len(self.open_pins.len());
        for (id, pin) in &self.open_pins {
            e.u64(*id);
            e.u64(pin.inode);
            e.u64(pin.data_generation);
        }
        e.len(self.tombstones.len());
        for ((inode, generation), tombstone) in &self.tombstones {
            e.u64(*inode);
            e.u64(*generation);
            e.u64(tombstone.tombstone_sequence);
            e.u64(tombstone.not_before_sequence);
        }
        e.len(self.delete_intents.len());
        for (id, intent) in &self.delete_intents {
            e.u64(*id);
            e.u64(intent.inode);
            e.u64(intent.data_generation);
            e.u64(intent.tombstone_sequence);
            e.u64(intent.committed_at_sequence);
        }
        e.len(self.deleted.len());
        for (inode, generation) in &self.deleted {
            e.u64(*inode);
            e.u64(*generation);
        }
        e.finish()
    }

    fn validate_control(&self, authority: ControlAuthority) -> Result<(), ModelError> {
        if authority.cluster_epoch != self.cluster_epoch {
            return Err(ModelError::StaleClusterEpoch {
                issued: authority.cluster_epoch,
                current: self.cluster_epoch,
            });
        }
        if authority.term != self.term {
            return Err(ModelError::StaleTerm {
                issued: authority.term,
                current: self.term,
            });
        }
        Ok(())
    }

    fn validate_write(&self, authority: WriteAuthority, inode: u64) -> Result<(), ModelError> {
        self.validate_control(authority.control())?;
        if authority.inode != inode {
            return Err(ModelError::WrongAuthorityInode {
                authority_inode: authority.inode,
                staged_inode: inode,
            });
        }
        let current = self.write_epochs.get(&inode).copied().unwrap_or(0);
        if authority.write_epoch != current || current == 0 {
            return Err(ModelError::StaleWriteEpoch {
                inode,
                issued: authority.write_epoch,
                current,
            });
        }
        Ok(())
    }

    fn visible_generation_number(&self, inode: u64) -> u64 {
        self.visible(inode).map_or(0, |generation| generation.data_generation)
    }

    fn generation_at(&self, inode: u64, sequence: u64) -> Option<&FileGeneration> {
        self.generations
            .get(&inode)?
            .values()
            .rev()
            .find(|generation| generation.published_at_sequence <= sequence)
    }

    fn ensure_retired_generation(
        &self,
        inode: u64,
        data_generation: u64,
    ) -> Result<(), ModelError> {
        if self.generation(inode, data_generation).is_none() {
            return Err(ModelError::UnknownGeneration { inode, data_generation });
        }
        if self.visible_generation_number(inode) == data_generation {
            return Err(ModelError::CurrentGeneration { inode, data_generation });
        }
        Ok(())
    }

    fn next_sequence(&self) -> Result<u64, ModelError> {
        self.namespace_sequence
            .checked_add(1)
            .ok_or(ModelError::CounterExhausted { counter: "namespace sequence" })
    }
}

struct Encoder(Vec<u8>);

impl Encoder {
    fn new() -> Self {
        let mut bytes = Vec::from(MAGIC);
        bytes.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
        Self(bytes)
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

    fn set(&mut self, values: &BTreeSet<u64>) {
        self.len(values.len());
        for value in values {
            self.u64(*value);
        }
    }

    fn finish(self) -> Vec<u8> {
        self.0
    }
}
