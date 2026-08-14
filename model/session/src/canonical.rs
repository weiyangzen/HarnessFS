//! Minimal canonical encoder for fixture exchange with executable models.

use super::*;

pub const FORMAT_VERSION: u16 = 1;
const MAGIC: [u8; 4] = *b"HFSM";

struct Encoder(Vec<u8>);

impl Encoder {
    fn new() -> Self {
        let mut bytes = Vec::from(MAGIC);
        bytes.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
        Self(bytes)
    }

    fn u8(&mut self, value: u8) {
        self.0.push(value);
    }

    fn u64(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    fn len(&mut self, value: usize) {
        self.u64(u64::try_from(value).expect("collection length fits canonical u64"));
    }

    fn bytes(&mut self, value: &[u8]) {
        self.len(value.len());
        self.0.extend_from_slice(value);
    }

    fn client(&mut self, value: ClientId) {
        self.0.extend_from_slice(value.as_bytes());
    }

    fn token(&mut self, value: SessionToken) {
        self.client(value.client);
        self.u64(value.fencing_epoch);
    }

    fn scope(&mut self, value: CapabilityScope) {
        self.u8(match value.kind {
            CapabilityKind::Lookup => 0,
            CapabilityKind::DirEnum => 1,
            CapabilityKind::IAttr => 2,
            CapabilityKind::Data => 3,
            CapabilityKind::DirWrite => 4,
            CapabilityKind::FileWrite => 5,
        });
        self.u64(value.object);
    }

    fn fence_reason(&mut self, value: FenceReason) {
        self.u8(match value {
            FenceReason::Expired => 0,
            FenceReason::CallbackLost => 1,
            FenceReason::Administrative => 2,
            FenceReason::Replaced => 3,
        });
    }

    fn credential(&mut self, value: &CapabilityCredential) {
        self.u64(value.id);
        self.token(value.session);
        self.u64(value.term);
        self.scope(value.scope);
        self.u64(value.expires_at);
        match value.write_epoch {
            None => self.u8(0),
            Some(epoch) => {
                self.u8(1);
                self.u64(epoch);
            }
        }
    }

    fn mutation(&mut self, value: &Mutation) {
        match value {
            Mutation::Publish {
                inode,
                credential,
                manifest,
            } => {
                self.u8(0);
                self.u64(*inode);
                self.credential(credential);
                self.bytes(manifest);
            }
        }
    }

    fn authority_error(&mut self, value: &AuthorityError) {
        match value {
            AuthorityError::UnknownCapability { id } => {
                self.u8(0);
                self.u64(*id);
            }
            AuthorityError::CredentialMismatch { id } => {
                self.u8(1);
                self.u64(*id);
            }
            AuthorityError::SessionFenced { reason } => {
                self.u8(2);
                self.fence_reason(*reason);
            }
            AuthorityError::StaleTerm { issued, current } => {
                self.u8(3);
                self.u64(*issued);
                self.u64(*current);
            }
            AuthorityError::LeaseExpired { expires_at, now } => {
                self.u8(4);
                self.u64(*expires_at);
                self.u64(*now);
            }
            AuthorityError::RecallInProgress { id } => {
                self.u8(5);
                self.u64(*id);
            }
            AuthorityError::Revoked { id } => {
                self.u8(6);
                self.u64(*id);
            }
            AuthorityError::WriteEpochFenced { issued, current } => {
                self.u8(7);
                self.u64(*issued);
                self.u64(*current);
            }
        }
    }

    fn rejection(&mut self, value: &MutationRejection) {
        match value {
            MutationRejection::Authorization(error) => {
                self.u8(0);
                self.authority_error(error);
            }
            MutationRejection::WrongCapability {
                expected,
                presented,
            } => {
                self.u8(1);
                self.scope(*expected);
                self.scope(*presented);
            }
            MutationRejection::DataGenerationExhausted { inode } => {
                self.u8(2);
                self.u64(*inode);
            }
            MutationRejection::RecallPending { holder } => {
                self.u8(3);
                self.u64(*holder);
            }
        }
    }

    fn result(&mut self, value: &RequestResult) {
        self.u64(value.sequence);
        self.u64(value.commit_revision);
        match &value.outcome {
            RequestOutcome::Published {
                inode,
                data_generation,
                write_epoch,
                manifest,
            } => {
                self.u8(0);
                self.u64(*inode);
                self.u64(*data_generation);
                self.u64(*write_epoch);
                self.bytes(manifest);
            }
            RequestOutcome::Rejected(error) => {
                self.u8(1);
                self.rejection(error);
            }
        }
    }
}

impl SessionModel {
    /// Versioned, order-stable bytes for snapshots and cross-language fixtures.
    /// Maps use their strict key order and every integer is big-endian.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::new();
        encoder.u64(self.result_window_capacity);
        encoder.u64(self.term);
        encoder.u64(self.now);
        encoder.u64(self.revision);
        encoder.u64(self.next_capability_id);

        encoder.len(self.client_epochs.len());
        for (client, epoch) in &self.client_epochs {
            encoder.client(*client);
            encoder.u64(*epoch);
        }

        encoder.len(self.sessions.len());
        for (token, session) in &self.sessions {
            encoder.token(*token);
            encoder.u64(session.expires_at);
            match session.status {
                SessionStatus::Active => encoder.u8(0),
                SessionStatus::Tombstoned { reason, fenced_at } => {
                    encoder.u8(1);
                    encoder.fence_reason(reason);
                    encoder.u64(fenced_at);
                }
            }
            encoder.u64(session.ack_floor);
            encoder.u64(session.committed_through);
            encoder.len(session.results.len());
            for (sequence, stored) in &session.results {
                encoder.u64(*sequence);
                encoder.mutation(&stored.mutation);
                encoder.result(&stored.result);
            }
        }

        encoder.len(self.capabilities.len());
        for (id, record) in &self.capabilities {
            encoder.u64(*id);
            encoder.credential(&record.credential);
            encoder.u8(match record.state {
                CapabilityState::Active => 0,
                CapabilityState::Recalling => 1,
                CapabilityState::Revoked => 2,
            });
        }

        encoder.len(self.inodes.len());
        for (inode, state) in &self.inodes {
            encoder.u64(*inode);
            encoder.u64(state.write_epoch);
            encoder.u64(state.data_generation);
            encoder.bytes(&state.manifest);
        }
        encoder.0
    }
}
