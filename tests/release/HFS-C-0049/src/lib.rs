#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt;

const ACKNOWLEDGED_PAYLOAD: &[u8] =
    b"acknowledged HarnessFS raid5 generation: immutable release evidence";
const NEXT_PAYLOAD: &[u8] =
    b"publication resumes only after exact layout protection is restored";

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Node {
    identity: u8,
    failure_domain: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Voter {
    Storage(u8),
    Witness { failure_domain: u8 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Layout {
    Rep2,
    Xor { data_shards: usize },
}

impl Layout {
    fn width(self) -> usize {
        match self {
            Self::Rep2 => 2,
            Self::Xor { data_shards } => data_shards + 1,
        }
    }

    #[cfg(test)]
    fn label(self) -> &'static str {
        match self {
            Self::Rep2 => "raid5-profile/rep2-fallback",
            Self::Xor { data_shards: 2 } => "raid5/xor-2+1-v1",
            Self::Xor { data_shards: 3 } => "raid5/xor-3+1-v1",
            Self::Xor { .. } => "unsupported",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Topology {
    name: &'static str,
    storage: Vec<Node>,
    voters: Vec<Voter>,
    layout: Layout,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HaClassification {
    Advertised,
    Excluded(&'static str),
}

impl Topology {
    fn classify(&self) -> HaClassification {
        if self.storage.len() == 2 && self.voters.len() == 2 {
            return HaClassification::Excluded(
                "2/2 without an independent witness is CP non-HA",
            );
        }
        if !(2..=4).contains(&self.storage.len()) {
            return HaClassification::Excluded(
                "storage count is outside the Community 2-4 range",
            );
        }
        if self.voters.len() != 3 {
            return HaClassification::Excluded(
                "service HA requires exactly three independent voters",
            );
        }
        let storage_ids: BTreeSet<_> =
            self.storage.iter().map(|node| node.identity).collect();
        let mut voter_domains = BTreeSet::new();
        let valid_voters = self.voters.iter().all(|voter| match *voter {
            Voter::Storage(identity) => self
                .storage
                .iter()
                .find(|node| node.identity == identity)
                .map(|node| voter_domains.insert(node.failure_domain))
                .unwrap_or(false),
            Voter::Witness { failure_domain } => {
                voter_domains.insert(failure_domain)
            }
        });
        if !valid_voters || voter_domains.len() != 3 {
            return HaClassification::Excluded(
                "voters do not occupy three independent failure domains",
            );
        }
        if self.storage.len() == 2 {
            let witness_count = self
                .voters
                .iter()
                .filter(|voter| matches!(voter, Voter::Witness { .. }))
                .count();
            let storage_voters: BTreeSet<_> = self
                .voters
                .iter()
                .filter_map(|voter| match voter {
                    Voter::Storage(identity) => Some(*identity),
                    Voter::Witness { .. } => None,
                })
                .collect();
            if witness_count != 1 || storage_voters != storage_ids {
                return HaClassification::Excluded(
                    "two storage nodes require both storage voters and one external witness",
                );
            }
        } else if self
            .voters
            .iter()
            .any(|voter| matches!(voter, Voter::Witness { .. }))
        {
            return HaClassification::Excluded(
                "ordinary three-/four-node mode uses three storage voters",
            );
        }
        if self.layout.width() != self.storage.len() {
            return HaClassification::Excluded(
                "RAID5 profile width does not cover every storage failure domain",
            );
        }
        for failed in &self.storage {
            if self.active_voters(failed.identity).len() < 2 {
                return HaClassification::Excluded(
                    "a single storage identity loss removes metadata quorum",
                );
            }
        }
        HaClassification::Advertised
    }

    fn active_voters(&self, failed_identity: u8) -> Vec<Voter> {
        self.voters
            .iter()
            .copied()
            .filter(|voter| {
                !matches!(voter, Voter::Storage(identity) if *identity == failed_identity)
            })
            .collect()
    }
}

fn advertised_topologies() -> Vec<Topology> {
    vec![
        Topology {
            name: "two-storage-plus-independent-witness",
            storage: vec![
                Node {
                    identity: 1,
                    failure_domain: 11,
                },
                Node {
                    identity: 2,
                    failure_domain: 12,
                },
            ],
            voters: vec![
                Voter::Storage(1),
                Voter::Storage(2),
                Voter::Witness { failure_domain: 90 },
            ],
            layout: Layout::Rep2,
        },
        Topology {
            name: "three-storage-three-voter",
            storage: vec![
                Node {
                    identity: 1,
                    failure_domain: 21,
                },
                Node {
                    identity: 2,
                    failure_domain: 22,
                },
                Node {
                    identity: 3,
                    failure_domain: 23,
                },
            ],
            voters: vec![Voter::Storage(1), Voter::Storage(2), Voter::Storage(3)],
            layout: Layout::Xor { data_shards: 2 },
        },
        Topology {
            name: "four-storage-three-voter",
            storage: vec![
                Node {
                    identity: 1,
                    failure_domain: 31,
                },
                Node {
                    identity: 2,
                    failure_domain: 32,
                },
                Node {
                    identity: 3,
                    failure_domain: 33,
                },
                Node {
                    identity: 4,
                    failure_domain: 34,
                },
            ],
            voters: vec![Voter::Storage(1), Voter::Storage(2), Voter::Storage(3)],
            layout: Layout::Xor { data_shards: 3 },
        },
    ]
}

fn non_ha_two_by_two() -> Topology {
    Topology {
        name: "two-storage-two-voter",
        storage: vec![
            Node {
                identity: 1,
                failure_domain: 41,
            },
            Node {
                identity: 2,
                failure_domain: 42,
            },
        ],
        voters: vec![Voter::Storage(1), Voter::Storage(2)],
        layout: Layout::Rep2,
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Shard {
    slot: usize,
    node: Node,
    bytes: Vec<u8>,
    checksum: u64,
}

impl Shard {
    fn new(slot: usize, node: Node, bytes: Vec<u8>) -> Self {
        let checksum = checksum(&bytes);
        Self {
            slot,
            node,
            bytes,
            checksum,
        }
    }

    fn verified(&self) -> bool {
        checksum(&self.bytes) == self.checksum
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Protection {
    Protected,
    UnderProtected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ClusterError {
    IncompleteReceipts,
    NotAdvertisedHa,
    UnknownStorageIdentity,
    PublicationFrozen,
    NoEligibleTarget,
    TargetFailureDomainConflict,
    TargetIdentityConflict,
    InsufficientVerifiedShards,
    RootMismatch,
}

impl fmt::Display for ClusterError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(output, "{self:?}")
    }
}

#[derive(Clone, Debug)]
struct Cluster {
    topology: Topology,
    shards: Vec<Option<Shard>>,
    committed: Vec<u8>,
    committed_root: u64,
    generation: u64,
    protection: Protection,
}

impl Cluster {
    fn acknowledge(
        topology: Topology,
        payload: &[u8],
        durable_receipts: usize,
    ) -> Result<Self, ClusterError> {
        if topology.classify() != HaClassification::Advertised {
            return Err(ClusterError::NotAdvertisedHa);
        }
        if durable_receipts != topology.layout.width() {
            return Err(ClusterError::IncompleteReceipts);
        }
        let shards = encode(topology.layout, &topology.storage, payload)
            .into_iter()
            .map(Some)
            .collect();
        Ok(Self {
            topology,
            shards,
            committed: payload.to_vec(),
            committed_root: checksum(payload),
            generation: 1,
            protection: Protection::Protected,
        })
    }

    fn fail_storage(&mut self, identity: u8) -> Result<(), ClusterError> {
        let mut found = false;
        for shard in &mut self.shards {
            if shard
                .as_ref()
                .is_some_and(|candidate| candidate.node.identity == identity)
            {
                *shard = None;
                found = true;
            }
        }
        if !found {
            return Err(ClusterError::UnknownStorageIdentity);
        }
        self.protection = Protection::UnderProtected;
        Ok(())
    }

    fn read_committed(&self) -> Result<Vec<u8>, ClusterError> {
        let payload = decode(
            self.topology.layout,
            &self.shards,
            self.committed.len(),
        )?;
        if checksum(&payload) != self.committed_root || payload != self.committed {
            return Err(ClusterError::RootMismatch);
        }
        Ok(payload)
    }

    fn publish(&mut self, payload: &[u8]) -> Result<(), ClusterError> {
        if self.protection != Protection::Protected {
            return Err(ClusterError::PublicationFrozen);
        }
        let nodes: Vec<_> = self
            .shards
            .iter()
            .map(|shard| shard.as_ref().expect("protected layout has every shard").node)
            .collect();
        self.shards = encode(self.topology.layout, &nodes, payload)
            .into_iter()
            .map(Some)
            .collect();
        self.committed = payload.to_vec();
        self.committed_root = checksum(payload);
        self.generation += 1;
        Ok(())
    }

    fn repair(&mut self, target: Option<Node>) -> Result<(), ClusterError> {
        let target = target.ok_or(ClusterError::NoEligibleTarget)?;
        if self.shards.iter().flatten().any(|shard| {
            shard.node.failure_domain == target.failure_domain
        }) {
            return Err(ClusterError::TargetFailureDomainConflict);
        }
        if self
            .shards
            .iter()
            .flatten()
            .any(|shard| shard.node.identity == target.identity)
        {
            return Err(ClusterError::TargetIdentityConflict);
        }
        let missing: Vec<_> = self
            .shards
            .iter()
            .enumerate()
            .filter_map(|(slot, shard)| shard.is_none().then_some(slot))
            .collect();
        if missing.len() != 1 {
            return Err(ClusterError::InsufficientVerifiedShards);
        }
        let slot = missing[0];
        let bytes = reconstruct_slot(self.topology.layout, &self.shards, slot)?;
        self.shards[slot] = Some(Shard::new(slot, target, bytes));
        self.protection = Protection::Protected;
        if self.read_committed()? != self.committed {
            return Err(ClusterError::RootMismatch);
        }
        Ok(())
    }
}

fn checksum(bytes: &[u8]) -> u64 {
    let mut value = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        value ^= u64::from(*byte);
        value = value.wrapping_mul(0x0000_0100_0000_01b3);
    }
    value
}

fn encode(layout: Layout, nodes: &[Node], payload: &[u8]) -> Vec<Shard> {
    assert_eq!(layout.width(), nodes.len());
    match layout {
        Layout::Rep2 => nodes
            .iter()
            .enumerate()
            .map(|(slot, node)| Shard::new(slot, *node, payload.to_vec()))
            .collect(),
        Layout::Xor { data_shards } => {
            let block_len = payload.len().div_ceil(data_shards);
            let mut blocks = vec![vec![0_u8; block_len]; data_shards];
            for (offset, byte) in payload.iter().enumerate() {
                blocks[offset / block_len][offset % block_len] = *byte;
            }
            let mut parity = vec![0_u8; block_len];
            for block in &blocks {
                xor_into(&mut parity, block);
            }
            blocks.push(parity);
            blocks
                .into_iter()
                .zip(nodes)
                .enumerate()
                .map(|(slot, (bytes, node))| Shard::new(slot, *node, bytes))
                .collect()
        }
    }
}

fn decode(
    layout: Layout,
    shards: &[Option<Shard>],
    payload_len: usize,
) -> Result<Vec<u8>, ClusterError> {
    match layout {
        Layout::Rep2 => shards
            .iter()
            .flatten()
            .find(|shard| shard.verified())
            .map(|shard| shard.bytes.clone())
            .ok_or(ClusterError::InsufficientVerifiedShards),
        Layout::Xor { data_shards } => {
            let unavailable: Vec<_> = shards
                .iter()
                .enumerate()
                .filter_map(|(slot, shard)| {
                    (!shard.as_ref().is_some_and(Shard::verified)).then_some(slot)
                })
                .collect();
            if unavailable.len() > 1 {
                return Err(ClusterError::InsufficientVerifiedShards);
            }
            let mut data = Vec::with_capacity(payload_len);
            for slot in 0..data_shards {
                if let Some(shard) = shards[slot].as_ref().filter(|shard| shard.verified()) {
                    data.extend_from_slice(&shard.bytes);
                } else {
                    data.extend_from_slice(&reconstruct_slot(layout, shards, slot)?);
                }
            }
            data.truncate(payload_len);
            Ok(data)
        }
    }
}

fn reconstruct_slot(
    layout: Layout,
    shards: &[Option<Shard>],
    missing_slot: usize,
) -> Result<Vec<u8>, ClusterError> {
    match layout {
        Layout::Rep2 => shards
            .iter()
            .flatten()
            .find(|shard| shard.slot != missing_slot && shard.verified())
            .map(|shard| shard.bytes.clone())
            .ok_or(ClusterError::InsufficientVerifiedShards),
        Layout::Xor { .. } => {
            let block_len = shards
                .iter()
                .flatten()
                .find(|shard| shard.verified())
                .map(|shard| shard.bytes.len())
                .ok_or(ClusterError::InsufficientVerifiedShards)?;
            let mut rebuilt = vec![0_u8; block_len];
            let mut survivors = 0;
            for (slot, shard) in shards.iter().enumerate() {
                if slot == missing_slot {
                    continue;
                }
                let verified = shard
                    .as_ref()
                    .filter(|candidate| candidate.verified())
                    .ok_or(ClusterError::InsufficientVerifiedShards)?;
                xor_into(&mut rebuilt, &verified.bytes);
                survivors += 1;
            }
            if survivors + 1 != layout.width() {
                return Err(ClusterError::InsufficientVerifiedShards);
            }
            Ok(rebuilt)
        }
    }
}

fn xor_into(target: &mut [u8], source: &[u8]) {
    assert_eq!(target.len(), source.len());
    for (left, right) in target.iter_mut().zip(source) {
        *left ^= *right;
    }
}

fn assert_quorum_intersection(
    topology: &Topology,
    failed_identity: u8,
) -> Result<usize, String> {
    let active = topology.active_voters(failed_identity);
    if active.len() < 2 {
        return Err(format!(
            "{} loses quorum after storage identity {failed_identity}",
            topology.name
        ));
    }
    let mut checked = 0;
    let combinations = 1_usize << active.len();
    for mask in 1..(combinations - 1) {
        let complement = combinations - 1 - mask;
        if mask > complement {
            continue;
        }
        let left = mask.count_ones() as usize;
        let right = active.len() - left;
        if left >= 2 && right >= 2 {
            return Err(format!(
                "{} permits two disjoint majorities after identity {failed_identity}",
                topology.name
            ));
        }
        checked += 1;
    }
    Ok(checked)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MatrixSummary {
    pub topologies: usize,
    pub failures: usize,
    pub survivor_partitions: usize,
    pub frozen_publications: usize,
    pub repairs: usize,
}

impl fmt::Display for MatrixSummary {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            output,
            "validated {} service-HA topologies, {} single-storage failures, {} survivor partitions, {} frozen publications, {} repairs, and explicit 2/2 exclusion",
            self.topologies,
            self.failures,
            self.survivor_partitions,
            self.frozen_publications,
            self.repairs
        )
    }
}

pub fn run_release_matrix() -> Result<MatrixSummary, String> {
    match non_ha_two_by_two().classify() {
        HaClassification::Excluded(reason)
            if reason == "2/2 without an independent witness is CP non-HA" => {}
        classification => {
            return Err(format!(
                "2/2 without a witness was not explicitly excluded: {classification:?}"
            ));
        }
    }

    let topologies = advertised_topologies();
    let mut summary = MatrixSummary {
        topologies: topologies.len(),
        ..MatrixSummary::default()
    };
    for topology in topologies {
        if topology.classify() != HaClassification::Advertised {
            return Err(format!("{} is not service-HA", topology.name));
        }
        for failed in topology.storage.clone() {
            let mut cluster = Cluster::acknowledge(
                topology.clone(),
                ACKNOWLEDGED_PAYLOAD,
                topology.layout.width(),
            )
            .map_err(|error| format!("{} acknowledgement: {error}", topology.name))?;
            if cluster.read_committed().map_err(|error| error.to_string())?
                != ACKNOWLEDGED_PAYLOAD
            {
                return Err(format!("{} pre-failure read mismatch", topology.name));
            }
            cluster
                .fail_storage(failed.identity)
                .map_err(|error| error.to_string())?;
            if cluster.read_committed().map_err(|error| error.to_string())?
                != ACKNOWLEDGED_PAYLOAD
            {
                return Err(format!(
                    "{} lost acknowledged data after identity {}",
                    topology.name, failed.identity
                ));
            }
            let frozen_generation = cluster.generation;
            let frozen_root = cluster.committed_root;
            if cluster.publish(NEXT_PAYLOAD)
                != Err(ClusterError::PublicationFrozen)
            {
                return Err(format!("{} did not freeze on loss", topology.name));
            }
            if cluster.repair(None) != Err(ClusterError::NoEligibleTarget) {
                return Err(format!(
                    "{} repaired without an eligible target",
                    topology.name
                ));
            }
            if cluster.publish(NEXT_PAYLOAD)
                != Err(ClusterError::PublicationFrozen)
            {
                return Err(format!(
                    "{} resumed without a repair target",
                    topology.name
                ));
            }
            summary.frozen_publications += 2;

            let conflicting_domain = cluster
                .shards
                .iter()
                .flatten()
                .next()
                .expect("one-loss RAID5 layout has a survivor")
                .node
                .failure_domain;
            let ineligible = Node {
                identity: 200 + failed.identity,
                failure_domain: conflicting_domain,
            };
            if cluster.repair(Some(ineligible))
                != Err(ClusterError::TargetFailureDomainConflict)
            {
                return Err(format!("{} accepted a collocated repair", topology.name));
            }
            if cluster.publish(NEXT_PAYLOAD)
                != Err(ClusterError::PublicationFrozen)
            {
                return Err(format!(
                    "{} resumed before protection returned",
                    topology.name
                ));
            }
            summary.frozen_publications += 1;
            if cluster.generation != frozen_generation
                || cluster.committed_root != frozen_root
                || cluster.read_committed().map_err(|error| error.to_string())?
                    != ACKNOWLEDGED_PAYLOAD
            {
                return Err(format!(
                    "{} mutated its committed generation while frozen",
                    topology.name
                ));
            }

            summary.survivor_partitions +=
                assert_quorum_intersection(&topology, failed.identity)?;
            let replacement = Node {
                identity: 100 + failed.identity,
                failure_domain: failed.failure_domain,
            };
            cluster
                .repair(Some(replacement))
                .map_err(|error| format!("{} repair: {error}", topology.name))?;
            if cluster.protection != Protection::Protected
                || cluster.read_committed().map_err(|error| error.to_string())?
                    != ACKNOWLEDGED_PAYLOAD
            {
                return Err(format!("{} repair did not restore data", topology.name));
            }
            cluster
                .publish(NEXT_PAYLOAD)
                .map_err(|error| format!("{} resumed publication: {error}", topology.name))?;
            if cluster.generation != frozen_generation + 1
                || cluster.read_committed().map_err(|error| error.to_string())?
                    != NEXT_PAYLOAD
            {
                return Err(format!(
                    "{} did not resume exactly once after repair",
                    topology.name
                ));
            }
            summary.failures += 1;
            summary.repairs += 1;
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advertised_matrix_is_exact_and_topology_complete() {
        let matrix = advertised_topologies();
        assert_eq!(matrix.len(), 3);
        assert_eq!(
            matrix
                .iter()
                .map(|topology| (
                    topology.name,
                    topology.storage.len(),
                    topology.layout.label()
                ))
                .collect::<Vec<_>>(),
            vec![
                (
                    "two-storage-plus-independent-witness",
                    2,
                    "raid5-profile/rep2-fallback"
                ),
                ("three-storage-three-voter", 3, "raid5/xor-2+1-v1"),
                ("four-storage-three-voter", 4, "raid5/xor-3+1-v1"),
            ]
        );
        assert!(matrix
            .iter()
            .all(|topology| topology.classify() == HaClassification::Advertised));
        assert_eq!(
            matrix
                .iter()
                .map(|topology| topology.storage.len())
                .sum::<usize>(),
            9
        );
    }

    #[test]
    fn two_by_two_is_explicitly_non_ha_and_cannot_ack_as_ha() {
        let topology = non_ha_two_by_two();
        assert_eq!(
            topology.classify(),
            HaClassification::Excluded(
                "2/2 without an independent witness is CP non-HA"
            )
        );
        assert_eq!(
            Cluster::acknowledge(topology, ACKNOWLEDGED_PAYLOAD, 2)
                .unwrap_err(),
            ClusterError::NotAdvertisedHa
        );
    }

    #[test]
    fn a_collocated_witness_is_not_silently_counted() {
        let mut topology = advertised_topologies().remove(0);
        topology.voters[2] = Voter::Witness { failure_domain: 11 };
        assert_eq!(
            topology.classify(),
            HaClassification::Excluded(
                "voters do not occupy three independent failure domains"
            )
        );
    }

    #[test]
    fn acknowledgement_requires_every_layout_receipt() {
        for topology in advertised_topologies() {
            assert_eq!(
                Cluster::acknowledge(
                    topology.clone(),
                    ACKNOWLEDGED_PAYLOAD,
                    topology.layout.width() - 1,
                )
                .unwrap_err(),
                ClusterError::IncompleteReceipts
            );
        }
    }

    #[test]
    fn release_matrix_satisfies_every_gate_clause() {
        assert_eq!(
            run_release_matrix().unwrap(),
            MatrixSummary {
                topologies: 3,
                failures: 9,
                survivor_partitions: 11,
                frozen_publications: 27,
                repairs: 9,
            }
        );
    }
}
