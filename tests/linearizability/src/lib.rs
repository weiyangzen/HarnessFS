//! Independent checker for the Community failover history interchange.
//!
//! The C++ fault model writes bounded histories to files. This crate parses
//! those files fail-closed, checks topology/fencing/liveness invariants, and
//! searches for a legal register linearization without trusting event order.

#![forbid(unsafe_code)]

pub mod ndjson;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

pub const FORMAT_HEADER: &str = "HFS_FAILOVER_HISTORY_V1";
pub const FROZEN_FAILOVER_RECONNECT_DEADLINE_TICKS: u64 = 8;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckError(String);

impl CheckError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    fn context(self, context: impl fmt::Display) -> Self {
        Self(format!("{context}: {}", self.0))
    }
}

impl fmt::Display for CheckError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl std::error::Error for CheckError {}

type Result<T> = std::result::Result<T, CheckError>;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Topology {
    TwoOfTwo,
    TwoStorageWitness,
    ThreeVoter,
}

impl Topology {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "two-of-two" => Ok(Self::TwoOfTwo),
            "two-storage-witness" => Ok(Self::TwoStorageWitness),
            "three-voter" => Ok(Self::ThreeVoter),
            _ => Err(CheckError::new(format!("unknown topology {value:?}"))),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::TwoOfTwo => "two-of-two",
            Self::TwoStorageWitness => "two-storage-witness",
            Self::ThreeVoter => "three-voter",
        }
    }

    fn contract(self) -> (u64, u64, u64, bool, &'static str) {
        match self {
            Self::TwoOfTwo => (2, 2, 2, false, "stopped"),
            Self::TwoStorageWitness => (3, 2, 2, true, "electing"),
            Self::ThreeVoter => (3, 3, 2, true, "electing"),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Side {
    Majority,
    Minority,
    Quorumless,
}

impl Side {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "majority" => Ok(Self::Majority),
            "minority" => Ok(Self::Minority),
            "quorumless" => Ok(Self::Quorumless),
            _ => Err(CheckError::new(format!("unknown partition side {value:?}"))),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Callback {
    Healthy,
    Lost,
}

impl Callback {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "healthy" => Ok(Self::Healthy),
            "lost" => Ok(Self::Lost),
            _ => Err(CheckError::new(format!("unknown callback state {value:?}"))),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Outcome {
    Committed,
    ReplyLost,
    Deduplicated,
    RefusedMinority,
    RefusedStopped,
    RefusedStale,
    RefusedCallback,
}

impl Outcome {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "committed" => Ok(Self::Committed),
            "reply-lost" => Ok(Self::ReplyLost),
            "deduplicated" => Ok(Self::Deduplicated),
            "refused-minority" => Ok(Self::RefusedMinority),
            "refused-stopped" => Ok(Self::RefusedStopped),
            "refused-stale" => Ok(Self::RefusedStale),
            "refused-callback" => Ok(Self::RefusedCallback),
            _ => Err(CheckError::new(format!("unknown mutation outcome {value:?}"))),
        }
    }

    fn is_success(self) -> bool {
        matches!(self, Self::Committed | Self::ReplyLost | Self::Deduplicated)
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct RequestKey {
    client: u64,
    sequence: u64,
}

#[derive(Clone, Debug)]
struct Attempt {
    id: String,
    key: RequestKey,
    value: u64,
    invoke: u64,
    finish: u64,
    outcome: Outcome,
    side: Side,
    credential_term: u64,
    callback: Callback,
    from: u64,
    to: u64,
}

#[derive(Clone, Debug)]
struct CacheAttempt {
    client: u64,
    at: u64,
    kind: String,
    side: Side,
    credential_term: u64,
    callback: Callback,
    outcome: String,
    generation: u64,
}

#[derive(Clone, Debug)]
enum Event {
    Partition { at: u64, reachable_mask: u64 },
    CallbackLoss { at: u64, client: u64, side: Side },
    StatusStopped { at: u64, reachable_mask: u64 },
    QuorumRestored { at: u64, reachable_mask: u64 },
    Election { at: u64, term: u64 },
    Reconnect { at: u64, client: u64, term: u64 },
}

#[derive(Clone, Debug)]
struct Metadata {
    case: String,
    topology: Topology,
    voters: u64,
    storage_voters: u64,
    independent_voter_domains: u64,
    quorum: u64,
    failure_mask: u64,
    advertised_majority: bool,
    outage_status: String,
    deadline_ticks: u64,
    quorum_available_at: u64,
    leader_ready_at: u64,
    reconnected_at: u64,
    final_generation: u64,
    final_value: u64,
}

#[derive(Clone, Debug)]
struct History {
    metadata: Metadata,
    events: Vec<Event>,
    attempts: Vec<Attempt>,
    cache_attempts: Vec<CacheAttempt>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoryReport {
    pub case: String,
    pub topology: String,
    pub failure_mask: u64,
    pub logical_mutations: usize,
    pub lost_reply_retries: usize,
    pub refused_mutations: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CorpusReport {
    pub histories: usize,
    pub logical_mutations: usize,
    pub lost_reply_retries: usize,
    pub refused_mutations: usize,
    pub denied_cached_writes: usize,
}

fn parse_fields(text: &str) -> Result<BTreeMap<String, String>> {
    let mut fields = BTreeMap::new();
    for token in text.split_ascii_whitespace() {
        let (key, value) = token
            .split_once('=')
            .ok_or_else(|| CheckError::new(format!("field lacks '=': {token:?}")))?;
        if key.is_empty() || value.is_empty() {
            return Err(CheckError::new(format!("empty field in {token:?}")));
        }
        if fields.insert(key.to_string(), value.to_string()).is_some() {
            return Err(CheckError::new(format!("duplicate field {key:?}")));
        }
    }
    Ok(fields)
}

fn take(fields: &mut BTreeMap<String, String>, name: &str) -> Result<String> {
    fields
        .remove(name)
        .ok_or_else(|| CheckError::new(format!("missing field {name:?}")))
}

fn take_u64(fields: &mut BTreeMap<String, String>, name: &str) -> Result<u64> {
    let value = take(fields, name)?;
    value
        .parse()
        .map_err(|_| CheckError::new(format!("field {name:?} is not u64: {value:?}")))
}

fn take_bool(fields: &mut BTreeMap<String, String>, name: &str) -> Result<bool> {
    match take(fields, name)?.as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        value => Err(CheckError::new(format!(
            "field {name:?} is not boolean: {value:?}"
        ))),
    }
}

fn no_fields(fields: BTreeMap<String, String>) -> Result<()> {
    if fields.is_empty() {
        Ok(())
    } else {
        Err(CheckError::new(format!(
            "unknown fields: {}",
            fields.keys().cloned().collect::<Vec<_>>().join(", ")
        )))
    }
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn parse_metadata(mut fields: BTreeMap<String, String>) -> Result<Metadata> {
    let case = take(&mut fields, "case")?;
    let topology = Topology::parse(&take(&mut fields, "topology")?)?;
    let voters = take_u64(&mut fields, "voters")?;
    let storage_voters = take_u64(&mut fields, "storage-voters")?;
    let independent_voter_domains = take_u64(&mut fields, "independent-voter-domains")?;
    let quorum = take_u64(&mut fields, "quorum")?;
    let failure_mask = take_u64(&mut fields, "failure-mask")?;
    let advertised_majority = take_bool(&mut fields, "advertised-majority")?;
    let outage_status = take(&mut fields, "outage-status")?;
    let deadline_ticks = take_u64(&mut fields, "deadline-ticks")?;
    let quorum_available_at = take_u64(&mut fields, "quorum-available-at")?;
    let leader_ready_at = take_u64(&mut fields, "leader-ready-at")?;
    let reconnected_at = take_u64(&mut fields, "reconnected-at")?;
    let final_generation = take_u64(&mut fields, "final-generation")?;
    let final_value = take_u64(&mut fields, "final-value")?;
    no_fields(fields)?;
    if !valid_identifier(&case) {
        return Err(CheckError::new("case is not a bounded identifier"));
    }
    Ok(Metadata {
        case,
        topology,
        voters,
        storage_voters,
        independent_voter_domains,
        quorum,
        failure_mask,
        advertised_majority,
        outage_status,
        deadline_ticks,
        quorum_available_at,
        leader_ready_at,
        reconnected_at,
        final_generation,
        final_value,
    })
}

fn parse_attempt(mut fields: BTreeMap<String, String>) -> Result<Attempt> {
    let id = take(&mut fields, "id")?;
    let key = RequestKey {
        client: take_u64(&mut fields, "client")?,
        sequence: take_u64(&mut fields, "sequence")?,
    };
    let value = take_u64(&mut fields, "value")?;
    let invoke = take_u64(&mut fields, "invoke")?;
    let finish = take_u64(&mut fields, "finish")?;
    let outcome = Outcome::parse(&take(&mut fields, "outcome")?)?;
    let side = Side::parse(&take(&mut fields, "side")?)?;
    let credential_term = take_u64(&mut fields, "credential-term")?;
    let callback = Callback::parse(&take(&mut fields, "callback")?)?;
    let from = take_u64(&mut fields, "from")?;
    let to = take_u64(&mut fields, "to")?;
    no_fields(fields)?;
    if !valid_identifier(&id) || key.client == 0 || key.sequence == 0 || invoke >= finish {
        return Err(CheckError::new("invalid attempt identity or interval"));
    }
    Ok(Attempt {
        id,
        key,
        value,
        invoke,
        finish,
        outcome,
        side,
        credential_term,
        callback,
        from,
        to,
    })
}

fn parse_cache_attempt(mut fields: BTreeMap<String, String>) -> Result<CacheAttempt> {
    let attempt = CacheAttempt {
        client: take_u64(&mut fields, "client")?,
        at: take_u64(&mut fields, "at")?,
        kind: take(&mut fields, "kind")?,
        side: Side::parse(&take(&mut fields, "side")?)?,
        credential_term: take_u64(&mut fields, "credential-term")?,
        callback: Callback::parse(&take(&mut fields, "callback")?)?,
        outcome: take(&mut fields, "outcome")?,
        generation: take_u64(&mut fields, "generation")?,
    };
    no_fields(fields)?;
    Ok(attempt)
}

fn parse_event(mut fields: BTreeMap<String, String>) -> Result<Event> {
    let kind = take(&mut fields, "kind")?;
    let at = take_u64(&mut fields, "at")?;
    let event = match kind.as_str() {
        "partition" => Event::Partition {
            at,
            reachable_mask: take_u64(&mut fields, "reachable-mask")?,
        },
        "callback-loss" => Event::CallbackLoss {
            at,
            client: take_u64(&mut fields, "client")?,
            side: Side::parse(&take(&mut fields, "side")?)?,
        },
        "status-stopped" => Event::StatusStopped {
            at,
            reachable_mask: take_u64(&mut fields, "reachable-mask")?,
        },
        "quorum-restored" => Event::QuorumRestored {
            at,
            reachable_mask: take_u64(&mut fields, "reachable-mask")?,
        },
        "election" => Event::Election {
            at,
            term: take_u64(&mut fields, "term")?,
        },
        "reconnect" => Event::Reconnect {
            at,
            client: take_u64(&mut fields, "client")?,
            term: take_u64(&mut fields, "term")?,
        },
        _ => return Err(CheckError::new(format!("unknown event kind {kind:?}"))),
    };
    no_fields(fields)?;
    Ok(event)
}

fn parse_history(text: &str) -> Result<History> {
    if text.len() > 1024 * 1024 {
        return Err(CheckError::new("history exceeds one MiB"));
    }
    let mut lines = text.lines();
    if lines.next() != Some(FORMAT_HEADER) {
        return Err(CheckError::new("missing exact history format header"));
    }

    let mut metadata_fields = BTreeMap::new();
    let mut events = Vec::new();
    let mut attempts = Vec::new();
    let mut cache_attempts = Vec::new();
    let mut records_started = false;
    for (offset, line) in lines.enumerate() {
        let line_number = offset + 2;
        if line.is_empty() {
            return Err(CheckError::new("blank lines are forbidden").context(line_number));
        }
        let parsed = if let Some(rest) = line.strip_prefix("meta ") {
            if records_started {
                return Err(CheckError::new("metadata follows a record").context(line_number));
            }
            let mut fields = parse_fields(rest).map_err(|error| error.context(line_number))?;
            if fields.len() != 1 {
                return Err(CheckError::new("metadata line must have one field").context(line_number));
            }
            let (key, value) = fields.pop_first().expect("one metadata field");
            if metadata_fields.insert(key.clone(), value).is_some() {
                return Err(CheckError::new(format!("duplicate metadata {key:?}")).context(line_number));
            }
            Ok(())
        } else if let Some(rest) = line.strip_prefix("event ") {
            records_started = true;
            events.push(parse_event(parse_fields(rest)?)?);
            Ok(())
        } else if let Some(rest) = line.strip_prefix("attempt ") {
            records_started = true;
            attempts.push(parse_attempt(parse_fields(rest)?)?);
            Ok(())
        } else if let Some(rest) = line.strip_prefix("cache ") {
            records_started = true;
            cache_attempts.push(parse_cache_attempt(parse_fields(rest)?)?);
            Ok(())
        } else {
            Err(CheckError::new("unknown history line type"))
        };
        parsed.map_err(|error: CheckError| error.context(line_number))?;
    }
    if !text.ends_with('\n') {
        return Err(CheckError::new("history must end with a newline"));
    }
    if attempts.is_empty() {
        return Err(CheckError::new("history contains no mutation attempts"));
    }
    Ok(History {
        metadata: parse_metadata(metadata_fields)?,
        events,
        attempts,
        cache_attempts,
    })
}

fn one<T, F>(events: &[Event], description: &str, select: F) -> Result<T>
where
    F: Fn(&Event) -> Option<T>,
{
    let values: Vec<T> = events.iter().filter_map(select).collect();
    if values.len() != 1 {
        return Err(CheckError::new(format!(
            "expected exactly one {description}, found {}",
            values.len()
        )));
    }
    Ok(values.into_iter().next().expect("one value"))
}

#[derive(Clone, Debug)]
struct LogicalMutation {
    id: String,
    key: RequestKey,
    value: u64,
    from: u64,
    to: u64,
    start: u64,
    end: u64,
    primary_count: usize,
    lost_count: usize,
    dedup_count: usize,
}

fn collect_logical_mutations(attempts: &[Attempt], election_at: u64, term: u64) -> Result<Vec<LogicalMutation>> {
    let mut groups: BTreeMap<RequestKey, LogicalMutation> = BTreeMap::new();
    for attempt in attempts.iter().filter(|attempt| attempt.outcome.is_success()) {
        if attempt.side != Side::Majority || attempt.callback != Callback::Healthy {
            return Err(CheckError::new("a successful attempt used minority or lost-callback authority"));
        }
        if attempt.to != attempt.from.checked_add(1).ok_or_else(|| CheckError::new("generation overflow"))? {
            return Err(CheckError::new("a successful mutation did not advance one generation"));
        }
        let current_term = if attempt.invoke >= election_at { term } else { 1 };
        if attempt.outcome != Outcome::Deduplicated && attempt.credential_term != current_term {
            return Err(CheckError::new("a new commit used a stale leadership term"));
        }
        let group = groups.entry(attempt.key).or_insert_with(|| LogicalMutation {
            id: attempt.id.clone(),
            key: attempt.key,
            value: attempt.value,
            from: attempt.from,
            to: attempt.to,
            start: attempt.invoke,
            end: attempt.finish,
            primary_count: 0,
            lost_count: 0,
            dedup_count: 0,
        });
        if group.id != attempt.id
            || group.value != attempt.value
            || group.from != attempt.from
            || group.to != attempt.to
        {
            return Err(CheckError::new("a request ID retried with conflicting bytes or result"));
        }
        group.start = group.start.min(attempt.invoke);
        group.end = group.end.max(attempt.finish);
        match attempt.outcome {
            Outcome::Committed => group.primary_count += 1,
            Outcome::ReplyLost => {
                group.primary_count += 1;
                group.lost_count += 1;
            }
            Outcome::Deduplicated => group.dedup_count += 1,
            _ => unreachable!("success filter"),
        }
    }
    let operations: Vec<_> = groups.into_values().collect();
    if operations.is_empty() {
        return Err(CheckError::new("history has no committed logical mutation"));
    }
    for operation in &operations {
        if operation.primary_count != 1 {
            return Err(CheckError::new(format!(
                "request {:?} has {} primary transitions",
                operation.key, operation.primary_count
            )));
        }
        if (operation.lost_count == 1) != (operation.dedup_count >= 1) {
            return Err(CheckError::new("lost reply is not paired with exact deduplication"));
        }
    }
    Ok(operations)
}

fn linearizable(operations: &[LogicalMutation], final_generation: u64, final_value: u64) -> bool {
    if operations.len() > 63 {
        return false;
    }
    let mut predecessors = vec![0_u64; operations.len()];
    for (right, candidate) in operations.iter().enumerate() {
        for (left, predecessor) in operations.iter().enumerate() {
            if predecessor.end < candidate.start {
                predecessors[right] |= 1_u64 << left;
            }
        }
    }
    fn search(
        operations: &[LogicalMutation],
        predecessors: &[u64],
        used: u64,
        generation: u64,
        value: u64,
        final_generation: u64,
        final_value: u64,
    ) -> bool {
        if used.count_ones() as usize == operations.len() {
            return generation == final_generation && value == final_value;
        }
        for (index, operation) in operations.iter().enumerate() {
            let bit = 1_u64 << index;
            if used & bit != 0
                || predecessors[index] & !used != 0
                || operation.from != generation
                || operation.to != generation + 1
            {
                continue;
            }
            if search(
                operations,
                predecessors,
                used | bit,
                operation.to,
                operation.value,
                final_generation,
                final_value,
            ) {
                return true;
            }
        }
        false
    }
    search(
        operations,
        &predecessors,
        0,
        0,
        0,
        final_generation,
        final_value,
    )
}

fn check_parsed(history: &History) -> Result<HistoryReport> {
    let metadata = &history.metadata;
    let (voters, storage_voters, quorum, advertised, outage_status) =
        metadata.topology.contract();
    if (metadata.voters, metadata.storage_voters, metadata.quorum)
        != (voters, storage_voters, quorum)
        || metadata.independent_voter_domains != voters
        || metadata.advertised_majority != advertised
        || metadata.outage_status != outage_status
    {
        return Err(CheckError::new("metadata contradicts the frozen topology contract"));
    }
    if metadata.deadline_ticks != FROZEN_FAILOVER_RECONNECT_DEADLINE_TICKS {
        return Err(CheckError::new("history changed the frozen failover/reconnection deadline"));
    }
    if voters == 0 || voters > 63 || metadata.failure_mask.count_ones() != 1 {
        return Err(CheckError::new("failure mask is not one bounded voter"));
    }
    let full_mask = (1_u64 << voters) - 1;
    if metadata.failure_mask & !full_mask != 0 {
        return Err(CheckError::new("failure mask names a voter outside the topology"));
    }
    let survivor_mask = full_mask ^ metadata.failure_mask;

    let partition = one(&history.events, "partition", |event| match event {
        Event::Partition { at, reachable_mask } => Some((*at, *reachable_mask)),
        _ => None,
    })?;
    let callback_loss = one(&history.events, "callback loss", |event| match event {
        Event::CallbackLoss { at, client, side } => Some((*at, *client, *side)),
        _ => None,
    })?;
    let election = one(&history.events, "election", |event| match event {
        Event::Election { at, term } => Some((*at, *term)),
        _ => None,
    })?;
    let reconnect = one(&history.events, "reconnect", |event| match event {
        Event::Reconnect { at, client, term } => Some((*at, *client, *term)),
        _ => None,
    })?;
    if partition.1 != survivor_mask || callback_loss.0 < partition.0 {
        return Err(CheckError::new("partition/callback events do not match the failed voter"));
    }
    if election != (metadata.leader_ready_at, 2)
        || reconnect != (metadata.reconnected_at, callback_loss.1, election.1)
        || metadata.leader_ready_at < metadata.quorum_available_at
        || metadata.reconnected_at < metadata.leader_ready_at
        || metadata.reconnected_at - metadata.quorum_available_at > metadata.deadline_ticks
    {
        return Err(CheckError::new("majority election or client reconnection exceeded its bound"));
    }

    let stopped: Vec<_> = history
        .events
        .iter()
        .filter_map(|event| match event {
            Event::StatusStopped { at, reachable_mask } => Some((*at, *reachable_mask)),
            _ => None,
        })
        .collect();
    let restored: Vec<_> = history
        .events
        .iter()
        .filter_map(|event| match event {
            Event::QuorumRestored { at, reachable_mask } => Some((*at, *reachable_mask)),
            _ => None,
        })
        .collect();
    let survivor_count = survivor_mask.count_ones() as u64;
    if metadata.topology == Topology::TwoOfTwo {
        if survivor_count >= quorum
            || stopped != [(partition.0, survivor_mask)]
            || restored != [(metadata.quorum_available_at, full_mask)]
        {
            return Err(CheckError::new("2/2 quorum loss did not report stopped then full restoration"));
        }
    } else if survivor_count < quorum
        || metadata.quorum_available_at != partition.0
        || !stopped.is_empty()
        || !restored.is_empty()
    {
        return Err(CheckError::new("advertised three-voter majority did not remain available"));
    }

    if history.cache_attempts.len() != 1 {
        return Err(CheckError::new("history must contain one cached-write attempt after callback loss"));
    }
    let cache = &history.cache_attempts[0];
    let expected_side = if advertised { Side::Minority } else { Side::Quorumless };
    if cache.client != callback_loss.1
        || callback_loss.2 != expected_side
        || cache.at < callback_loss.0
        || cache.at >= reconnect.0
        || cache.kind != "write"
        || cache.side != expected_side
        || cache.credential_term != 1
        || cache.callback != Callback::Lost
        || cache.outcome != "denied-callback"
        || cache.generation != 2
    {
        return Err(CheckError::new("callback loss permitted cached write access"));
    }

    let mut refusals = 0;
    let mut refused_minority = 0;
    let mut refused_stopped = 0;
    let mut refused_stale = 0;
    let mut refused_callback = 0;
    let mut post_recovery_minority = 0;
    for attempt in history.attempts.iter().filter(|attempt| !attempt.outcome.is_success()) {
        refusals += 1;
        if attempt.from != attempt.to || attempt.to > metadata.final_generation {
            return Err(CheckError::new("a refused attempt changed or invented state"));
        }
        match attempt.outcome {
            Outcome::RefusedMinority => {
                refused_minority += 1;
                if attempt.invoke >= reconnect.0 {
                    post_recovery_minority += 1;
                }
                if !advertised || attempt.side != Side::Minority || attempt.invoke < partition.0 {
                    return Err(CheckError::new("minority refusal is on the wrong partition side"));
                }
            }
            Outcome::RefusedStopped => {
                refused_stopped += 1;
                if metadata.topology != Topology::TwoOfTwo
                    || attempt.side != Side::Quorumless
                    || attempt.invoke < partition.0
                    || attempt.finish > metadata.quorum_available_at
                {
                    return Err(CheckError::new("stopped refusal is outside the 2/2 quorum outage"));
                }
            }
            Outcome::RefusedStale => {
                refused_stale += 1;
                if attempt.side != Side::Majority
                    || attempt.callback != Callback::Healthy
                    || attempt.invoke < election.0
                    || attempt.credential_term >= election.1
                {
                    return Err(CheckError::new("stale credential was not fenced by the new term"));
                }
            }
            Outcome::RefusedCallback => {
                refused_callback += 1;
                if attempt.side != Side::Majority
                    || attempt.callback != Callback::Lost
                    || attempt.invoke < election.0
                    || attempt.finish > reconnect.0
                {
                    return Err(CheckError::new("callback refusal is outside the disconnected interval"));
                }
            }
            _ => unreachable!("refusal filter"),
        }
    }
    if refused_stale != 1 || refused_callback != 1
        || (advertised
            && (refused_minority != 2
                || post_recovery_minority != 1
                || refused_stopped != 0))
        || (!advertised && (refused_stopped != 1 || refused_minority != 0))
    {
        return Err(CheckError::new("history lacks an exact required refusal class"));
    }

    let operations = collect_logical_mutations(&history.attempts, election.0, election.1)?;
    let lost_reply_retries = operations.iter().filter(|operation| operation.lost_count == 1).count();
    if operations.len() != 4 || lost_reply_retries != 1 {
        return Err(CheckError::new("history lacks the frozen nonempty lost-reply/concurrency workload"));
    }
    let overlaps = operations.iter().enumerate().any(|(left_index, left)| {
        operations.iter().skip(left_index + 1).any(|right| {
            left.start < right.end && right.start < left.end
        })
    });
    if !overlaps {
        return Err(CheckError::new("history contains no overlapping logical mutations"));
    }
    if !linearizable(&operations, metadata.final_generation, metadata.final_value) {
        return Err(CheckError::new("nonempty mutation history has no legal linearization"));
    }

    Ok(HistoryReport {
        case: metadata.case.clone(),
        topology: metadata.topology.name().to_string(),
        failure_mask: metadata.failure_mask,
        logical_mutations: operations.len(),
        lost_reply_retries,
        refused_mutations: refusals,
    })
}

pub fn check_history(text: &str) -> Result<HistoryReport> {
    let history = parse_history(text)?;
    check_parsed(&history).map_err(|error| error.context(&history.metadata.case))
}

pub fn check_files(paths: &[PathBuf]) -> Result<CorpusReport> {
    if paths.is_empty() {
        return Err(CheckError::new("no history files supplied"));
    }
    let mut reports = Vec::new();
    let mut cases = BTreeSet::new();
    for path in paths {
        let bytes = fs::read(path)
            .map_err(|error| CheckError::new(format!("read {}: {error}", path.display())))?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|error| CheckError::new(format!("{} is not UTF-8: {error}", path.display())))?;
        let report = check_history(text).map_err(|error| error.context(path.display()))?;
        if !cases.insert(report.case.clone()) {
            return Err(CheckError::new(format!("duplicate corpus case {:?}", report.case)));
        }
        reports.push(report);
    }

    let actual: BTreeSet<_> = reports
        .iter()
        .map(|report| (report.topology.as_str(), report.failure_mask))
        .collect();
    let expected = BTreeSet::from([
        ("two-of-two", 1),
        ("two-of-two", 2),
        ("two-storage-witness", 1),
        ("two-storage-witness", 2),
        ("two-storage-witness", 4),
        ("three-voter", 1),
        ("three-voter", 2),
        ("three-voter", 4),
    ]);
    if actual != expected || reports.len() != expected.len() {
        return Err(CheckError::new("corpus does not cover each single-voter failure in every Community mode"));
    }
    Ok(CorpusReport {
        histories: reports.len(),
        logical_mutations: reports.iter().map(|report| report.logical_mutations).sum(),
        lost_reply_retries: reports.iter().map(|report| report.lost_reply_retries).sum(),
        refused_mutations: reports.iter().map(|report| report.refused_mutations).sum(),
        denied_cached_writes: reports.len(),
    })
}

pub fn history_paths(arguments: &[String]) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for argument in arguments {
        let path = Path::new(argument);
        if path.is_dir() {
            for entry in fs::read_dir(path)
                .map_err(|error| CheckError::new(format!("read {}: {error}", path.display())))?
            {
                let candidate = entry
                    .map_err(|error| CheckError::new(format!("read {} entry: {error}", path.display())))?
                    .path();
                if candidate.extension().and_then(|value| value.to_str()) == Some("history") {
                    paths.push(candidate);
                }
            }
        } else {
            paths.push(path.to_path_buf());
        }
    }
    paths.sort();
    paths.dedup();
    if paths.is_empty() {
        return Err(CheckError::new("no .history inputs found"));
    }
    Ok(paths)
}
