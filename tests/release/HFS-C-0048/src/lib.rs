//! Independent real-time linearizability checker for namespace histories.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

pub const FORMAT_HEADER: &str = "HFS_NAMESPACE_HISTORY_V1";
const MAX_HISTORY_BYTES: usize = 64 * 1024;
const MAX_OPERATIONS: usize = 64;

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
pub enum Kind {
    Create,
    Rename,
    Link,
    Unlink,
}

impl Kind {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "create" => Ok(Self::Create),
            "rename" => Ok(Self::Rename),
            "link" => Ok(Self::Link),
            "unlink" => Ok(Self::Unlink),
            _ => Err(CheckError::new(format!("unknown operation {value:?}"))),
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Rename => "rename",
            Self::Link => "link",
            Self::Unlink => "unlink",
        }
    }

    const fn all() -> [Self; 4] {
        [Self::Create, Self::Rename, Self::Link, Self::Unlink]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Observed {
    Ok,
    Exists,
    Noent,
    Unavailable,
    Lost,
}

impl Observed {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "ok" => Ok(Self::Ok),
            "exists" => Ok(Self::Exists),
            "noent" => Ok(Self::Noent),
            "unavailable" => Ok(Self::Unavailable),
            "lost" => Ok(Self::Lost),
            _ => Err(CheckError::new(format!("unknown result {value:?}"))),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Steady,
    Election,
    Minority,
}

impl Phase {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "steady" => Ok(Self::Steady),
            "election" => Ok(Self::Election),
            "minority" => Ok(Self::Minority),
            _ => Err(CheckError::new(format!("unknown phase {value:?}"))),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Fingerprint {
    kind: Kind,
    path: String,
    target: Option<String>,
    inode: Option<u64>,
}

#[derive(Clone, Debug)]
struct Operation {
    call: String,
    request: String,
    fingerprint: Fingerprint,
    invoke: u64,
    respond: u64,
    observed: Observed,
    phase: Phase,
    retry: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EventKind {
    ElectionStart,
    ElectionCommit,
    PartitionStart,
    PartitionHeal,
}

#[derive(Clone, Copy, Debug)]
struct Event {
    kind: EventKind,
    at: u64,
}

#[derive(Clone, Debug)]
struct History {
    id: String,
    operation: Kind,
    initial: BTreeMap<String, u64>,
    final_state: BTreeMap<String, u64>,
    events: Vec<Event>,
    operations: Vec<Operation>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Namespace {
    entries: BTreeMap<String, u64>,
    requests: BTreeMap<String, (Fingerprint, Observed)>,
}

impl Namespace {
    fn new(entries: BTreeMap<String, u64>) -> Self {
        Self {
            entries,
            requests: BTreeMap::new(),
        }
    }

    fn apply(&self, operation: &Operation) -> Option<(Self, bool)> {
        if let Some((fingerprint, result)) = self.requests.get(&operation.request) {
            if fingerprint != &operation.fingerprint || operation.observed == Observed::Lost {
                return None;
            }
            return (*result == operation.observed).then(|| (self.clone(), true));
        }

        let mut next = self.clone();
        let result = if operation.phase != Phase::Steady {
            Observed::Unavailable
        } else {
            next.execute(&operation.fingerprint)
        };
        if operation.observed != Observed::Lost && operation.observed != result {
            return None;
        }
        next.requests.insert(
            operation.request.clone(),
            (operation.fingerprint.clone(), result),
        );
        Some((next, false))
    }

    fn execute(&mut self, operation: &Fingerprint) -> Observed {
        match operation.kind {
            Kind::Create => {
                if self.entries.contains_key(&operation.path) {
                    Observed::Exists
                } else {
                    self.entries
                        .insert(operation.path.clone(), operation.inode.expect("validated inode"));
                    Observed::Ok
                }
            }
            Kind::Rename => {
                let Some(inode) = self.entries.remove(&operation.path) else {
                    return Observed::Noent;
                };
                self.entries
                    .insert(operation.target.as_ref().expect("validated target").clone(), inode);
                Observed::Ok
            }
            Kind::Link => {
                let Some(inode) = self.entries.get(&operation.path).copied() else {
                    return Observed::Noent;
                };
                let target = operation.target.as_ref().expect("validated target");
                if self.entries.contains_key(target) {
                    Observed::Exists
                } else {
                    self.entries.insert(target.clone(), inode);
                    Observed::Ok
                }
            }
            Kind::Unlink => {
                if self.entries.remove(&operation.path).is_some() {
                    Observed::Ok
                } else {
                    Observed::Noent
                }
            }
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Coverage {
    pub successful: bool,
    pub failed: bool,
    pub concurrent: bool,
    pub retry_after_lost_reply: bool,
    pub election: bool,
    pub partition: bool,
}

impl Coverage {
    fn complete(&self) -> bool {
        self.successful
            && self.failed
            && self.concurrent
            && self.retry_after_lost_reply
            && self.election
            && self.partition
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoryReport {
    pub id: String,
    pub operation: Kind,
    pub attempts: usize,
    pub logical_requests: usize,
    pub linearization: Vec<String>,
    pub coverage: Coverage,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CorpusReport {
    pub histories: Vec<HistoryReport>,
}

impl CorpusReport {
    pub fn to_json(&self) -> String {
        let mut output = String::from(
            "{\n  \"schema_version\": 1,\n  \"checker\": \"harnessfs-namespace-linearizability\",\n  \"independent_model\": \"sequential-path-inode-v1\",\n  \"all_histories_accepted\": true,\n",
        );
        output.push_str(&format!("  \"history_count\": {},\n", self.histories.len()));
        output.push_str("  \"required_cases\": [\"successful\", \"failed\", \"concurrent\", \"retry-after-lost-reply\", \"election\", \"partition\"],\n");
        output.push_str("  \"histories\": [\n");
        for (index, history) in self.histories.iter().enumerate() {
            let comma = if index + 1 == self.histories.len() { "" } else { "," };
            let trace = history
                .linearization
                .iter()
                .map(|call| format!("\"{}\"", json_escape(call)))
                .collect::<Vec<_>>()
                .join(", ");
            output.push_str(&format!(
                "    {{\"id\": \"{}\", \"operation\": \"{}\", \"attempts\": {}, \"logical_requests\": {}, \"accepted\": true, \"coverage_complete\": true, \"linearization\": [{}]}}{}\n",
                json_escape(&history.id),
                history.operation.name(),
                history.attempts,
                history.logical_requests,
                trace,
                comma
            ));
        }
        output.push_str("  ],\n  \"operation_coverage\": {\n");
        for (index, kind) in Kind::all().iter().enumerate() {
            let comma = if index == 3 { "" } else { "," };
            output.push_str(&format!(
                "    \"{}\": {{\"successful\": true, \"failed\": true, \"concurrent\": true, \"retry_after_lost_reply\": true, \"election\": true, \"partition\": true}}{}\n",
                kind.name(), comma
            ));
        }
        output.push_str("  }\n}");
        output
    }
}

fn json_escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn parse_fields(text: &str) -> Result<BTreeMap<String, String>> {
    let mut fields = BTreeMap::new();
    for token in text.split_ascii_whitespace() {
        let (key, value) = token
            .split_once('=')
            .ok_or_else(|| CheckError::new(format!("field lacks '=': {token:?}")))?;
        if key.is_empty() || value.is_empty() || fields.insert(key.into(), value.into()).is_some() {
            return Err(CheckError::new(format!("empty or duplicate field: {token:?}")));
        }
    }
    Ok(fields)
}

fn take(fields: &mut BTreeMap<String, String>, key: &str) -> Result<String> {
    fields
        .remove(key)
        .ok_or_else(|| CheckError::new(format!("missing field {key:?}")))
}

fn take_u64(fields: &mut BTreeMap<String, String>, key: &str) -> Result<u64> {
    let value = take(fields, key)?;
    value
        .parse()
        .map_err(|_| CheckError::new(format!("field {key:?} is not u64: {value:?}")))
}

fn take_bool(fields: &mut BTreeMap<String, String>, key: &str) -> Result<bool> {
    match take(fields, key)?.as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        value => Err(CheckError::new(format!("field is not boolean: {value:?}"))),
    }
}

fn finish_fields(fields: BTreeMap<String, String>) -> Result<()> {
    if fields.is_empty() {
        Ok(())
    } else {
        Err(CheckError::new(format!(
            "unknown fields: {}",
            fields.keys().cloned().collect::<Vec<_>>().join(", ")
        )))
    }
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 80
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn valid_path(value: &str) -> bool {
    value.starts_with('/')
        && value.len() <= 256
        && value.len() > 1
        && !value.contains("//")
        && !value.split('/').any(|part| part == "." || part == "..")
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.')
        })
}

fn parse_entry(mut fields: BTreeMap<String, String>) -> Result<(String, u64)> {
    let path = take(&mut fields, "path")?;
    let inode = take_u64(&mut fields, "inode")?;
    finish_fields(fields)?;
    if !valid_path(&path) || inode == 0 {
        return Err(CheckError::new("invalid path/inode entry"));
    }
    Ok((path, inode))
}

fn parse_event(mut fields: BTreeMap<String, String>) -> Result<Event> {
    let kind = match take(&mut fields, "kind")?.as_str() {
        "election-start" => EventKind::ElectionStart,
        "election-commit" => EventKind::ElectionCommit,
        "partition-start" => EventKind::PartitionStart,
        "partition-heal" => EventKind::PartitionHeal,
        value => return Err(CheckError::new(format!("unknown event {value:?}"))),
    };
    let at = take_u64(&mut fields, "at")?;
    finish_fields(fields)?;
    Ok(Event { kind, at })
}

fn parse_operation(mut fields: BTreeMap<String, String>) -> Result<Operation> {
    let call = take(&mut fields, "call")?;
    let request = take(&mut fields, "request")?;
    let kind = Kind::parse(&take(&mut fields, "kind")?)?;
    let path = take(&mut fields, "path")?;
    let target_value = take(&mut fields, "target")?;
    let inode_value = take(&mut fields, "inode")?;
    let invoke = take_u64(&mut fields, "invoke")?;
    let respond = take_u64(&mut fields, "respond")?;
    let observed = Observed::parse(&take(&mut fields, "result")?)?;
    let phase = Phase::parse(&take(&mut fields, "phase")?)?;
    let retry = take_bool(&mut fields, "retry")?;
    finish_fields(fields)?;

    let target = (target_value != "-").then_some(target_value);
    let inode = if inode_value == "-" {
        None
    } else {
        Some(
            inode_value
                .parse()
                .map_err(|_| CheckError::new("inode is not u64 or '-'"))?,
        )
    };
    if !valid_id(&call)
        || !valid_id(&request)
        || !valid_path(&path)
        || invoke >= respond
        || target.as_ref().is_some_and(|value| !valid_path(value))
        || inode == Some(0)
    {
        return Err(CheckError::new("invalid operation identity, path, or interval"));
    }
    let shape_valid = match kind {
        Kind::Create => target.is_none() && inode.is_some(),
        Kind::Rename | Kind::Link => target.is_some() && inode.is_none(),
        Kind::Unlink => target.is_none() && inode.is_none(),
    };
    if !shape_valid || (observed == Observed::Lost && retry) {
        return Err(CheckError::new("invalid operation arguments or lost-retry marker"));
    }
    if phase == Phase::Steady && observed == Observed::Unavailable
        || phase != Phase::Steady && observed != Observed::Unavailable
    {
        return Err(CheckError::new("phase/result mismatch"));
    }
    Ok(Operation {
        call,
        request,
        fingerprint: Fingerprint {
            kind,
            path,
            target,
            inode,
        },
        invoke,
        respond,
        observed,
        phase,
        retry,
    })
}

fn event_time(events: &[Event], kind: EventKind) -> Result<u64> {
    let matches = events
        .iter()
        .filter(|event| event.kind == kind)
        .map(|event| event.at)
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err(CheckError::new(format!("expected exactly one {kind:?}")));
    }
    Ok(matches[0])
}

fn within(operation: &Operation, start: u64, end: u64) -> bool {
    start <= operation.invoke && operation.respond <= end
}

fn validate_history(history: &History) -> Result<Coverage> {
    if history.operations.is_empty() || history.operations.len() > MAX_OPERATIONS {
        return Err(CheckError::new("history operation count is out of bounds"));
    }
    let election_start = event_time(&history.events, EventKind::ElectionStart)?;
    let election_commit = event_time(&history.events, EventKind::ElectionCommit)?;
    let partition_start = event_time(&history.events, EventKind::PartitionStart)?;
    let partition_heal = event_time(&history.events, EventKind::PartitionHeal)?;
    if election_start >= election_commit || partition_start >= partition_heal {
        return Err(CheckError::new("fault interval is empty or reversed"));
    }

    let mut calls = BTreeSet::new();
    let mut requests: BTreeMap<&str, Vec<&Operation>> = BTreeMap::new();
    for operation in &history.operations {
        if operation.fingerprint.kind != history.operation {
            return Err(CheckError::new("history mixes operation kinds"));
        }
        if !calls.insert(operation.call.as_str()) {
            return Err(CheckError::new("duplicate call id"));
        }
        match operation.phase {
            Phase::Election if !within(operation, election_start, election_commit) => {
                return Err(CheckError::new("election attempt is outside election"));
            }
            Phase::Minority if !within(operation, partition_start, partition_heal) => {
                return Err(CheckError::new("minority attempt is outside partition"));
            }
            Phase::Steady
                if within(operation, election_start, election_commit)
                    || within(operation, partition_start, partition_heal) =>
            {
                return Err(CheckError::new("steady attempt overlaps a fault interval"));
            }
            _ => {}
        }
        requests
            .entry(operation.request.as_str())
            .or_default()
            .push(operation);
    }

    let mut retry_after_lost_reply = false;
    for attempts in requests.values() {
        match attempts.as_slice() {
            [_] => {
                if attempts[0].retry || attempts[0].observed == Observed::Lost {
                    return Err(CheckError::new("unpaired retry or lost reply"));
                }
            }
            [lost, retry]
                if lost.observed == Observed::Lost
                    && !lost.retry
                    && retry.retry
                    && lost.respond < retry.invoke
                    && lost.fingerprint == retry.fingerprint =>
            {
                retry_after_lost_reply = true;
            }
            _ => return Err(CheckError::new("invalid request retry sequence")),
        }
    }

    let concurrent = history.operations.iter().enumerate().any(|(index, left)| {
        history.operations.iter().skip(index + 1).any(|right| {
            left.request != right.request
                && left.invoke < right.respond
                && right.invoke < left.respond
        })
    });
    let coverage = Coverage {
        successful: history
            .operations
            .iter()
            .any(|operation| operation.observed == Observed::Ok && !operation.retry),
        failed: history.operations.iter().any(|operation| {
            matches!(operation.observed, Observed::Exists | Observed::Noent)
        }),
        concurrent,
        retry_after_lost_reply,
        election: history
            .operations
            .iter()
            .any(|operation| operation.phase == Phase::Election),
        partition: history
            .operations
            .iter()
            .any(|operation| operation.phase == Phase::Minority),
    };
    if !coverage.complete() {
        return Err(CheckError::new(format!(
            "{} history lacks required coverage: {coverage:?}",
            history.operation.name()
        )));
    }
    Ok(coverage)
}

fn eligible(index: usize, operations: &[Operation], remaining: &[bool]) -> bool {
    !operations.iter().enumerate().any(|(other, predecessor)| {
        other != index && remaining[other] && predecessor.respond <= operations[index].invoke
    })
}

fn search(
    operations: &[Operation],
    final_state: &BTreeMap<String, u64>,
    state: Namespace,
    remaining: &mut [bool],
    trace: &mut Vec<String>,
) -> bool {
    if remaining.iter().all(|pending| !pending) {
        return &state.entries == final_state;
    }

    for index in 0..operations.len() {
        if !remaining[index] || !eligible(index, operations, remaining) {
            continue;
        }
        let operation = &operations[index];
        remaining[index] = false;

        if let Some((next, deduplicated)) = state.apply(operation) {
            trace.push(if deduplicated {
                format!("{}:deduplicated", operation.call)
            } else if operation.observed == Observed::Lost {
                format!("{}:applied-reply-lost", operation.call)
            } else {
                operation.call.clone()
            });
            if search(operations, final_state, next, remaining, trace) {
                return true;
            }
            trace.pop();
        }

        if operation.observed == Observed::Lost {
            trace.push(format!("{}:not-applied", operation.call));
            if search(
                operations,
                final_state,
                state.clone(),
                remaining,
                trace,
            ) {
                return true;
            }
            trace.pop();
        }
        remaining[index] = true;
    }
    false
}

fn check_parsed(history: &History) -> Result<HistoryReport> {
    let coverage = validate_history(history)?;
    let mut remaining = vec![true; history.operations.len()];
    let mut linearization = Vec::new();
    if !search(
        &history.operations,
        &history.final_state,
        Namespace::new(history.initial.clone()),
        &mut remaining,
        &mut linearization,
    ) {
        return Err(CheckError::new("no legal real-time namespace linearization"));
    }
    Ok(HistoryReport {
        id: history.id.clone(),
        operation: history.operation,
        attempts: history.operations.len(),
        logical_requests: history
            .operations
            .iter()
            .map(|operation| operation.request.as_str())
            .collect::<BTreeSet<_>>()
            .len(),
        linearization,
        coverage,
    })
}

fn parse_history(text: &str) -> Result<History> {
    if text.is_empty() || text.len() > MAX_HISTORY_BYTES {
        return Err(CheckError::new("history size is empty or exceeds bound"));
    }
    let mut lines = text.lines();
    if lines.next() != Some(FORMAT_HEADER) {
        return Err(CheckError::new("missing namespace history header"));
    }
    let mut id = None;
    let mut operation = None;
    let mut initial = BTreeMap::new();
    let mut final_state = BTreeMap::new();
    let mut events = Vec::new();
    let mut operations = Vec::new();
    for (offset, raw_line) in lines.enumerate() {
        if raw_line.is_empty() || raw_line.trim() != raw_line {
            return Err(CheckError::new(format!("invalid blank/whitespace line {}", offset + 2)));
        }
        let (record, rest) = raw_line
            .split_once(' ')
            .ok_or_else(|| CheckError::new(format!("record lacks fields at line {}", offset + 2)))?;
        let fields = parse_fields(rest).map_err(|error| error.context(format!("line {}", offset + 2)))?;
        match record {
            "meta" => {
                let mut fields = fields;
                let parsed_id = take(&mut fields, "id")?;
                let parsed_operation = Kind::parse(&take(&mut fields, "operation")?)?;
                finish_fields(fields)?;
                if id.is_some() || !valid_id(&parsed_id) {
                    return Err(CheckError::new("duplicate or invalid metadata"));
                }
                id = Some(parsed_id);
                operation = Some(parsed_operation);
            }
            "initial" => {
                let (path, inode) = parse_entry(fields)?;
                if initial.insert(path, inode).is_some() {
                    return Err(CheckError::new("duplicate initial path"));
                }
            }
            "final" => {
                let (path, inode) = parse_entry(fields)?;
                if final_state.insert(path, inode).is_some() {
                    return Err(CheckError::new("duplicate final path"));
                }
            }
            "event" => events.push(parse_event(fields)?),
            "op" => operations.push(parse_operation(fields)?),
            value => return Err(CheckError::new(format!("unknown record {value:?}"))),
        }
    }
    Ok(History {
        id: id.ok_or_else(|| CheckError::new("missing metadata"))?,
        operation: operation.ok_or_else(|| CheckError::new("missing operation metadata"))?,
        initial,
        final_state,
        events,
        operations,
    })
}

pub fn check_history(text: &str) -> Result<HistoryReport> {
    check_parsed(&parse_history(text)?)
}

pub fn history_paths(directory: impl AsRef<Path>) -> Result<Vec<PathBuf>> {
    let directory = directory.as_ref();
    let mut paths = fs::read_dir(directory)
        .map_err(|error| CheckError::new(format!("read {}: {error}", directory.display())))?
        .map(|entry| {
            entry
                .map(|value| value.path())
                .map_err(|error| CheckError::new(format!("read directory entry: {error}")))
        })
        .collect::<Result<Vec<_>>>()?;
    paths.retain(|path| path.extension().is_some_and(|extension| extension == "history"));
    paths.sort();
    if paths.is_empty() {
        return Err(CheckError::new("history corpus is empty"));
    }
    Ok(paths)
}

pub fn check_files(paths: &[PathBuf]) -> Result<CorpusReport> {
    if paths.is_empty() {
        return Err(CheckError::new("history corpus is empty"));
    }
    let mut histories = Vec::new();
    let mut seen = BTreeSet::new();
    for path in paths {
        let text = fs::read_to_string(path)
            .map_err(|error| CheckError::new(format!("read {}: {error}", path.display())))?;
        let report = check_history(&text).map_err(|error| error.context(path.display()))?;
        if !seen.insert(report.operation) {
            return Err(CheckError::new(format!(
                "duplicate {} history",
                report.operation.name()
            )));
        }
        histories.push(report);
    }
    for kind in Kind::all() {
        if !seen.contains(&kind) {
            return Err(CheckError::new(format!("missing {} history", kind.name())));
        }
    }
    histories.sort_by_key(|history| history.operation);
    Ok(CorpusReport { histories })
}

pub fn check_directory(directory: impl AsRef<Path>) -> Result<CorpusReport> {
    check_files(&history_paths(directory)?)
}
