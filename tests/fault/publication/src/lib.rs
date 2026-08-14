#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{self, Command};

const CRASH_EXIT: i32 = 90;
const SOURCE: &str = "source";
const NEWER: &str = "newer";
const POST_CHECKPOINT: &str = "post-checkpoint";
const TARGET: &str = "target";
const RETIRED: &str = ".source-retired";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PublicationCut {
    OldRootCommitted,
    CandidateStaged,
    FirstReceiptDurable,
    AllReceiptsDurable,
    NewRootCommittedReplyLost,
    NewRootCommittedReplyDelivered,
}

impl PublicationCut {
    const ALL: [Self; 6] = [
        Self::OldRootCommitted,
        Self::CandidateStaged,
        Self::FirstReceiptDurable,
        Self::AllReceiptsDurable,
        Self::NewRootCommittedReplyLost,
        Self::NewRootCommittedReplyDelivered,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::OldRootCommitted => "old-root-committed",
            Self::CandidateStaged => "candidate-staged",
            Self::FirstReceiptDurable => "first-receipt-durable",
            Self::AllReceiptsDurable => "all-receipts-durable",
            Self::NewRootCommittedReplyLost => "new-root-committed-reply-lost",
            Self::NewRootCommittedReplyDelivered => {
                "new-root-committed-reply-delivered"
            }
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|case| case.name() == value)
    }

    fn expects_new(self) -> bool {
        matches!(
            self,
            Self::NewRootCommittedReplyLost | Self::NewRootCommittedReplyDelivered
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CheckpointCut {
    WalOnly,
    TemporaryDurable,
    CheckpointCoveredWal,
    CheckpointResetWal,
    PostCheckpointWal,
    PostCheckpointTornWal,
}

impl CheckpointCut {
    const ALL: [Self; 6] = [
        Self::WalOnly,
        Self::TemporaryDurable,
        Self::CheckpointCoveredWal,
        Self::CheckpointResetWal,
        Self::PostCheckpointWal,
        Self::PostCheckpointTornWal,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::WalOnly => "wal-only",
            Self::TemporaryDurable => "temporary-durable",
            Self::CheckpointCoveredWal => "checkpoint-covered-wal",
            Self::CheckpointResetWal => "checkpoint-reset-wal",
            Self::PostCheckpointWal => "post-checkpoint-wal",
            Self::PostCheckpointTornWal => "post-checkpoint-torn-wal",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|case| case.name() == value)
    }

    fn expected_recovery(self) -> RecoveryInfo {
        match self {
            Self::WalOnly | Self::TemporaryDurable => RecoveryInfo {
                checkpoint_loaded: false,
                wal_transactions_replayed: 2,
                torn_wal_tail_discarded: false,
            },
            Self::CheckpointCoveredWal | Self::CheckpointResetWal => RecoveryInfo {
                checkpoint_loaded: true,
                wal_transactions_replayed: 0,
                torn_wal_tail_discarded: false,
            },
            Self::PostCheckpointWal => RecoveryInfo {
                checkpoint_loaded: true,
                wal_transactions_replayed: 1,
                torn_wal_tail_discarded: false,
            },
            Self::PostCheckpointTornWal => RecoveryInfo {
                checkpoint_loaded: true,
                wal_transactions_replayed: 1,
                torn_wal_tail_discarded: true,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CleanerCut {
    BeforeIntent,
    IntentDurable,
    RecordCopied,
    TargetSealed,
    LocatorsCommitted,
    ReclamationAuthorized,
    SourceRetired,
    SourceForgotten,
    SourceUnlinked,
    IntentCleared,
    AfterComplete,
}

impl CleanerCut {
    const ALL: [Self; 11] = [
        Self::BeforeIntent,
        Self::IntentDurable,
        Self::RecordCopied,
        Self::TargetSealed,
        Self::LocatorsCommitted,
        Self::ReclamationAuthorized,
        Self::SourceRetired,
        Self::SourceForgotten,
        Self::SourceUnlinked,
        Self::IntentCleared,
        Self::AfterComplete,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::BeforeIntent => "before-intent",
            Self::IntentDurable => "intent-durable",
            Self::RecordCopied => "record-copied",
            Self::TargetSealed => "target-sealed",
            Self::LocatorsCommitted => "locators-committed",
            Self::ReclamationAuthorized => "reclamation-authorized",
            Self::SourceRetired => "source-retired",
            Self::SourceForgotten => "source-forgotten",
            Self::SourceUnlinked => "source-unlinked",
            Self::IntentCleared => "intent-cleared",
            Self::AfterComplete => "after-complete",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|case| case.name() == value)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct IndexState {
    generation: u64,
    segments: BTreeSet<String>,
    entries: BTreeMap<String, String>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct RecoveryInfo {
    checkpoint_loaded: bool,
    wal_transactions_replayed: u64,
    torn_wal_tail_discarded: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CleanPhase {
    Copying,
    TargetSealed,
    LocatorsCommitted,
    ReclamationAuthorized,
    SourceRetired,
    SourceForgotten,
    SourceUnlinked,
}

impl CleanPhase {
    fn bytes(self) -> &'static [u8] {
        match self {
            Self::Copying => b"copying\n",
            Self::TargetSealed => b"target-sealed\n",
            Self::LocatorsCommitted => b"locators-committed\n",
            Self::ReclamationAuthorized => b"reclamation-authorized\n",
            Self::SourceRetired => b"source-retired\n",
            Self::SourceForgotten => b"source-forgotten\n",
            Self::SourceUnlinked => b"source-unlinked\n",
        }
    }

    fn parse(bytes: &[u8]) -> Result<Self, String> {
        match bytes {
            b"copying\n" => Ok(Self::Copying),
            b"target-sealed\n" => Ok(Self::TargetSealed),
            b"locators-committed\n" => Ok(Self::LocatorsCommitted),
            b"reclamation-authorized\n" => Ok(Self::ReclamationAuthorized),
            b"source-retired\n" => Ok(Self::SourceRetired),
            b"source-forgotten\n" => Ok(Self::SourceForgotten),
            b"source-unlinked\n" => Ok(Self::SourceUnlinked),
            _ => Err("corrupt cleaner intent".to_string()),
        }
    }
}

fn old_bytes() -> Vec<u8> {
    version_bytes(13)
}

fn new_bytes() -> Vec<u8> {
    version_bytes(149)
}

fn poison_bytes() -> Vec<u8> {
    version_bytes(77)
}

fn marker_bytes() -> Vec<u8> {
    version_bytes(203)
}

fn post_checkpoint_bytes() -> Vec<u8> {
    version_bytes(231)
}

fn version_bytes(seed: u8) -> Vec<u8> {
    (0..257)
        .map(|offset| {
            seed.wrapping_add((offset as u8).wrapping_mul(29))
                .wrapping_add((offset / 7) as u8)
        })
        .collect()
}

fn sync_directory(path: &Path) -> Result<(), String> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| format!("sync directory {}: {error}", path.display()))
}

fn durable_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("path has no parent: {}", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|error| format!("create {}: {error}", parent.display()))?;
    let mut output = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(|error| format!("open {}: {error}", path.display()))?;
    output
        .write_all(bytes)
        .and_then(|()| output.sync_all())
        .map_err(|error| format!("write {}: {error}", path.display()))?;
    sync_directory(parent)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("path has no parent: {}", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|error| format!("create {}: {error}", parent.display()))?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("invalid file name: {}", path.display()))?;
    let temporary = parent.join(format!(".{file_name}.tmp-{}", process::id()));
    if temporary.exists() {
        fs::remove_file(&temporary)
            .map_err(|error| format!("remove {}: {error}", temporary.display()))?;
    }
    durable_write(&temporary, bytes)?;
    fs::rename(&temporary, path).map_err(|error| {
        format!(
            "rename {} to {}: {error}",
            temporary.display(),
            path.display()
        )
    })?;
    sync_directory(parent)
}

fn checksum(bytes: &[u8]) -> u32 {
    let mut value = 0x811c_9dc5_u32;
    for byte in bytes {
        value ^= u32::from(*byte);
        value = value.wrapping_mul(0x0100_0193);
    }
    value
}

fn frame(payload: &str) -> Vec<u8> {
    format!(
        "{:08x} {:08x} {}\n",
        payload.len(),
        checksum(payload.as_bytes()),
        payload
    )
    .into_bytes()
}

fn parse_frames(bytes: &[u8]) -> Result<(Vec<String>, bool, usize), String> {
    let mut frames = Vec::new();
    let mut offset = 0;
    while offset < bytes.len() {
        let Some(relative_end) = bytes[offset..].iter().position(|byte| *byte == b'\n') else {
            return Ok((frames, true, offset));
        };
        let end = offset + relative_end;
        let line = std::str::from_utf8(&bytes[offset..end])
            .map_err(|_| format!("non-UTF-8 frame at offset {offset}"))?;
        let mut fields = line.splitn(3, ' ');
        let length = fields
            .next()
            .and_then(|value| usize::from_str_radix(value, 16).ok())
            .ok_or_else(|| format!("invalid frame length at offset {offset}"))?;
        let expected_checksum = fields
            .next()
            .and_then(|value| u32::from_str_radix(value, 16).ok())
            .ok_or_else(|| format!("invalid frame checksum at offset {offset}"))?;
        let payload = fields
            .next()
            .ok_or_else(|| format!("missing frame payload at offset {offset}"))?;
        if payload.len() != length || checksum(payload.as_bytes()) != expected_checksum {
            return Err(format!("corrupt complete frame at offset {offset}"));
        }
        frames.push(payload.to_string());
        offset = end + 1;
    }
    Ok((frames, false, offset))
}

fn apply_index_operation(state: &mut IndexState, operation: &str) -> Result<(), String> {
    let fields: Vec<_> = operation.split_whitespace().collect();
    match fields.as_slice() {
        ["C", segment, keys @ ..] if !keys.is_empty() => {
            state.segments.insert((*segment).to_string());
            for key in keys {
                state.entries.insert((*key).to_string(), (*segment).to_string());
            }
            Ok(())
        }
        ["F", segment] => {
            state.segments.remove(*segment);
            state.entries.retain(|_, location| location != segment);
            Ok(())
        }
        _ => Err(format!("invalid index operation: {operation}")),
    }
}

fn checkpoint_image(state: &IndexState) -> Vec<u8> {
    let mut result = frame(&format!("H {}", state.generation));
    for segment in &state.segments {
        result.extend(frame(&format!("S {segment}")));
    }
    for (key, segment) in &state.entries {
        result.extend(frame(&format!("E {key} {segment}")));
    }
    result
}

fn load_index(root: &Path, repair_torn_wal: bool) -> Result<(IndexState, RecoveryInfo), String> {
    let directory = root.join("index");
    let checkpoint_path = directory.join("index.checkpoint");
    let wal_path = directory.join("index.wal");
    let mut state = IndexState::default();
    let mut info = RecoveryInfo::default();

    if checkpoint_path.exists() {
        let bytes = fs::read(&checkpoint_path)
            .map_err(|error| format!("read {}: {error}", checkpoint_path.display()))?;
        let (frames, torn, _) = parse_frames(&bytes)?;
        if torn || frames.is_empty() {
            return Err("corrupt checkpoint".to_string());
        }
        let mut header = frames[0].split_whitespace();
        if header.next() != Some("H") {
            return Err("checkpoint header missing".to_string());
        }
        state.generation = header
            .next()
            .and_then(|value| value.parse().ok())
            .ok_or_else(|| "checkpoint generation invalid".to_string())?;
        if header.next().is_some() {
            return Err("checkpoint header trailing fields".to_string());
        }
        for entry in &frames[1..] {
            let fields: Vec<_> = entry.split_whitespace().collect();
            match fields.as_slice() {
                ["S", segment] => {
                    if !state.segments.insert((*segment).to_string()) {
                        return Err("duplicate checkpoint segment".to_string());
                    }
                }
                ["E", key, segment] => {
                    if state
                        .entries
                        .insert((*key).to_string(), (*segment).to_string())
                        .is_some()
                    {
                        return Err("duplicate checkpoint entry".to_string());
                    }
                }
                _ => return Err(format!("invalid checkpoint entry: {entry}")),
            }
        }
        if state
            .entries
            .values()
            .any(|segment| !state.segments.contains(segment))
        {
            return Err("checkpoint entry references an unknown segment".to_string());
        }
        info.checkpoint_loaded = true;
    }

    let wal_bytes = if wal_path.exists() {
        fs::read(&wal_path).map_err(|error| format!("read {}: {error}", wal_path.display()))?
    } else {
        Vec::new()
    };
    let (frames, torn, valid_length) = parse_frames(&wal_bytes)?;
    let mut previous_generation = 0;
    for entry in frames {
        let Some((generation, operation)) = entry.split_once(' ') else {
            return Err("WAL generation missing".to_string());
        };
        let generation: u64 = generation
            .parse()
            .map_err(|_| "WAL generation invalid".to_string())?;
        if previous_generation != 0 && generation != previous_generation + 1 {
            return Err("non-contiguous WAL generations".to_string());
        }
        previous_generation = generation;
        if generation > state.generation {
            if generation != state.generation + 1 {
                return Err("WAL does not extend checkpoint".to_string());
            }
            apply_index_operation(&mut state, operation)?;
            state.generation = generation;
            info.wal_transactions_replayed += 1;
        }
    }
    if torn {
        info.torn_wal_tail_discarded = true;
        if repair_torn_wal {
            let wal = OpenOptions::new()
                .write(true)
                .create(true)
                .open(&wal_path)
                .map_err(|error| format!("open {}: {error}", wal_path.display()))?;
            wal.set_len(valid_length as u64)
                .and_then(|()| wal.sync_all())
                .map_err(|error| format!("truncate {}: {error}", wal_path.display()))?;
        }
    }
    Ok((state, info))
}

fn append_index_operation(root: &Path, operation: &str) -> Result<(), String> {
    let (state, _) = load_index(root, true)?;
    let payload = format!("{} {operation}", state.generation + 1);
    let wal_path = root.join("index/index.wal");
    let mut wal = OpenOptions::new()
        .append(true)
        .create(true)
        .open(&wal_path)
        .map_err(|error| format!("open {}: {error}", wal_path.display()))?;
    wal.write_all(&frame(&payload))
        .and_then(|()| wal.sync_all())
        .map_err(|error| format!("append {}: {error}", wal_path.display()))
}

fn truncate_wal(root: &Path) -> Result<(), String> {
    durable_write(&root.join("index/index.wal"), &[])
}

fn write_segment(root: &Path, name: &str, records: &[(&str, Vec<u8>)]) -> Result<(), String> {
    let segments = root.join("segments");
    let final_path = segments.join(name);
    let temporary = segments.join(format!(".{name}.tmp-{}", process::id()));
    if final_path.exists() || temporary.exists() {
        return Err(format!("segment already exists: {name}"));
    }
    fs::create_dir_all(&temporary)
        .map_err(|error| format!("create {}: {error}", temporary.display()))?;
    for (key, bytes) in records {
        durable_write(&temporary.join(key), bytes)?;
    }
    durable_write(&temporary.join("SEALED"), b"sealed\n")?;
    sync_directory(&temporary)?;
    fs::rename(&temporary, &final_path).map_err(|error| {
        format!(
            "rename {} to {}: {error}",
            temporary.display(),
            final_path.display()
        )
    })?;
    sync_directory(&segments)
}

fn prepare_segments_and_index(root: &Path, checkpoint: CheckpointCut) -> Result<(), String> {
    fs::create_dir_all(root.join("segments"))
        .map_err(|error| format!("create segments: {error}"))?;
    fs::create_dir_all(root.join("index"))
        .map_err(|error| format!("create index: {error}"))?;
    write_segment(
        root,
        SOURCE,
        &[
            ("old", old_bytes()),
            ("new", new_bytes()),
            ("marker", poison_bytes()),
        ],
    )?;
    write_segment(root, NEWER, &[("marker", marker_bytes())])?;
    append_index_operation(root, "C source old new marker")?;
    append_index_operation(root, "C newer marker")?;

    let (state, info) = load_index(root, false)?;
    if info.wal_transactions_replayed != 2 || state.generation != 2 {
        return Err("initial index WAL did not contain two transactions".to_string());
    }
    let checkpoint_bytes = checkpoint_image(&state);
    match checkpoint {
        CheckpointCut::WalOnly => {}
        CheckpointCut::TemporaryDurable => {
            durable_write(
                &root.join("index/index.checkpoint.tmp-crash"),
                &checkpoint_bytes,
            )?;
        }
        CheckpointCut::CheckpointCoveredWal => {
            atomic_write(&root.join("index/index.checkpoint"), &checkpoint_bytes)?;
        }
        CheckpointCut::CheckpointResetWal => {
            atomic_write(&root.join("index/index.checkpoint"), &checkpoint_bytes)?;
            truncate_wal(root)?;
        }
        CheckpointCut::PostCheckpointWal | CheckpointCut::PostCheckpointTornWal => {
            atomic_write(&root.join("index/index.checkpoint"), &checkpoint_bytes)?;
            truncate_wal(root)?;
            write_segment(
                root,
                POST_CHECKPOINT,
                &[("auxiliary", post_checkpoint_bytes())],
            )?;
            append_index_operation(root, "C post-checkpoint auxiliary")?;
            if checkpoint == CheckpointCut::PostCheckpointTornWal {
                let wal_path = root.join("index/index.wal");
                let mut wal = OpenOptions::new()
                    .append(true)
                    .open(&wal_path)
                    .map_err(|error| format!("open {}: {error}", wal_path.display()))?;
                wal.write_all(&[1, 3, 5, 7, 9, 11, 13])
                    .and_then(|()| wal.sync_all())
                    .map_err(|error| format!("inject torn WAL: {error}"))?;
            }
        }
    }
    Ok(())
}

fn prepare_publication(root: &Path, cut: PublicationCut) -> Result<(), String> {
    let publication = root.join("publication");
    fs::create_dir_all(&publication)
        .map_err(|error| format!("create publication state: {error}"))?;
    atomic_write(&publication.join("root"), b"old\n")?;
    if cut == PublicationCut::OldRootCommitted {
        return Ok(());
    }
    durable_write(&publication.join("candidate"), b"new\n")?;
    if matches!(cut, PublicationCut::CandidateStaged) {
        return Ok(());
    }
    durable_write(&publication.join("receipt-11"), b"durable\n")?;
    if matches!(cut, PublicationCut::FirstReceiptDurable) {
        return Ok(());
    }
    durable_write(&publication.join("receipt-12"), b"durable\n")?;
    if matches!(cut, PublicationCut::AllReceiptsDurable) {
        return Ok(());
    }
    atomic_write(&publication.join("root"), b"new\n")?;
    if cut == PublicationCut::NewRootCommittedReplyDelivered {
        durable_write(&publication.join("reply"), b"delivered\n")?;
    }
    Ok(())
}

fn write_intent(root: &Path, phase: CleanPhase) -> Result<(), String> {
    atomic_write(&root.join("cleaner/intent"), phase.bytes())
}

fn read_intent(root: &Path) -> Result<Option<CleanPhase>, String> {
    let path = root.join("cleaner/intent");
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(&path).map_err(|error| format!("read {}: {error}", path.display()))?;
    CleanPhase::parse(&bytes).map(Some)
}

fn crash_at(selected: Option<CleanerCut>, observed: CleanerCut) {
    if selected == Some(observed) {
        process::exit(CRASH_EXIT);
    }
}

fn copy_and_seal_target(root: &Path, selected: Option<CleanerCut>) -> Result<(), String> {
    let segments = root.join("segments");
    let target = segments.join(TARGET);
    if target.exists() {
        return Ok(());
    }
    let temporary = segments.join(".target-copying");
    if temporary.exists() {
        fs::remove_dir_all(&temporary)
            .map_err(|error| format!("remove {}: {error}", temporary.display()))?;
        sync_directory(&segments)?;
    }
    fs::create_dir(&temporary)
        .map_err(|error| format!("create {}: {error}", temporary.display()))?;
    for (offset, key) in ["old", "new"].into_iter().enumerate() {
        let bytes = fs::read(segments.join(SOURCE).join(key))
            .map_err(|error| format!("read source {key}: {error}"))?;
        durable_write(&temporary.join(key), &bytes)?;
        if offset == 0 {
            crash_at(selected, CleanerCut::RecordCopied);
        }
    }
    durable_write(&temporary.join("SEALED"), b"sealed\n")?;
    sync_directory(&temporary)?;
    fs::rename(&temporary, &target)
        .map_err(|error| format!("seal target segment: {error}"))?;
    sync_directory(&segments)
}

fn run_cleaner(root: &Path, selected: Option<CleanerCut>) -> Result<(), String> {
    fs::create_dir_all(root.join("cleaner"))
        .map_err(|error| format!("create cleaner state: {error}"))?;
    let segments = root.join("segments");
    let source = segments.join(SOURCE);
    let retired = segments.join(RETIRED);

    let mut phase = match read_intent(root)? {
        Some(phase) => phase,
        None if !source.exists() && !retired.exists() => return Ok(()),
        None => {
            write_intent(root, CleanPhase::Copying)?;
            crash_at(selected, CleanerCut::IntentDurable);
            CleanPhase::Copying
        }
    };

    loop {
        phase = match phase {
            CleanPhase::Copying => {
                copy_and_seal_target(root, selected)?;
                write_intent(root, CleanPhase::TargetSealed)?;
                crash_at(selected, CleanerCut::TargetSealed);
                CleanPhase::TargetSealed
            }
            CleanPhase::TargetSealed => {
                let (state, _) = load_index(root, true)?;
                if state.entries.get("old").map(String::as_str) != Some(TARGET)
                    || state.entries.get("new").map(String::as_str) != Some(TARGET)
                {
                    append_index_operation(root, "C target old new")?;
                }
                write_intent(root, CleanPhase::LocatorsCommitted)?;
                crash_at(selected, CleanerCut::LocatorsCommitted);
                CleanPhase::LocatorsCommitted
            }
            CleanPhase::LocatorsCommitted => {
                write_intent(root, CleanPhase::ReclamationAuthorized)?;
                crash_at(selected, CleanerCut::ReclamationAuthorized);
                CleanPhase::ReclamationAuthorized
            }
            CleanPhase::ReclamationAuthorized => {
                if source.exists() {
                    fs::rename(&source, &retired)
                        .map_err(|error| format!("retire source segment: {error}"))?;
                    sync_directory(&segments)?;
                }
                write_intent(root, CleanPhase::SourceRetired)?;
                crash_at(selected, CleanerCut::SourceRetired);
                CleanPhase::SourceRetired
            }
            CleanPhase::SourceRetired => {
                let (state, _) = load_index(root, true)?;
                if state.segments.contains(SOURCE) {
                    append_index_operation(root, "F source")?;
                }
                write_intent(root, CleanPhase::SourceForgotten)?;
                crash_at(selected, CleanerCut::SourceForgotten);
                CleanPhase::SourceForgotten
            }
            CleanPhase::SourceForgotten => {
                if retired.exists() {
                    fs::remove_dir_all(&retired)
                        .map_err(|error| format!("unlink retired source: {error}"))?;
                    sync_directory(&segments)?;
                }
                write_intent(root, CleanPhase::SourceUnlinked)?;
                crash_at(selected, CleanerCut::SourceUnlinked);
                CleanPhase::SourceUnlinked
            }
            CleanPhase::SourceUnlinked => {
                let intent = root.join("cleaner/intent");
                if intent.exists() {
                    fs::remove_file(&intent)
                        .map_err(|error| format!("clear cleaner intent: {error}"))?;
                    sync_directory(&root.join("cleaner"))?;
                }
                crash_at(selected, CleanerCut::IntentCleared);
                return Ok(());
            }
        };
    }
}

fn read_visible(root: &Path, publication: PublicationCut) -> Result<Vec<u8>, String> {
    let visible = fs::read(root.join("publication/root"))
        .map_err(|error| format!("read publication root: {error}"))?;
    let key = match visible.as_slice() {
        b"old\n" => "old",
        b"new\n" => "new",
        _ => return Err("publication root selected neither committed version".to_string()),
    };
    if (key == "new") != publication.expects_new() {
        return Err(format!(
            "{} recovered the wrong committed root",
            publication.name()
        ));
    }
    let (state, _) = load_index(root, true)?;
    let location = state
        .entries
        .get(key)
        .ok_or_else(|| format!("visible key {key} has no recovered locator"))?;
    let bytes = fs::read(root.join("segments").join(location).join(key))
        .map_err(|error| format!("read visible {key} from {location}: {error}"))?;
    let expected = if key == "old" { old_bytes() } else { new_bytes() };
    if bytes != expected || bytes == poison_bytes() {
        return Err("visible file is torn, mixed, or uncommitted".to_string());
    }

    let marker_location = state
        .entries
        .get("marker")
        .ok_or_else(|| "marker locator missing".to_string())?;
    let marker = fs::read(
        root.join("segments")
            .join(marker_location)
            .join("marker"),
    )
    .map_err(|error| format!("read current marker: {error}"))?;
    if marker != marker_bytes() {
        return Err("cleaning resurrected a superseded record".to_string());
    }
    Ok(bytes)
}

fn worker(
    root: &Path,
    publication: PublicationCut,
    checkpoint: CheckpointCut,
    cleaner: CleanerCut,
) -> Result<(), String> {
    fs::create_dir_all(root).map_err(|error| format!("create scenario: {error}"))?;
    prepare_segments_and_index(root, checkpoint)?;
    prepare_publication(root, publication)?;
    let (_, info) = load_index(root, true)?;
    if info != checkpoint.expected_recovery() {
        return Err(format!(
            "{} recovered {:?}, expected {:?}",
            checkpoint.name(),
            info,
            checkpoint.expected_recovery()
        ));
    }
    if cleaner == CleanerCut::BeforeIntent {
        process::exit(CRASH_EXIT);
    }
    run_cleaner(root, Some(cleaner))?;
    if cleaner == CleanerCut::AfterComplete {
        process::exit(CRASH_EXIT);
    }
    Err(format!("cleaner cut {} was not reached", cleaner.name()))
}

fn recover(root: &Path, publication: PublicationCut) -> Result<(), String> {
    let before_resume = read_visible(root, publication)?;
    run_cleaner(root, None)?;
    let after_resume = read_visible(root, publication)?;
    if before_resume != after_resume {
        return Err("cleaner recovery changed the visible committed file".to_string());
    }
    let (state, _) = load_index(root, true)?;
    if state.entries.get("old").map(String::as_str) != Some(TARGET)
        || state.entries.get("new").map(String::as_str) != Some(TARGET)
        || state.segments.contains(SOURCE)
        || root.join("segments/source").exists()
        || root.join("segments/.source-retired").exists()
        || root.join("cleaner/intent").exists()
    {
        return Err("cleaner did not converge to its complete state".to_string());
    }
    Ok(())
}

struct ScenarioDirectory {
    path: PathBuf,
}

impl ScenarioDirectory {
    fn new(index: usize) -> Result<Self, String> {
        let path = env::temp_dir().join(format!(
            "hfs-publication-crash-matrix-{}-{index}",
            process::id()
        ));
        if path.exists() {
            fs::remove_dir_all(&path)
                .map_err(|error| format!("remove stale {}: {error}", path.display()))?;
        }
        Ok(Self { path })
    }
}

impl Drop for ScenarioDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_matrix() -> Result<(), String> {
    let executable = env::current_exe().map_err(|error| format!("current executable: {error}"))?;
    let mut evaluated = 0;
    for publication in PublicationCut::ALL {
        for checkpoint in CheckpointCut::ALL {
            for cleaner in CleanerCut::ALL {
                let scenario = ScenarioDirectory::new(evaluated)?;
                let status = Command::new(&executable)
                    .arg("--worker")
                    .arg(&scenario.path)
                    .arg(publication.name())
                    .arg(checkpoint.name())
                    .arg(cleaner.name())
                    .status()
                    .map_err(|error| format!("spawn worker: {error}"))?;
                if status.code() != Some(CRASH_EXIT) {
                    return Err(format!(
                        "{}/{}/{} exited {:?}, expected {}",
                        publication.name(),
                        checkpoint.name(),
                        cleaner.name(),
                        status.code(),
                        CRASH_EXIT
                    ));
                }
                recover(&scenario.path, publication).map_err(|error| {
                    format!(
                        "{}/{}/{}: {error}",
                        publication.name(),
                        checkpoint.name(),
                        cleaner.name()
                    )
                })?;
                evaluated += 1;
            }
        }
    }
    if evaluated != 396 {
        return Err(format!("matrix evaluated {evaluated} cases, expected 396"));
    }
    println!("validated {evaluated} exhaustive bounded crash/restart cases");
    Ok(())
}

pub fn main_entry<I>(arguments: I) -> Result<(), String>
where
    I: IntoIterator<Item = String>,
{
    let mut arguments = arguments.into_iter();
    let _program = arguments.next();
    match arguments.next().as_deref() {
        None => run_matrix(),
        Some("--worker") => {
            let root = arguments
                .next()
                .map(PathBuf::from)
                .ok_or_else(|| "worker root missing".to_string())?;
            let publication = arguments
                .next()
                .and_then(|value| PublicationCut::parse(&value))
                .ok_or_else(|| "worker publication cut invalid".to_string())?;
            let checkpoint = arguments
                .next()
                .and_then(|value| CheckpointCut::parse(&value))
                .ok_or_else(|| "worker checkpoint cut invalid".to_string())?;
            let cleaner = arguments
                .next()
                .and_then(|value| CleanerCut::parse(&value))
                .ok_or_else(|| "worker cleaner cut invalid".to_string())?;
            if arguments.next().is_some() {
                return Err("worker received trailing arguments".to_string());
            }
            worker(&root, publication, checkpoint, cleaner)
        }
        Some(other) => Err(format!("unknown argument: {other}")),
    }
}
