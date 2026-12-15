use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use crate::core::ndjson::{
    opt_u64, parse_core_request, parse_json_object_line, req_bool, req_hex_bytes, req_identity,
    req_str, req_u64, CoreTraceAdapter, JsonValue, NdjsonError,
};
use crate::namespace::ndjson::{parse_namespace_request, NamespaceTraceAdapter};
use crate::publication::ndjson::PublicationTraceAdapter;
use crate::session::ndjson::SessionTraceAdapter;
use crate::{
    core, namespace, publication, session, HistoryEvent, PublicationOperation, ReplayConfig,
    ReplayModel, SessionOperation,
};

pub const MODEL_TRACE_SCHEMA_V1: &str = "hfs.model.trace.v1";
const MAX_NDJSON_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TraceSummary {
    pub events_total: usize,
    pub wal_events: usize,
    pub format_v2_events: usize,
    pub core_events: usize,
    pub namespace_events: usize,
    pub publication_events: usize,
    pub session_events: usize,
    pub rejections_verified: usize,
    pub canonical_bytes_len: usize,
    pub passed: bool,
}

impl TraceSummary {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"events_total\":{},\"wal_events\":{},\"format_v2_events\":{},\"core_events\":{},\"namespace_events\":{},\"publication_events\":{},\"session_events\":{},\"rejections_verified\":{},\"canonical_bytes_len\":{},\"passed\":{}}}",
            self.events_total, self.wal_events, self.format_v2_events, self.core_events,
            self.namespace_events, self.publication_events, self.session_events,
            self.rejections_verified, self.canonical_bytes_len, self.passed
        )
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) && s.bytes().any(|b| b != b'0')
}
fn req_u64_arr(line: usize, d: &'static str, m: &BTreeMap<String, JsonValue>, k: &str) -> Result<Vec<u64>, NdjsonError> {
    match m.get(k) {
        Some(JsonValue::Array(a)) => a.iter().map(|v| match v { JsonValue::Uint(n) => Ok(*n), _ => Err(NdjsonError::new(line, d, "non-u64")) }).collect(),
        _ => Err(NdjsonError::new(line, d, format!("missing array {k:?}"))),
    }
}

fn parse_session_op(line: usize, m: &BTreeMap<String, JsonValue>) -> Result<SessionOperation, NdjsonError> {
    let cap_kind = |s: &str| -> Result<session::CapabilityKind, NdjsonError> {
        match s {
            "Lookup" => Ok(session::CapabilityKind::Lookup), "DirEnum" => Ok(session::CapabilityKind::DirEnum),
            "IAttr" => Ok(session::CapabilityKind::IAttr), "Data" => Ok(session::CapabilityKind::Data),
            "DirWrite" => Ok(session::CapabilityKind::DirWrite), "FileWrite" => Ok(session::CapabilityKind::FileWrite),
            _ => Err(NdjsonError::new(line, "session", format!("unknown cap_kind {s:?}"))),
        }
    };
    let tok = |m: &BTreeMap<String, JsonValue>| -> Result<session::SessionToken, NdjsonError> {
        Ok(session::SessionToken { client: req_identity(line, "session", m, "client")?, fencing_epoch: req_u64(line, "session", m, "fencing_epoch")? })
    };
    let cred = |m: &BTreeMap<String, JsonValue>| -> Result<session::CapabilityCredential, NdjsonError> {
        Ok(session::CapabilityCredential {
            id: req_u64(line, "session", m, "cap_id")?, session: tok(m)?, term: req_u64(line, "session", m, "term")?,
            scope: session::CapabilityScope::new(cap_kind(req_str(line, "session", m, "cap_kind")?)?, req_u64(line, "session", m, "object")?),
            expires_at: req_u64(line, "session", m, "expires_at")?, write_epoch: opt_u64(line, "session", m, "write_epoch")?,
        })
    };
    match req_str(line, "session", m, "op")? {
        "open_session" => Ok(SessionOperation::OpenSession { client: req_identity(line, "session", m, "client")?, expires_at: req_u64(line, "session", m, "expires_at")? }),
        "renew_session" => Ok(SessionOperation::RenewSession { token: tok(m)?, expires_at: req_u64(line, "session", m, "expires_at")? }),
        "advance_time" => Ok(SessionOperation::AdvanceTime { proposed: req_u64(line, "session", m, "proposed")? }),
        "elect" => Ok(SessionOperation::Elect { proposed: req_u64(line, "session", m, "proposed")? }),
        "lose_callback" => Ok(SessionOperation::LoseCallback { token: tok(m)? }),
        "fence_session" => Ok(SessionOperation::FenceSession { token: tok(m)? }),
        "grant_capability" => Ok(SessionOperation::GrantCapability { token: tok(m)?, scope: session::CapabilityScope::new(cap_kind(req_str(line, "session", m, "cap_kind")?)?, req_u64(line, "session", m, "object")?), expires_at: req_u64(line, "session", m, "expires_at")? }),
        "renew_capability" => Ok(SessionOperation::RenewCapability { credential: cred(m)?, expires_at: req_u64(line, "session", m, "expires_at")? }),
        "recall" => Ok(SessionOperation::Recall { id: req_u64(line, "session", m, "cap_id")? }),
        "ack_recall" => Ok(SessionOperation::AckRecall { id: req_u64(line, "session", m, "cap_id")? }),
        "authorize" => Ok(SessionOperation::Authorize { credential: cred(m)? }),
        "apply_publish" => Ok(SessionOperation::Apply(session::Request::new(tok(m)?, req_u64(line, "session", m, "sequence")?, session::Mutation::Publish { inode: req_u64(line, "session", m, "object")?, credential: cred(m)?, manifest: req_hex_bytes(line, "session", m, "manifest_hex")? }))),
        "acknowledge" => Ok(SessionOperation::Acknowledge { token: tok(m)?, proposed: req_u64(line, "session", m, "proposed")? }),
        "compact_acked" => Ok(SessionOperation::CompactAcknowledged { token: tok(m)? }),
        other => Err(NdjsonError::new(line, "session", format!("unknown session op {other:?}"))),
    }
}

fn parse_publication_op(line: usize, m: &BTreeMap<String, JsonValue>) -> Result<PublicationOperation, NdjsonError> {
    let ctrl = |m: &BTreeMap<String, JsonValue>| -> Result<publication::ControlAuthority, NdjsonError> {
        Ok(publication::ControlAuthority { cluster_epoch: req_u64(line, "publication", m, "cluster_epoch")?, term: req_u64(line, "publication", m, "term")? })
    };
    match req_str(line, "publication", m, "op")? {
        "stage" => Ok(PublicationOperation::Stage { inode: req_u64(line, "publication", m, "inode")?, manifest: req_hex_bytes(line, "publication", m, "manifest_hex")?, required_domains: req_u64_arr(line, "publication", m, "domains")? }),
        "record_receipt" => Ok(PublicationOperation::RecordReceipt { stage: req_u64(line, "publication", m, "stage")?, domain: req_u64(line, "publication", m, "domain_id")? }),
        "discard_stage" => Ok(PublicationOperation::DiscardStage { stage: req_u64(line, "publication", m, "stage")? }),
        "acquire_write" => Ok(PublicationOperation::AcquireWrite { inode: req_u64(line, "publication", m, "inode")? }),
        "elect" => Ok(PublicationOperation::Elect { proposed: req_u64(line, "publication", m, "proposed")? }),
        "recover" => Ok(PublicationOperation::Recover { proposed_epoch: req_u64(line, "publication", m, "proposed")? }),
        "publish" => Ok(PublicationOperation::Publish {
            stage: req_u64(line, "publication", m, "stage")?, expected_generation: req_u64(line, "publication", m, "expected_gen")?,
            authority: publication::WriteAuthority { cluster_epoch: req_u64(line, "publication", m, "cluster_epoch")?, term: req_u64(line, "publication", m, "term")?, inode: req_u64(line, "publication", m, "inode")?, write_epoch: req_u64(line, "publication", m, "write_epoch")? },
        }),
        "create_snapshot" => Ok(PublicationOperation::CreateSnapshot),
        "delete_snapshot" => Ok(PublicationOperation::DeleteSnapshot { id: req_u64(line, "publication", m, "snapshot_id")?, authority: ctrl(m)? }),
        "open" => Ok(PublicationOperation::Open { inode: req_u64(line, "publication", m, "inode")? }),
        "close" => Ok(PublicationOperation::Close { id: req_u64(line, "publication", m, "open_pin_id")? }),
        "tombstone" => Ok(PublicationOperation::Tombstone { inode: req_u64(line, "publication", m, "inode")?, data_generation: req_u64(line, "publication", m, "data_gen")?, authority: ctrl(m)? }),
        "advance_sequence" => Ok(PublicationOperation::AdvanceSequence { proposed: req_u64(line, "publication", m, "proposed")?, authority: ctrl(m)? }),
        "commit_delete_intent" => Ok(PublicationOperation::CommitDeleteIntent { inode: req_u64(line, "publication", m, "inode")?, data_generation: req_u64(line, "publication", m, "data_gen")?, tombstone_sequence: req_u64(line, "publication", m, "tombstone_seq")?, authority: ctrl(m)? }),
        "apply_delete_intent" => Ok(PublicationOperation::ApplyDeleteIntent { id: req_u64(line, "publication", m, "intent_id")?, authority: ctrl(m)? }),
        other => Err(NdjsonError::new(line, "publication", format!("unknown pub op {other:?}"))),
    }
}

pub fn replay_ndjson_file(path: &Path) -> Result<TraceSummary, NdjsonError> {
    let f = std::fs::File::open(path).map_err(|e| NdjsonError::new(0, "replay", format!("read: {e}")))?;
    replay_ndjson_reader(f)
}

pub fn replay_ndjson_reader<R: Read>(mut reader: R) -> Result<TraceSummary, NdjsonError> {
    let mut buf = Vec::new();
    reader.by_ref().take((MAX_NDJSON_BYTES + 1) as u64).read_to_end(&mut buf)
        .map_err(|e| NdjsonError::new(0, "replay", format!("read stream: {e}")))?;
    if buf.len() > MAX_NDJSON_BYTES { return Err(NdjsonError::new(0, "replay", "NDJSON exceeds 16 MiB")); }
    let text = std::str::from_utf8(&buf).map_err(|e| NdjsonError::new(0, "replay", format!("utf8: {e}")))?;
    replay_ndjson_str(text)
}

pub fn replay_ndjson_str(text: &str) -> Result<TraceSummary, NdjsonError> {
    if text.len() > MAX_NDJSON_BYTES { return Err(NdjsonError::new(0, "replay", "NDJSON exceeds 16 MiB")); }
    let mut lines = text.lines();
    let first = lines.next().ok_or_else(|| NdjsonError::new(1, "meta", "empty trace"))?;
    let meta = parse_json_object_line(1, "meta", first)?;
    if req_str(1, "meta", &meta, "schema")? != MODEL_TRACE_SCHEMA_V1
        || req_str(1, "meta", &meta, "domain")? != "meta"
        || req_str(1, "meta", &meta, "op")? != "init"
    {
        return Err(NdjsonError::new(1, "meta", "invalid meta/init header"));
    }
    let core_seed: [u8; 16] = req_hex_bytes(1, "meta", &meta, "core_seed")?.try_into().map_err(|_| NdjsonError::new(1, "meta", "bad core_seed"))?;
    let ns_seed: [u8; 16] = req_hex_bytes(1, "meta", &meta, "ns_seed")?.try_into().map_err(|_| NdjsonError::new(1, "meta", "bad ns_seed"))?;
    let config = ReplayConfig {
        core: core::KernelConfig::new(core_seed, req_u64(1, "meta", &meta, "core_clock_start")?, req_u64(1, "meta", &meta, "core_clock_step")?),
        namespace: namespace::NamespaceConfig { response_identity_seed: ns_seed, ..namespace::NamespaceConfig::default() },
        publication: publication::PublicationConfig { cluster_epoch: req_u64(1, "meta", &meta, "pub_cluster_epoch")?, term: req_u64(1, "meta", &meta, "pub_term")?, cleanup_grace_sequences: req_u64(1, "meta", &meta, "pub_grace_seqs")? },
        session_term: req_u64(1, "meta", &meta, "session_term")?, session_time: req_u64(1, "meta", &meta, "session_time")?, session_result_window: req_u64(1, "meta", &meta, "session_window")?,
    };
    let mut core_ad = CoreTraceAdapter::new(config.core.clone()).map_err(|e| NdjsonError::new(1, "meta", format!("{e}")))?;
    let mut ns_ad = NamespaceTraceAdapter::new(config.namespace.clone()).map_err(|e| NdjsonError::new(1, "meta", format!("{e}")))?;
    let mut pub_ad = PublicationTraceAdapter::new(config.publication).map_err(|e| NdjsonError::new(1, "meta", format!("{e}")))?;
    let mut sess_ad = SessionTraceAdapter::new(config.session_term, config.session_time, config.session_result_window).map_err(|e| NdjsonError::new(1, "meta", format!("{e}")))?;
    let mut model = ReplayModel::new(config.clone()).map_err(|e| NdjsonError::new(1, "meta", format!("{e}")))?;

    let (mut wal_events, mut format_v2_events, mut core_events, mut namespace_events, mut publication_events, mut session_events, mut other_rej) = (0, 0, 0, 0, 0, 0, 0);
    let (mut last_sb_gen, mut last_wal_gen, mut last_wal_lsn, mut events_total) = (0u64, 0u64, 0u64, 1usize);

    for (idx, line) in lines.enumerate() {
        let ln = idx + 2;
        if line.is_empty() { return Err(NdjsonError::new(ln, "replay", "blank line")); }
        events_total += 1;
        let obj = parse_json_object_line(ln, "replay", line)?;
        match req_str(ln, "replay", &obj, "domain")? {
            "wal" => {
                wal_events += 1;
                let (op, gen, lsn, slot, digest, ok, err) = (
                    req_str(ln, "wal", &obj, "op")?, req_u64(ln, "wal", &obj, "generation")?, req_u64(ln, "wal", &obj, "lsn")?,
                    req_u64(ln, "wal", &obj, "active_slot")?, req_str(ln, "wal", &obj, "payload_blake3")?, req_bool(ln, "wal", &obj, "ok")?, req_str(ln, "wal", &obj, "err")?,
                );
                if slot > 1 || !is_hex64(digest) || ok != (err == "none") { return Err(NdjsonError::new(ln, "wal", "invalid wal record")); }
                let fb = match obj.get("fallback_used") {
                    None => false,
                    Some(JsonValue::Bool(b)) => *b,
                    Some(_) => return Err(NdjsonError::new(ln, "wal", "fallback_used must be bool")),
                };
                if !ok { other_rej += 1; }
                else if op == "superblock_commit" || op == "superblock_load" {
                    if (op == "superblock_commit" && gen < last_sb_gen) || (op == "superblock_load" && gen < last_sb_gen && !fb) {
                        return Err(NdjsonError::new(ln, "wal", "superblock generation regressed"));
                    }
                    last_sb_gen = gen;
                } else {
                    if gen < last_wal_gen || (op != "wal_reset_for_checkpoint" && op != "wal_truncate_suffix" && gen == last_wal_gen && lsn < last_wal_lsn) {
                        return Err(NdjsonError::new(ln, "wal", "wal generation or lsn regressed"));
                    }
                    last_wal_gen = gen;
                    last_wal_lsn = lsn;
                }
            }
            "format_v2" => {
                format_v2_events += 1;
                let (magic, fb, mask, digest, ok, err) = (
                    req_str(ln, "format_v2", &obj, "magic")?, req_u64(ln, "format_v2", &obj, "frame_bytes")?, req_u64(ln, "format_v2", &obj, "feature_mask")?,
                    req_str(ln, "format_v2", &obj, "digest_hex")?, req_bool(ln, "format_v2", &obj, "ok")?, req_str(ln, "format_v2", &obj, "err")?,
                );
                if !is_hex64(digest) || ok != (err == "none") { return Err(NdjsonError::new(ln, "format_v2", "invalid format_v2 record")); }
                if ok {
                    let size_ok = match magic {
                        "HFSP" => fb == 140,
                        "HFSR" => fb == 240,
                        "HFVR" => fb == 252,
                        "HFGP" => fb >= 208,
                        "HFVH" | "HFMB" | "HFSC" => fb >= 20,
                        _ => return Err(NdjsonError::new(ln, "format_v2", "unknown magic")),
                    };
                    if !size_ok || (mask & 0x01C0) != 0 { return Err(NdjsonError::new(ln, "format_v2", "invalid frame size or retired bit")); }
                } else { other_rej += 1; }
            }
            "core" => {
                core_events += 1;
                let pre = model.canonical_bytes();
                if let Some(req) = core_ad.apply_obj(ln, &obj)? {
                    model.apply(&HistoryEvent::Core(req)).map_err(|e| NdjsonError::new(ln, "core", format!("{e}")))?;
                } else if model.apply(&HistoryEvent::Core(parse_core_request(ln, &obj)?)).is_ok() || model.canonical_bytes() != pre {
                    return Err(NdjsonError::new(ln, "core", "failed atomic rollback"));
                }
            }
            "namespace" => {
                namespace_events += 1;
                let pre = model.canonical_bytes();
                if let Some(req) = ns_ad.apply_obj(ln, &obj)? {
                    model.apply(&HistoryEvent::Namespace(req)).map_err(|e| NdjsonError::new(ln, "namespace", format!("{e}")))?;
                    model.namespace().validate().map_err(|e| NdjsonError::new(ln, "namespace", format!("{e}")))?;
                } else if model.apply(&HistoryEvent::Namespace(parse_namespace_request(ln, &obj)?)).is_ok() || model.canonical_bytes() != pre {
                    return Err(NdjsonError::new(ln, "namespace", "failed atomic rollback"));
                }
            }
            "publication" => {
                publication_events += 1;
                pub_ad.apply_line(ln, line).map_err(|e| NdjsonError::new(e.line, "publication", e.message))?;
                let op = parse_publication_op(ln, &obj)?;
                let pre = model.canonical_bytes();
                if req_str(ln, "publication", &obj, "expect")? == "ok" {
                    model.apply(&HistoryEvent::Publication(op)).map_err(|e| NdjsonError::new(ln, "publication", format!("{e}")))?;
                } else if model.apply(&HistoryEvent::Publication(op)).is_ok() || model.canonical_bytes() != pre {
                    return Err(NdjsonError::new(ln, "publication", "failed atomic rollback"));
                }
            }
            "session" => {
                session_events += 1;
                sess_ad.apply_obj(ln, &obj)?;
                let op = parse_session_op(ln, &obj)?;
                let pre = model.canonical_bytes();
                let exp = req_str(ln, "session", &obj, "expect")?;
                if exp == "ok" || exp.starts_with("outcome:") {
                    model.apply(&HistoryEvent::Session(op)).map_err(|e| NdjsonError::new(ln, "session", format!("{e}")))?;
                } else if model.apply(&HistoryEvent::Session(op)).is_ok() || model.canonical_bytes() != pre {
                    return Err(NdjsonError::new(ln, "session", "failed atomic rollback"));
                }
            }
            other => return Err(NdjsonError::new(ln, "replay", format!("unknown domain {other:?}"))),
        }
    }

    model.namespace().validate().map_err(|e| NdjsonError::new(events_total, "namespace", format!("{e}")))?;
    let replayed = ReplayModel::replay(config, model.history()).map_err(|e| NdjsonError::new(events_total, "replay", format!("{e}")))?;
    let live_bytes = model.canonical_bytes();
    if replayed.canonical_bytes() != live_bytes {
        return Err(NdjsonError::new(events_total, "replay", "re-replay canonical_bytes mismatch"));
    }
    Ok(TraceSummary {
        events_total, wal_events, format_v2_events, core_events, namespace_events, publication_events, session_events,
        rejections_verified: core_ad.rejections_verified + ns_ad.rejections_verified + pub_ad.rejections_verified + sess_ad.rejections_verified + other_rej,
        canonical_bytes_len: live_bytes.len(), passed: true,
    })
}
