use std::collections::BTreeMap;

use harnessfs_model_core::ndjson::{
    opt_str, opt_u32, opt_u64, parse_json_object_line, req_identity, req_str, req_u64, JsonValue,
    NdjsonError,
};
use harnessfs_model_core::ReplayClockError;

use crate::{
    ApplyError, ApplyOutcome, AttributeChange, DirectoryCookie, InodeHandle, InodeKind,
    ModelError, Name, NamespaceConfig, NamespaceModel, NewInode, OpenPin, Operation, QuotaLimits,
    RenameMode, Request,
};

fn name(line: usize, s: &str) -> Result<Name, NdjsonError> {
    Name::try_from(s).map_err(|e| NdjsonError::new(line, "namespace", format!("bad name: {e}")))
}
fn kind(line: usize, s: &str) -> Result<InodeKind, NdjsonError> {
    match s {
        "regular" => Ok(InodeKind::Regular),
        "directory" => Ok(InodeKind::Directory),
        "symlink" => Ok(InodeKind::Symlink),
        _ => Err(NdjsonError::new(line, "namespace", format!("unknown kind {s:?}"))),
    }
}
fn handle(line: usize, m: &BTreeMap<String, JsonValue>, ik: &str, gk: &str) -> Result<InodeHandle, NdjsonError> {
    Ok(InodeHandle { ino: req_u64(line, "namespace", m, ik)?, generation: req_u64(line, "namespace", m, gk)? })
}
fn opt_handle(line: usize, m: &BTreeMap<String, JsonValue>, ik: &str, gk: &str) -> Result<Option<InodeHandle>, NdjsonError> {
    match (opt_u64(line, "namespace", m, ik)?, opt_u64(line, "namespace", m, gk)?) {
        (Some(ino), Some(generation)) => Ok(Some(InodeHandle { ino, generation })),
        (None, None) => Ok(None),
        _ => Err(NdjsonError::new(line, "namespace", "incomplete handle")),
    }
}

pub fn parse_namespace_request(line: usize, m: &BTreeMap<String, JsonValue>) -> Result<Request, NdjsonError> {
    let client = req_identity(line, "namespace", m, "client")?;
    let sequence = req_u64(line, "namespace", m, "sequence")?;
    let op = match req_str(line, "namespace", m, "op")? {
        "lookup" => Operation::Lookup {
            parent: handle(line, m, "parent_ino", "parent_gen")?,
            name: name(line, req_str(line, "namespace", m, "name")?)?,
        },
        "create" => Operation::Create {
            parent: handle(line, m, "parent_ino", "parent_gen")?,
            name: name(line, req_str(line, "namespace", m, "name")?)?,
            inode: NewInode {
                kind: kind(line, req_str(line, "namespace", m, "kind")?)?,
                mode: opt_u32(line, "namespace", m, "mode")?.unwrap_or(0o644),
                uid: opt_u32(line, "namespace", m, "uid")?.unwrap_or(1000),
                gid: opt_u32(line, "namespace", m, "gid")?.unwrap_or(1000),
                logical_bytes: opt_u64(line, "namespace", m, "logical_bytes")?.unwrap_or(0),
                raw_bytes: opt_u64(line, "namespace", m, "raw_bytes")?.unwrap_or(0),
            },
        },
        "getattr" => Operation::GetAttr { inode: handle(line, m, "inode_ino", "inode_gen")? },
        "setattr" => Operation::SetAttr {
            inode: handle(line, m, "inode_ino", "inode_gen")?,
            expected_attribute_generation: req_u64(line, "namespace", m, "expected_attr_gen")?,
            change: AttributeChange {
                mode: opt_u32(line, "namespace", m, "mode")?,
                uid: opt_u32(line, "namespace", m, "uid")?,
                gid: opt_u32(line, "namespace", m, "gid")?,
                logical_bytes: opt_u64(line, "namespace", m, "logical_bytes")?,
                raw_bytes: opt_u64(line, "namespace", m, "raw_bytes")?,
            },
        },
        "link" => Operation::Link {
            inode: handle(line, m, "inode_ino", "inode_gen")?,
            parent: handle(line, m, "parent_ino", "parent_gen")?,
            name: name(line, req_str(line, "namespace", m, "name")?)?,
        },
        "unlink" => Operation::Unlink {
            parent: handle(line, m, "parent_ino", "parent_gen")?,
            name: name(line, req_str(line, "namespace", m, "name")?)?,
            expected: opt_handle(line, m, "expected_ino", "expected_gen")?,
        },
        "rename" => {
            let mode = match opt_str(line, "namespace", m, "rename_mode")?.unwrap_or("no_replace") {
                "replace" => RenameMode::Replace,
                "no_replace" => RenameMode::NoReplace,
                "exchange" => RenameMode::Exchange,
                other => return Err(NdjsonError::new(line, "namespace", format!("unknown rename_mode {other:?}"))),
            };
            Operation::Rename {
                old_parent: handle(line, m, "parent_ino", "parent_gen")?,
                old_name: name(line, req_str(line, "namespace", m, "name")?)?,
                new_parent: handle(line, m, "new_parent_ino", "new_parent_gen")?,
                new_name: name(line, req_str(line, "namespace", m, "new_name")?)?,
                mode,
                expected_source: opt_handle(line, m, "expected_ino", "expected_gen")?,
            }
        }
        "open" => Operation::Open { inode: handle(line, m, "inode_ino", "inode_gen")? },
        "close" => Operation::Close {
            pin: OpenPin { id: req_u64(line, "namespace", m, "pin_id")?, inode: handle(line, m, "inode_ino", "inode_gen")? },
        },
        "readdir" => {
            let directory = handle(line, m, "parent_ino", "parent_gen")?;
            let cookie = match (opt_u64(line, "namespace", m, "cookie_gen")?, opt_str(line, "namespace", m, "cookie_after")?) {
                (Some(generation), Some(after)) => Some(DirectoryCookie { directory, generation, after: name(line, after)? }),
                (None, None) => None,
                _ => return Err(NdjsonError::new(line, "namespace", "incomplete readdir cookie")),
            };
            Operation::ReadDir { directory, cookie, limit: opt_u32(line, "namespace", m, "limit")?.unwrap_or(64) }
        }
        "get-quota" => Operation::GetQuota { directory: handle(line, m, "parent_ino", "parent_gen")? },
        "set-quota" => Operation::SetQuota {
            directory: handle(line, m, "parent_ino", "parent_gen")?,
            limits: QuotaLimits {
                logical_bytes: opt_u64(line, "namespace", m, "logical_limit")?,
                raw_bytes: opt_u64(line, "namespace", m, "raw_limit")?,
            },
        },
        other => return Err(NdjsonError::new(line, "namespace", format!("unknown op {other:?}"))),
    };
    Ok(Request::new(client, sequence, op))
}

#[derive(Clone, Debug)]
pub struct NamespaceTraceAdapter {
    pub model: NamespaceModel,
    pub events_applied: usize,
    pub rejections_verified: usize,
}

impl NamespaceTraceAdapter {
    pub fn new(config: NamespaceConfig) -> Result<Self, ReplayClockError> {
        Ok(Self { model: NamespaceModel::new(config)?, events_applied: 0, rejections_verified: 0 })
    }
    pub fn apply_line(&mut self, line: usize, text: &str) -> Result<Option<Request>, NdjsonError> {
        self.apply_obj(line, &parse_json_object_line(line, "namespace", text)?)
    }
    pub fn apply_obj(&mut self, line: usize, obj: &BTreeMap<String, JsonValue>) -> Result<Option<Request>, NdjsonError> {
        if req_str(line, "namespace", obj, "domain")? != "namespace" {
            return Err(NdjsonError::new(line, "namespace", "expected domain 'namespace'"));
        }
        let req = parse_namespace_request(line, obj)?;
        let expect = req_str(line, "namespace", obj, "expect")?;
        let pre = self.model.snapshot();
        match self.model.apply(&req) {
            Ok(outcome) => {
                self.model.validate().map_err(|e| NdjsonError::new(line, "namespace", format!("invariant: {e}")))?;
                let matched = match (&outcome, expect) {
                    (ApplyOutcome::Applied(r), "ok") => r.status.is_ok(),
                    (ApplyOutcome::Retried(_), "retry") => true,
                    (ApplyOutcome::Applied(r), _) => matches!(
                        (&r.status, expect),
                        (Err(ModelError::Stale { .. }), "err:Stale")
                            | (Err(ModelError::Conflict { .. }), "err:Conflict")
                            | (Err(ModelError::QuotaExceeded { .. }), "err:QuotaExceeded")
                            | (Err(ModelError::DirectoryNotEmpty { .. }), "err:DirectoryNotEmpty")
                            | (Err(ModelError::RenameCycle { .. }), "err:RenameCycle")
                            | (Err(ModelError::NotFound { .. }), "err:NotFound")
                            | (Err(ModelError::AlreadyExists { .. }), "err:AlreadyExists")
                            | (Err(ModelError::StaleCookie { .. }), "err:StaleCookie")
                    ),
                    _ => false,
                };
                if !matched {
                    return Err(NdjsonError::new(line, "namespace", format!("expect={expect:?} mismatched {outcome:?}")));
                }
                self.events_applied += 1;
                if outcome.response().status.is_err() { self.rejections_verified += 1; }
                Ok(Some(req))
            }
            Err(err) => {
                if self.model.snapshot() != pre {
                    return Err(NdjsonError::new(line, "namespace", "model mutated on ApplyError"));
                }
                let matched = matches!(
                    (&err, expect),
                    (ApplyError::ConflictingRetry { .. }, "apply_err:ConflictingRetry")
                        | (ApplyError::InvalidClient, "apply_err:InvalidClient")
                );
                if matched { self.rejections_verified += 1; Ok(None) }
                else { Err(NdjsonError::new(line, "namespace", format!("expect={expect:?} mismatched {err}"))) }
            }
        }
    }
}
