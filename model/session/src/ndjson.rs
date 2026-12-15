use std::collections::BTreeMap;

use harnessfs_model_core::ndjson::{
    opt_u64, parse_json_object_line, req_hex_bytes, req_identity, req_str, req_u64, JsonValue,
    NdjsonError,
};

use crate::{
    AuthorityError, CapabilityCredential, CapabilityKind, CapabilityScope, ControlError, Mutation,
    MutationRejection, Request, RequestError, RequestOutcome, SessionModel, SessionToken,
};

fn cap_kind(line: usize, s: &str) -> Result<CapabilityKind, NdjsonError> {
    match s {
        "Lookup" => Ok(CapabilityKind::Lookup), "DirEnum" => Ok(CapabilityKind::DirEnum),
        "IAttr" => Ok(CapabilityKind::IAttr), "Data" => Ok(CapabilityKind::Data),
        "DirWrite" => Ok(CapabilityKind::DirWrite), "FileWrite" => Ok(CapabilityKind::FileWrite),
        _ => Err(NdjsonError::new(line, "session", format!("unknown cap_kind {s:?}"))),
    }
}
fn token(line: usize, m: &BTreeMap<String, JsonValue>) -> Result<SessionToken, NdjsonError> {
    Ok(SessionToken { client: req_identity(line, "session", m, "client")?, fencing_epoch: req_u64(line, "session", m, "fencing_epoch")? })
}
fn cred(line: usize, m: &BTreeMap<String, JsonValue>) -> Result<CapabilityCredential, NdjsonError> {
    Ok(CapabilityCredential {
        id: req_u64(line, "session", m, "cap_id")?, session: token(line, m)?,
        term: req_u64(line, "session", m, "term")?,
        scope: CapabilityScope::new(cap_kind(line, req_str(line, "session", m, "cap_kind")?)?, req_u64(line, "session", m, "object")?),
        expires_at: req_u64(line, "session", m, "expires_at")?, write_epoch: opt_u64(line, "session", m, "write_epoch")?,
    })
}

#[derive(Clone, Debug)]
pub struct SessionTraceAdapter {
    pub model: SessionModel,
    pub events_applied: usize,
    pub rejections_verified: usize,
}

impl SessionTraceAdapter {
    pub fn new(initial_term: u64, initial_time: u64, window: u64) -> Result<Self, ControlError> {
        Ok(Self { model: SessionModel::new(initial_term, initial_time, window)?, events_applied: 0, rejections_verified: 0 })
    }
    pub fn apply_line(&mut self, line: usize, text: &str) -> Result<(), NdjsonError> {
        self.apply_obj(line, &parse_json_object_line(line, "session", text)?)
    }
    pub fn apply_obj(&mut self, line: usize, obj: &BTreeMap<String, JsonValue>) -> Result<(), NdjsonError> {
        if req_str(line, "session", obj, "domain")? != "session" {
            return Err(NdjsonError::new(line, "session", "expected domain 'session'"));
        }
        let op = req_str(line, "session", obj, "op")?;
        let expect = req_str(line, "session", obj, "expect")?;
        let pre = self.model.canonical_bytes();
        match op {
            "open_session" => { let r = self.model.open_session(req_identity(line, "session", obj, "client")?, req_u64(line, "session", obj, "expires_at")?).map(|_| ()); self.check_ctrl(line, expect, &pre, r) }
            "renew_session" => { let r = self.model.renew_session(token(line, obj)?, req_u64(line, "session", obj, "expires_at")?); self.check_ctrl(line, expect, &pre, r) }
            "advance_time" => { let r = self.model.advance_time(req_u64(line, "session", obj, "proposed")?).map(|_| ()); self.check_ctrl(line, expect, &pre, r) }
            "elect" => { let r = self.model.elect(req_u64(line, "session", obj, "proposed")?); self.check_ctrl(line, expect, &pre, r) }
            "lose_callback" => { let r = self.model.lose_callback(token(line, obj)?).map(|_| ()); self.check_ctrl(line, expect, &pre, r) }
            "fence_session" => { let r = self.model.fence_session(token(line, obj)?).map(|_| ()); self.check_ctrl(line, expect, &pre, r) }
            "grant_capability" => { let r = self.model.grant_capability(token(line, obj)?, CapabilityScope::new(cap_kind(line, req_str(line, "session", obj, "cap_kind")?)?, req_u64(line, "session", obj, "object")?), req_u64(line, "session", obj, "expires_at")?).map(|_| ()); self.check_ctrl(line, expect, &pre, r) }
            "renew_capability" => { let r = self.model.renew_capability(&cred(line, obj)?, req_u64(line, "session", obj, "expires_at")?).map(|_| ()); self.check_ctrl(line, expect, &pre, r) }
            "recall" => { let r = self.model.recall(req_u64(line, "session", obj, "cap_id")?).map(|_| ()); self.check_ctrl(line, expect, &pre, r) }
            "ack_recall" => { let r = self.model.ack_recall(req_u64(line, "session", obj, "cap_id")?).map(|_| ()); self.check_ctrl(line, expect, &pre, r) }
            "acknowledge" => { let r = self.model.acknowledge(token(line, obj)?, req_u64(line, "session", obj, "proposed")?).map(|_| ()); self.check_ctrl(line, expect, &pre, r) }
            "compact_acked" => { let r = self.model.compact_acked(token(line, obj)?).map(|_| ()); self.check_ctrl(line, expect, &pre, r) }
            "authorize" => match self.model.authorize(&cred(line, obj)?) {
                Ok(()) if expect == "ok" => { self.events_applied += 1; Ok(()) }
                Err(err) => {
                    let ok = matches!(
                        (&err, expect),
                        (AuthorityError::RecallInProgress { .. }, "auth_err:RecallInProgress")
                            | (AuthorityError::StaleTerm { .. }, "auth_err:StaleTerm")
                            | (AuthorityError::SessionFenced { .. }, "auth_err:SessionFenced")
                            | (AuthorityError::LeaseExpired { .. }, "auth_err:LeaseExpired")
                            | (AuthorityError::Revoked { .. }, "auth_err:Revoked")
                            | (AuthorityError::WriteEpochFenced { .. }, "auth_err:WriteEpochFenced")
                    );
                    if ok { self.rejections_verified += 1; Ok(()) } else { Err(NdjsonError::new(line, "session", format!("expect={expect:?} mismatched {err:?}"))) }
                }
                Ok(()) => Err(NdjsonError::new(line, "session", "expected auth error")),
            },
            "apply_publish" => {
                let req = Request::new(token(line, obj)?, req_u64(line, "session", obj, "sequence")?, Mutation::Publish {
                    inode: req_u64(line, "session", obj, "object")?, credential: cred(line, obj)?, manifest: req_hex_bytes(line, "session", obj, "manifest_hex")?,
                });
                match self.model.apply(&req) {
                    Ok(res) => {
                        let ok = match (&res.outcome, expect) {
                            (RequestOutcome::Published { .. }, "outcome:Published") => true,
                            (RequestOutcome::Rejected(MutationRejection::RecallPending { .. }), "outcome:Rejected:RecallPending")
                            | (RequestOutcome::Rejected(MutationRejection::Authorization(AuthorityError::StaleTerm { .. })), "outcome:Rejected:StaleTerm")
                            | (RequestOutcome::Rejected(MutationRejection::Authorization(AuthorityError::RecallInProgress { .. })), "outcome:Rejected:RecallInProgress")
                            | (RequestOutcome::Rejected(MutationRejection::Authorization(AuthorityError::WriteEpochFenced { .. })), "outcome:Rejected:WriteEpochFenced") => true,
                            _ => false,
                        };
                        if !ok { return Err(NdjsonError::new(line, "session", format!("expect={expect:?} mismatched {:?}", res.outcome))); }
                        self.events_applied += 1;
                        if matches!(res.outcome, RequestOutcome::Rejected(_)) { self.rejections_verified += 1; }
                        Ok(())
                    }
                    Err(err) => {
                        if self.model.canonical_bytes() != pre { return Err(NdjsonError::new(line, "session", "mutated on RequestError")); }
                        let ok = matches!(
                            (&err, expect),
                            (RequestError::Acknowledged { .. }, "req_err:Acknowledged")
                                | (RequestError::ConflictingRetry { .. }, "req_err:ConflictingRetry")
                                | (RequestError::OutOfOrder { .. }, "req_err:OutOfOrder")
                                | (RequestError::WindowFull { .. }, "req_err:WindowFull")
                                | (RequestError::SessionFenced { .. }, "req_err:SessionFenced")
                        );
                        if ok { self.rejections_verified += 1; Ok(()) } else { Err(NdjsonError::new(line, "session", format!("expect={expect:?} mismatched {err:?}"))) }
                    }
                }
            }
            other => Err(NdjsonError::new(line, "session", format!("unknown op {other:?}"))),
        }
    }

    fn check_ctrl(&mut self, line: usize, expect: &str, pre: &[u8], res: Result<(), ControlError>) -> Result<(), NdjsonError> {
        match (res, expect) {
            (Ok(()), "ok") => { self.events_applied += 1; Ok(()) }
            (Err(err), _) => {
                if self.model.canonical_bytes() != pre { return Err(NdjsonError::new(line, "session", "mutated on ControlError")); }
                let ok = matches!(
                    (&err, expect),
                    (ControlError::CapabilityConflict { .. }, "ctrl_err:CapabilityConflict")
                        | (ControlError::TermNotIncreasing { .. }, "ctrl_err:TermNotIncreasing")
                        | (ControlError::SessionFenced { .. }, "ctrl_err:SessionFenced")
                );
                if ok { self.rejections_verified += 1; Ok(()) } else { Err(NdjsonError::new(line, "session", format!("expect={expect:?} mismatched {err}"))) }
            }
            (Ok(()), _) => Err(NdjsonError::new(line, "session", format!("expected {expect:?}, got Ok"))),
        }
    }
}
