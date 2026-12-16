//! Frozen, content-verifying workload inventory for the Community benchmark.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum WorkloadKind {
    Real,
    Macro,
    Micro,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    HigherIsBetter,
    LowerIsBetter,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResetPolicy {
    FreshRepository,
    PristineCheckout,
    EmptyDestination,
    RestoredDataset,
    EmptyWorkingTree,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verification {
    GitObjectAndTreeDigest,
    TreeDigest,
    ArtifactDigestAfterStablePublish,
    ByteDigest,
    WriteReadbackDigest,
    OperationTraceDigest,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommandTemplate {
    pub program: &'static str,
    pub arguments: &'static [&'static str],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Workload {
    pub id: &'static str,
    pub kind: WorkloadKind,
    pub primary_metric: &'static str,
    pub direction: Direction,
    pub reset: ResetPolicy,
    pub verification: Verification,
    pub command: CommandTemplate,
}

#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ContentDigest([u8; 32]);

impl ContentDigest {
    pub fn from_hex(value: &str) -> Result<Self, WorkloadError> {
        if value.len() != 64 {
            return Err(WorkloadError::InvalidDigest);
        }
        let mut bytes = [0; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
                .map_err(|_| WorkloadError::InvalidDigest)?;
        }
        Ok(Self(bytes))
    }

    pub fn to_hex(self) -> String {
        self.0.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

impl fmt::Debug for ContentDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

impl fmt::Display for ContentDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedOutput {
    workload_id: &'static str,
    expected: ContentDigest,
    observed: ContentDigest,
}

impl VerifiedOutput {
    pub fn workload_id(&self) -> &'static str { self.workload_id }
    pub fn expected(&self) -> ContentDigest { self.expected }
    pub fn observed(&self) -> ContentDigest { self.observed }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WorkloadError {
    InvalidInventory(String),
    InvalidDigest,
    EmptyOutput,
    ContentMismatch { expected: ContentDigest, observed: ContentDigest },
    UnresolvedToken { workload_id: String, token: String },
}

impl fmt::Display for WorkloadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for WorkloadError {}

fn substitute_tokens(
    workload_id: &str,
    raw: &str,
    bindings: &BTreeMap<&str, &str>,
) -> Result<String, WorkloadError> {
    let mut resolved = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(open) = rest.find('{') {
        resolved.push_str(&rest[..open]);
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find('}') else {
            return Err(WorkloadError::UnresolvedToken {
                workload_id: workload_id.into(),
                token: rest[open..].into(),
            });
        };
        let key = &after_open[..close];
        let Some(val) = bindings.get(key).copied().filter(|v| !v.is_empty()) else {
            return Err(WorkloadError::UnresolvedToken {
                workload_id: workload_id.into(),
                token: format!("{{{key}}}"),
            });
        };
        if val.contains('{') || val.contains('}') {
            return Err(WorkloadError::UnresolvedToken {
                workload_id: workload_id.into(),
                token: val.into(),
            });
        }
        resolved.push_str(val);
        rest = &after_open[close + 1..];
    }
    if rest.contains('}') {
        return Err(WorkloadError::UnresolvedToken {
            workload_id: workload_id.into(),
            token: rest.into(),
        });
    }
    resolved.push_str(rest);
    Ok(resolved)
}

impl Workload {
    /// Resolve all `{key}` runtime argument tokens into an executable argv
    /// (`argv[0] = program`), failing closed if any token remains unresolved.
    pub fn resolve_argv(
        &self,
        bindings: &BTreeMap<&str, &str>,
    ) -> Result<Vec<String>, WorkloadError> {
        let mut argv = Vec::with_capacity(self.command.arguments.len() + 1);
        argv.push(substitute_tokens(self.id, self.command.program, bindings)?);
        for arg in self.command.arguments {
            argv.push(substitute_tokens(self.id, arg, bindings)?);
        }
        Ok(argv)
    }

    /// Verify the canonical content/tree/trace bytes emitted by the adapter.
    /// Timing is deliberately absent from this API so callers cannot treat an
    /// unverified result as a scored sample.
    pub fn verify_output(
        &self,
        canonical_output: &[u8],
        expected: ContentDigest,
    ) -> Result<VerifiedOutput, WorkloadError> {
        if canonical_output.is_empty() {
            return Err(WorkloadError::EmptyOutput);
        }
        let observed = sha256(canonical_output);
        if observed != expected {
            return Err(WorkloadError::ContentMismatch { expected, observed });
        }
        Ok(VerifiedOutput { workload_id: self.id, expected, observed })
    }
}

pub fn inventory() -> Vec<Workload> {
    use Direction::{HigherIsBetter as Higher, LowerIsBetter as Lower};
    use ResetPolicy::*;
    use Verification::*;
    use WorkloadKind::*;
    vec![
        workload("git-clone", Real, "completion_time_ms", Lower, EmptyDestination,
                 GitObjectAndTreeDigest, "/usr/bin/git", &["clone", "--no-hardlinks", "{dataset}", "{work}"]),
        workload("git-fetch", Real, "completion_time_ms", Lower, FreshRepository,
                 GitObjectAndTreeDigest, "/usr/bin/git", &["-C", "{work}", "fetch", "--force", "origin"]),
        workload("git-status", Real, "completion_time_ms", Lower, PristineCheckout,
                 GitObjectAndTreeDigest, "/usr/bin/git", &["-C", "{work}", "status", "--porcelain=v2"]),
        workload("git-checkout", Real, "completion_time_ms", Lower, PristineCheckout,
                 GitObjectAndTreeDigest, "/usr/bin/git", &["-C", "{work}", "checkout", "--force", "{revision}"]),
        workload("checkout-build-loop", Real, "completion_time_ms", Lower, PristineCheckout,
                 TreeDigest, "/usr/bin/cmake", &["--build", "{build}", "--clean-first"]),
        workload("archive-extract", Real, "completion_time_ms", Lower, EmptyDestination,
                 TreeDigest, "/usr/bin/tar", &["--extract", "--file", "{dataset}", "--directory", "{work}"]),
        workload("tree-walk", Real, "completion_time_ms", Lower, RestoredDataset,
                 TreeDigest, "/usr/bin/find", &["{work}", "-xdev", "-print0"]),
        workload("artifact-publication", Real, "completion_time_ms", Lower, EmptyDestination,
                 ArtifactDigestAfterStablePublish, "hfs_benchmark_adapter_runner",
                 &["publish", "--source", "{dataset}", "--destination", "{work}", "--fsync"]),
        workload("sequential-read", Macro, "throughput_bytes_per_second", Higher, RestoredDataset,
                 ByteDigest, "/usr/bin/fio",
                 &["--name=sequential-read", "--rw=read", "--filename={dataset}", "--bs=1048576",
                   "--size={bytes}", "--direct={direct}", "--ioengine=psync", "--output-format=json"]),
        workload("sequential-write", Macro, "throughput_bytes_per_second", Higher, EmptyWorkingTree,
                 WriteReadbackDigest, "/usr/bin/fio",
                 &["--name=sequential-write", "--rw=write", "--filename={work}", "--bs=1048576",
                   "--size={bytes}", "--direct={direct}", "--fsync_on_close=1", "--verify=sha256",
                   "--do_verify=1", "--ioengine=psync", "--output-format=json"]),
        workload("random-4k-read", Macro, "throughput_operations_per_second", Higher, RestoredDataset,
                 ByteDigest, "/usr/bin/fio",
                 &["--name=random-4k-read", "--rw=randread", "--filename={dataset}", "--bs=4096",
                   "--size={bytes}", "--direct={direct}", "--ioengine=psync", "--output-format=json"]),
        workload("random-4k-write", Macro, "throughput_operations_per_second", Higher, EmptyWorkingTree,
                 WriteReadbackDigest, "/usr/bin/fio",
                 &["--name=random-4k-write", "--rw=randwrite", "--filename={work}", "--bs=4096",
                   "--size={bytes}", "--direct={direct}", "--end_fsync=1", "--verify=sha256",
                   "--do_verify=1", "--ioengine=psync", "--output-format=json"]),
        workload("metadata-lookup", Micro, "latency_ns", Lower, RestoredDataset,
                 OperationTraceDigest, "hfs_benchmark_adapter_runner",
                 &["metadata", "lookup", "--root", "{work}", "--emit-trace"]),
        workload("metadata-getattr", Micro, "latency_ns", Lower, RestoredDataset,
                 OperationTraceDigest, "hfs_benchmark_adapter_runner",
                 &["metadata", "getattr", "--root", "{work}", "--emit-trace"]),
        workload("metadata-create-unlink", Micro, "throughput_operations_per_second", Higher, EmptyWorkingTree,
                 OperationTraceDigest, "hfs_benchmark_adapter_runner",
                 &["metadata", "create-unlink", "--root", "{work}", "--fsync-parent", "--emit-trace"]),
        workload("metadata-rename", Micro, "throughput_operations_per_second", Higher, EmptyWorkingTree,
                 OperationTraceDigest, "hfs_benchmark_adapter_runner",
                 &["metadata", "rename", "--root", "{work}", "--fsync-parent", "--emit-trace"]),
    ]
}

#[allow(clippy::too_many_arguments)]
fn workload(
    id: &'static str,
    kind: WorkloadKind,
    primary_metric: &'static str,
    direction: Direction,
    reset: ResetPolicy,
    verification: Verification,
    program: &'static str,
    arguments: &'static [&'static str],
) -> Workload {
    Workload { id, kind, primary_metric, direction, reset, verification,
               command: CommandTemplate { program, arguments } }
}

pub fn validate_inventory(workloads: &[Workload]) -> Result<(), WorkloadError> {
    if workloads.len() != 16 {
        return Err(WorkloadError::InvalidInventory("exactly sixteen workloads are required".into()));
    }
    let ids: BTreeSet<_> = workloads.iter().map(|workload| workload.id).collect();
    if ids.len() != workloads.len() {
        return Err(WorkloadError::InvalidInventory("workload identifiers must be unique".into()));
    }
    if workloads.iter().any(|workload| workload.id.is_empty()
        || workload.primary_metric.is_empty()
        || workload.command.program.is_empty()
        || workload.command.arguments.is_empty()
        || workload.command.arguments.iter().any(|argument| argument.is_empty()))
    {
        return Err(WorkloadError::InvalidInventory("workloads require complete process argv and metrics".into()));
    }
    for workload in workloads {
        if workload.command.program.contains('{') || workload.command.program.contains('}') {
            return Err(WorkloadError::UnresolvedToken {
                workload_id: workload.id.into(),
                token: workload.command.program.into(),
            });
        }
    }
    let counts = [WorkloadKind::Real, WorkloadKind::Macro, WorkloadKind::Micro]
        .map(|kind| workloads.iter().filter(|workload| workload.kind == kind).count());
    if counts != [8, 4, 4] {
        return Err(WorkloadError::InvalidInventory("real/macro/micro inventory must be 8/4/4".into()));
    }
    Ok(())
}

pub fn sha256(input: &[u8]) -> ContentDigest {
    const INITIAL: [u32; 8] = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    const K: [u32; 64] = [
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
    ];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = input.to_vec(); padded.push(0x80);
    while padded.len() % 64 != 56 { padded.push(0); }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    let mut state = INITIAL;
    for chunk in padded.chunks_exact(64) {
        let mut words = [0u32; 64];
        for (index, word) in words[..16].iter_mut().enumerate() {
            *word = u32::from_be_bytes(chunk[index*4..index*4+4].try_into().expect("four bytes"));
        }
        for index in 16..64 {
            let s0=words[index-15].rotate_right(7)^words[index-15].rotate_right(18)^(words[index-15]>>3);
            let s1=words[index-2].rotate_right(17)^words[index-2].rotate_right(19)^(words[index-2]>>10);
            words[index]=words[index-16].wrapping_add(s0).wrapping_add(words[index-7]).wrapping_add(s1);
        }
        let [mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut h]=state;
        for index in 0..64 {
            let s1=e.rotate_right(6)^e.rotate_right(11)^e.rotate_right(25); let choice=(e&f)^(!e&g);
            let t1=h.wrapping_add(s1).wrapping_add(choice).wrapping_add(K[index]).wrapping_add(words[index]);
            let s0=a.rotate_right(2)^a.rotate_right(13)^a.rotate_right(22); let majority=(a&b)^(a&c)^(b&c);
            let t2=s0.wrapping_add(majority); h=g;g=f;f=e;e=d.wrapping_add(t1);d=c;c=b;b=a;a=t1.wrapping_add(t2);
        }
        for (slot,value) in state.iter_mut().zip([a,b,c,d,e,f,g,h]) { *slot=slot.wrapping_add(value); }
    }
    let mut output=[0u8;32];
    for (index,value) in state.iter().enumerate(){output[index*4..index*4+4].copy_from_slice(&value.to_be_bytes());}
    ContentDigest(output)
}
