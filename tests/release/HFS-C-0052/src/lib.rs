#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

const REBALANCE_PERCENT: u64 = 70;
const SOFT_PRESSURE_PERCENT: u64 = 80;
const HIGH_PERCENT: u64 = 85;
const CRITICAL_PERCENT: u64 = 90;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Watermark {
    BelowRebalance,
    Rebalance,
    SoftPressure,
    High,
    Critical,
    Full,
}

impl Watermark {
    fn name(self) -> &'static str {
        match self {
            Self::BelowRebalance => "below-rebalance",
            Self::Rebalance => "rebalance",
            Self::SoftPressure => "soft-pressure",
            Self::High => "high",
            Self::Critical => "critical",
            Self::Full => "full",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Error {
    NoSpace,
    CriticalWatermark,
    RepairReserve,
    ClusterReserveFrozen,
    AccountingUnderflow,
}

impl Error {
    fn name(self) -> &'static str {
        match self {
            Self::NoSpace => "no-space",
            Self::CriticalWatermark => "critical-watermark",
            Self::RepairReserve => "repair-reserve",
            Self::ClusterReserveFrozen => "cluster-reserve-frozen",
            Self::AccountingUnderflow => "accounting-underflow",
        }
    }
}

#[derive(Clone, Debug)]
struct Device {
    id: &'static str,
    total: u64,
    committed: u64,
    foreground_held: u64,
    repair_held: u64,
    repair_reserve: u64,
}

impl Device {
    fn new(id: &'static str, total: u64, committed: u64, repair_reserve: u64) -> Self {
        assert!(total > 0 && committed <= total && repair_reserve <= total);
        Self {
            id,
            total,
            committed,
            foreground_held: 0,
            repair_held: 0,
            repair_reserve,
        }
    }

    fn occupied(&self) -> u64 {
        self.committed + self.foreground_held + self.repair_held
    }

    fn critical_ceiling(&self) -> u64 {
        percent_floor(self.total, CRITICAL_PERCENT)
    }

    fn reserve_ceiling(&self) -> u64 {
        self.total - self.repair_reserve
    }

    fn foreground_ceiling(&self) -> u64 {
        self.critical_ceiling().min(self.reserve_ceiling())
    }

    fn watermark(&self) -> Watermark {
        classify(self.occupied(), self.total)
    }

    fn reserve_preserved(&self) -> bool {
        self.occupied() <= self.reserve_ceiling()
    }
}

#[derive(Clone, Debug)]
struct Ledger {
    devices: Vec<Device>,
}

impl Ledger {
    fn new(devices: Vec<Device>) -> Self {
        assert!(!devices.is_empty());
        Self { devices }
    }

    fn device(&self, id: &str) -> &Device {
        self.devices
            .iter()
            .find(|device| device.id == id)
            .expect("known device")
    }

    fn device_mut(&mut self, id: &str) -> &mut Device {
        self.devices
            .iter_mut()
            .find(|device| device.id == id)
            .expect("known device")
    }

    fn foreground_reserve_invariant(&self) -> bool {
        self.devices.iter().all(Device::reserve_preserved)
    }

    fn hold_foreground(&mut self, id: &str, bytes: u64) -> Result<(), Error> {
        if !self.foreground_reserve_invariant() {
            return Err(Error::ClusterReserveFrozen);
        }
        let device = self.device(id);
        let used = device.occupied();
        if bytes > device.total - used {
            return Err(Error::NoSpace);
        }
        let available = device.foreground_ceiling().saturating_sub(used);
        if bytes > available {
            return if device.reserve_ceiling() <= device.critical_ceiling() {
                Err(Error::RepairReserve)
            } else {
                Err(Error::CriticalWatermark)
            };
        }
        self.device_mut(id).foreground_held += bytes;
        assert!(self.foreground_reserve_invariant());
        Ok(())
    }

    fn commit_foreground(&mut self, id: &str, bytes: u64) -> Result<(), Error> {
        self.hold_foreground(id, bytes)?;
        let device = self.device_mut(id);
        device.foreground_held -= bytes;
        device.committed += bytes;
        assert!(device.reserve_preserved());
        Ok(())
    }

    fn release_foreground(&mut self, id: &str, bytes: u64) -> Result<(), Error> {
        let device = self.device_mut(id);
        if bytes > device.foreground_held {
            return Err(Error::AccountingUnderflow);
        }
        device.foreground_held -= bytes;
        Ok(())
    }

    fn hold_repair(&mut self, id: &str, bytes: u64) -> Result<(), Error> {
        let device = self.device_mut(id);
        if bytes > device.total - device.occupied() {
            return Err(Error::NoSpace);
        }
        device.repair_held += bytes;
        Ok(())
    }

    fn commit_repair(&mut self, id: &str, bytes: u64) -> Result<(), Error> {
        self.hold_repair(id, bytes)?;
        let device = self.device_mut(id);
        device.repair_held -= bytes;
        device.committed += bytes;
        Ok(())
    }

    fn release_repair(&mut self, id: &str, bytes: u64) -> Result<(), Error> {
        let device = self.device_mut(id);
        if bytes > device.repair_held {
            return Err(Error::AccountingUnderflow);
        }
        device.repair_held -= bytes;
        Ok(())
    }

    fn reclaim(&mut self, id: &str, bytes: u64) -> Result<(), Error> {
        let device = self.device_mut(id);
        if bytes > device.committed {
            return Err(Error::AccountingUnderflow);
        }
        device.committed -= bytes;
        Ok(())
    }
}

fn percent_floor(total: u64, percent: u64) -> u64 {
    (total / 100) * percent + ((total % 100) * percent) / 100
}

fn percent_ceil(total: u64, percent: u64) -> u64 {
    let floor = percent_floor(total, percent);
    if ((total % 100) * percent) % 100 == 0 {
        floor
    } else {
        floor + 1
    }
}

fn classify(used: u64, total: u64) -> Watermark {
    if used >= total {
        Watermark::Full
    } else if used >= percent_ceil(total, CRITICAL_PERCENT) {
        Watermark::Critical
    } else if used >= percent_ceil(total, HIGH_PERCENT) {
        Watermark::High
    } else if used >= percent_ceil(total, SOFT_PRESSURE_PERCENT) {
        Watermark::SoftPressure
    } else if used >= percent_ceil(total, REBALANCE_PERCENT) {
        Watermark::Rebalance
    } else {
        Watermark::BelowRebalance
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Transition {
    operation: &'static str,
    used: u64,
    watermark: Watermark,
}

fn record(trace: &mut Vec<Transition>, ledger: &Ledger, operation: &'static str) {
    let device = ledger.device("d0");
    trace.push(Transition {
        operation,
        used: device.occupied(),
        watermark: device.watermark(),
    });
}

fn watermark_round_trip() -> Vec<Transition> {
    let mut ledger = Ledger::new(vec![Device::new("d0", 1000, 699, 0)]);
    let mut trace = Vec::new();
    record(&mut trace, &ledger, "start");
    for (operation, bytes) in [
        ("foreground+1", 1),
        ("foreground+100", 100),
        ("foreground+50a", 50),
        ("foreground+50b", 50),
    ] {
        ledger.commit_foreground("d0", bytes).unwrap();
        record(&mut trace, &ledger, operation);
    }
    assert_eq!(
        ledger.hold_foreground("d0", 1),
        Err(Error::CriticalWatermark)
    );
    record(&mut trace, &ledger, "foreground+1-rejected");
    ledger.hold_repair("d0", 100).unwrap();
    record(&mut trace, &ledger, "repair-hold+100");
    ledger.release_repair("d0", 100).unwrap();
    record(&mut trace, &ledger, "repair-release-100");
    for (operation, bytes) in [
        ("reclaim-1", 1),
        ("reclaim-50a", 50),
        ("reclaim-50b", 50),
        ("reclaim-100", 100),
    ] {
        ledger.reclaim("d0", bytes).unwrap();
        record(&mut trace, &ledger, operation);
    }
    trace
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ReserveEvent {
    operation: &'static str,
    result: &'static str,
    a_used: u64,
    b_used: u64,
    invariant: bool,
}

fn reserve_freeze_round_trip() -> Vec<ReserveEvent> {
    let mut ledger = Ledger::new(vec![
        Device::new("a", 1000, 700, 200),
        Device::new("b", 1000, 100, 200),
    ]);
    let mut events = Vec::new();
    let mut push = |operation, result, ledger: &Ledger| {
        events.push(ReserveEvent {
            operation,
            result,
            a_used: ledger.device("a").occupied(),
            b_used: ledger.device("b").occupied(),
            invariant: ledger.foreground_reserve_invariant(),
        });
    };

    ledger.commit_foreground("a", 100).unwrap();
    push("foreground-a+100", "accepted", &ledger);
    let error = ledger.hold_foreground("a", 1).unwrap_err();
    push("foreground-a+1", error.name(), &ledger);
    ledger.commit_repair("a", 150).unwrap();
    push("repair-a+150", "accepted", &ledger);
    let error = ledger.hold_foreground("b", 1).unwrap_err();
    push("foreground-b+1-frozen", error.name(), &ledger);
    ledger.reclaim("a", 150).unwrap();
    push("reclaim-a-150", "accepted", &ledger);
    ledger.hold_foreground("b", 1).unwrap();
    push("foreground-b+1-resumed", "accepted", &ledger);
    ledger.release_foreground("b", 1).unwrap();
    push("foreground-b-release-1", "accepted", &ledger);
    events
}

fn expected_watermark_trace() -> Vec<Transition> {
    use Watermark::*;
    vec![
        Transition {
            operation: "start",
            used: 699,
            watermark: BelowRebalance,
        },
        Transition {
            operation: "foreground+1",
            used: 700,
            watermark: Rebalance,
        },
        Transition {
            operation: "foreground+100",
            used: 800,
            watermark: SoftPressure,
        },
        Transition {
            operation: "foreground+50a",
            used: 850,
            watermark: High,
        },
        Transition {
            operation: "foreground+50b",
            used: 900,
            watermark: Critical,
        },
        Transition {
            operation: "foreground+1-rejected",
            used: 900,
            watermark: Critical,
        },
        Transition {
            operation: "repair-hold+100",
            used: 1000,
            watermark: Full,
        },
        Transition {
            operation: "repair-release-100",
            used: 900,
            watermark: Critical,
        },
        Transition {
            operation: "reclaim-1",
            used: 899,
            watermark: High,
        },
        Transition {
            operation: "reclaim-50a",
            used: 849,
            watermark: SoftPressure,
        },
        Transition {
            operation: "reclaim-50b",
            used: 799,
            watermark: Rebalance,
        },
        Transition {
            operation: "reclaim-100",
            used: 699,
            watermark: BelowRebalance,
        },
    ]
}

fn expected_reserve_events() -> Vec<ReserveEvent> {
    vec![
        ReserveEvent { operation: "foreground-a+100", result: "accepted", a_used: 800, b_used: 100, invariant: true },
        ReserveEvent { operation: "foreground-a+1", result: "repair-reserve", a_used: 800, b_used: 100, invariant: true },
        ReserveEvent { operation: "repair-a+150", result: "accepted", a_used: 950, b_used: 100, invariant: false },
        ReserveEvent { operation: "foreground-b+1-frozen", result: "cluster-reserve-frozen", a_used: 950, b_used: 100, invariant: false },
        ReserveEvent { operation: "reclaim-a-150", result: "accepted", a_used: 800, b_used: 100, invariant: true },
        ReserveEvent { operation: "foreground-b+1-resumed", result: "accepted", a_used: 800, b_used: 101, invariant: true },
        ReserveEvent { operation: "foreground-b-release-1", result: "accepted", a_used: 800, b_used: 100, invariant: true },
    ]
}

fn validate_oracle() -> Result<(), String> {
    let trace = watermark_round_trip();
    if trace != expected_watermark_trace() {
        return Err(format!("watermark trace differs: {trace:?}"));
    }
    let states: Vec<_> = trace.iter().map(|entry| entry.watermark.name()).collect();
    for expected in [
        "below-rebalance",
        "rebalance",
        "soft-pressure",
        "high",
        "critical",
        "full",
    ] {
        if !states.contains(&expected) {
            return Err(format!("watermark trace omits {expected}"));
        }
    }
    let reserve = reserve_freeze_round_trip();
    if reserve != expected_reserve_events() {
        return Err(format!("repair-reserve trace differs: {reserve:?}"));
    }
    Ok(())
}

pub fn validate_manifest(
    cmake: &Path,
    verifier: &Path,
    source_root: &Path,
    manifest: &Path,
) -> Result<(), String> {
    let output = Command::new(cmake)
        .arg(format!("-DHFS_EVIDENCE_MANIFEST={}", manifest.display()))
        .arg(format!("-DHFS_SOURCE_ROOT={}", source_root.display()))
        .arg("-P")
        .arg(verifier)
        .output()
        .map_err(|error| format!("execute {}: {error}", cmake.display()))?;
    if !output.status.success() {
        return Err(format!(
            "manifest verifier exited {}: {}{}",
            output
                .status
                .code()
                .map_or_else(|| "by signal".to_string(), |code| code.to_string()),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        ));
    }
    validate_oracle()
}

struct Arguments {
    cmake: PathBuf,
    verifier: PathBuf,
    source_root: PathBuf,
    manifest: PathBuf,
}

fn parse_arguments<I>(arguments: I) -> Result<Arguments, String>
where
    I: IntoIterator<Item = String>,
{
    let mut values = arguments.into_iter();
    let program = values.next().unwrap_or_else(|| "validator".to_string());
    let mut cmake = PathBuf::from("cmake");
    let mut verifier = None;
    let mut source_root = None;
    let mut manifest = None;
    while let Some(option) = values.next() {
        let value = values
            .next()
            .ok_or_else(|| format!("{option} requires a value"))?;
        match option.as_str() {
            "--cmake" => cmake = PathBuf::from(value),
            "--verifier" => verifier = Some(PathBuf::from(value)),
            "--source-root" => source_root = Some(PathBuf::from(value)),
            "--manifest" => manifest = Some(PathBuf::from(value)),
            _ => return Err(format!("unknown option {option}\nusage: {program} --verifier PATH --source-root PATH --manifest PATH [--cmake PATH]")),
        }
    }
    Ok(Arguments {
        cmake,
        verifier: verifier.ok_or_else(|| "--verifier is required".to_string())?,
        source_root: source_root.ok_or_else(|| "--source-root is required".to_string())?,
        manifest: manifest.ok_or_else(|| "--manifest is required".to_string())?,
    })
}

pub fn main_entry<I>(arguments: I) -> Result<(), String>
where
    I: IntoIterator<Item = String>,
{
    let arguments = parse_arguments(arguments)?;
    validate_manifest(
        &arguments.cmake,
        &arguments.verifier,
        &arguments.source_root,
        &arguments.manifest,
    )?;
    println!(
        "watermark and repair-reserve evidence passed: 12 transitions, 7 reserve events"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn paths() -> (PathBuf, PathBuf, PathBuf) {
        let crate_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let source_root = crate_root.join("../../..");
        let manifest = source_root.join(
            "Artifacts/evidence/HFS-C-0052/watermark-repair-reserve.v1.json",
        );
        let verifier = crate_root.join("verify_manifest.cmake");
        (source_root, manifest, verifier)
    }

    #[test]
    fn every_watermark_fills_and_drains() {
        let trace = watermark_round_trip();
        assert_eq!(trace, expected_watermark_trace());
        assert_eq!(trace.first().unwrap().used, trace.last().unwrap().used);
        assert_eq!(trace[4].used, trace[5].used);
        assert_eq!(trace[4].watermark, trace[5].watermark);
        assert_eq!(trace[6].watermark, Watermark::Full);
    }

    #[test]
    fn foreground_never_consumes_repair_reserve() {
        assert_eq!(reserve_freeze_round_trip(), expected_reserve_events());
    }

    #[test]
    fn checked_in_manifest_is_digest_and_semantics_bound() {
        let (source_root, manifest, verifier) = paths();
        validate_manifest(Path::new("cmake"), &verifier, &source_root, &manifest).unwrap();
    }

    #[test]
    fn tampered_manifest_fails_closed() {
        let (source_root, manifest, verifier) = paths();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temporary = env::temp_dir().join(format!(
            "hfs-c0052-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&temporary).unwrap();
        let tampered = temporary.join("evidence.json");
        let content = fs::read_to_string(&manifest).unwrap();
        fs::write(
            &tampered,
            content.replacen("\"critical_percent\": 90", "\"critical_percent\": 91", 1),
        )
        .unwrap();
        let rejected = validate_manifest(
            Path::new("cmake"),
            &verifier,
            &source_root,
            &tampered,
        );
        fs::remove_dir_all(&temporary).unwrap();
        assert!(rejected.is_err());
    }
}
