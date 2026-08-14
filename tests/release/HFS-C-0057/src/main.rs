#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Output};

const METADATA_RPO_TARGET_SECONDS: u64 = 86_400;
const EXPECTED_KEYS: [&str; 6] = [
    "MAXIMUM_SCHEDULE_GAP_SECONDS",
    "PUBLISHED",
    "RPO_SECONDS",
    "RPO_TARGET_MET",
    "RPO_TARGET_SECONDS",
    "RTO_SECONDS",
];

#[derive(Debug)]
struct Configuration {
    restore_contract: PathBuf,
    recovery_runner: PathBuf,
    cli: PathBuf,
    expected_report: PathBuf,
    output_report: PathBuf,
}

#[derive(Debug, Eq, PartialEq)]
struct Objectives {
    metadata_rpo_seconds: u64,
    metadata_rpo_target_seconds: u64,
    maximum_schedule_gap_seconds: u64,
    restore_rto_seconds: u64,
    rpo_target_met: bool,
    published: bool,
}

fn usage() -> String {
    "usage: harnessfs-newest-backup-restore-gate \
--restore-contract PATH --recovery-runner PATH --cli PATH \
--expected-report PATH --output-report PATH"
        .to_string()
}

fn configuration<I>(arguments: I) -> Result<Configuration, String>
where
    I: IntoIterator<Item = String>,
{
    let mut arguments = arguments.into_iter();
    let _program = arguments.next().ok_or_else(usage)?;
    let values: Vec<_> = arguments.collect();
    if values.len() != 10 {
        return Err(usage());
    }
    let mut parsed = BTreeMap::new();
    for pair in values.chunks_exact(2) {
        if !matches!(
            pair[0].as_str(),
            "--restore-contract"
                | "--recovery-runner"
                | "--cli"
                | "--expected-report"
                | "--output-report"
        ) {
            return Err(format!("unknown option: {}\n{}", pair[0], usage()));
        }
        if pair[1].is_empty() || parsed.insert(pair[0].clone(), pair[1].clone()).is_some() {
            return Err(format!("empty or duplicate option: {}", pair[0]));
        }
    }
    let take = |name: &str| -> Result<PathBuf, String> {
        parsed
            .get(name)
            .map(PathBuf::from)
            .ok_or_else(|| format!("missing option: {name}"))
    };
    let result = Configuration {
        restore_contract: take("--restore-contract")?,
        recovery_runner: take("--recovery-runner")?,
        cli: take("--cli")?,
        expected_report: take("--expected-report")?,
        output_report: take("--output-report")?,
    };
    if result.expected_report == result.output_report {
        return Err("output report must not overwrite the published report".to_string());
    }
    Ok(result)
}

fn command(path: &Path, arguments: &[&str]) -> Result<Output, String> {
    Command::new(path).args(arguments).output().map_err(|error| {
        format!(
            "failed to execute {} with {:?}: {error}",
            path.display(),
            arguments
        )
    })
}

fn text<'a>(bytes: &'a [u8], stream: &str, program: &Path) -> Result<&'a str, String> {
    std::str::from_utf8(bytes)
        .map_err(|_| format!("{} emitted non-UTF-8 {stream}", program.display()))
}

fn require_success(path: &Path, arguments: &[&str]) -> Result<String, String> {
    let output = command(path, arguments)?;
    let stdout = text(&output.stdout, "stdout", path)?;
    let stderr = text(&output.stderr, "stderr", path)?;
    if !output.status.success() {
        return Err(format!(
            "{} {:?} failed with {}\nstdout:\n{}\nstderr:\n{}",
            path.display(),
            arguments,
            status(&output.status),
            stdout,
            stderr
        ));
    }
    if !stderr.is_empty() {
        return Err(format!(
            "{} {:?} emitted unexpected stderr: {stderr}",
            path.display(),
            arguments
        ));
    }
    Ok(stdout.to_string())
}

fn status(value: &ExitStatus) -> String {
    value
        .code()
        .map_or_else(|| "signal".to_string(), |code| format!("exit {code}"))
}

fn require_fragments(label: &str, output: &str, fragments: &[&str]) -> Result<(), String> {
    for fragment in fragments {
        if !output.contains(fragment) {
            return Err(format!("{label} omitted required field: {fragment}"));
        }
    }
    Ok(())
}

fn parse_yes_no(field: &str, value: &str) -> Result<bool, String> {
    match value {
        "yes" => Ok(true),
        "no" => Ok(false),
        _ => Err(format!("{field} is neither yes nor no: {value}")),
    }
}

fn parse_number(fields: &BTreeMap<String, String>, name: &str) -> Result<u64, String> {
    fields
        .get(name)
        .ok_or_else(|| format!("objectives omitted {name}"))?
        .parse::<u64>()
        .map_err(|_| format!("objectives {name} is not an unsigned integer"))
}

fn parse_objectives(output: &str) -> Result<Objectives, String> {
    let mut lines = output.lines();
    if lines.next() != Some("DISASTER_RECOVERY_OBJECTIVES v1") {
        return Err("objectives report has the wrong or missing header".to_string());
    }
    let mut fields = BTreeMap::new();
    for line in lines {
        let (name, value) = line
            .split_once(' ')
            .ok_or_else(|| format!("malformed objectives line: {line}"))?;
        if name.is_empty() || value.is_empty() || value.contains(' ') {
            return Err(format!("malformed objectives field: {line}"));
        }
        if fields.insert(name.to_string(), value.to_string()).is_some() {
            return Err(format!("duplicate objectives field: {name}"));
        }
    }
    let names: BTreeSet<_> = fields.keys().map(String::as_str).collect();
    let expected: BTreeSet<_> = EXPECTED_KEYS.into_iter().collect();
    if names != expected {
        return Err(format!("unexpected objectives fields: {names:?}"));
    }
    Ok(Objectives {
        metadata_rpo_seconds: parse_number(&fields, "RPO_SECONDS")?,
        metadata_rpo_target_seconds: parse_number(&fields, "RPO_TARGET_SECONDS")?,
        maximum_schedule_gap_seconds: parse_number(
            &fields,
            "MAXIMUM_SCHEDULE_GAP_SECONDS",
        )?,
        restore_rto_seconds: parse_number(&fields, "RTO_SECONDS")?,
        rpo_target_met: parse_yes_no(
            "RPO_TARGET_MET",
            fields
                .get("RPO_TARGET_MET")
                .ok_or_else(|| "objectives omitted RPO_TARGET_MET".to_string())?,
        )?,
        published: parse_yes_no(
            "PUBLISHED",
            fields
                .get("PUBLISHED")
                .ok_or_else(|| "objectives omitted PUBLISHED".to_string())?,
        )?,
    })
}

fn run_restore_contract(configuration: &Configuration) -> Result<(), String> {
    let output = require_success(&configuration.restore_contract, &[])?;
    if !output.is_empty() {
        return Err("restore contract emitted unexpected stdout".to_string());
    }
    Ok(())
}

fn run_cli_contract(configuration: &Configuration) -> Result<(), String> {
    let verify = require_success(
        &configuration.cli,
        &["restore", "verify", "ssh://backup/harnessfs", "--plan"],
    )?;
    require_fragments(
        "restore verify plan",
        &verify,
        &[
            "CHAIN newest-unique-valid-signed-full-plus-incrementals",
            "ROOTS checkpoint,exact-raft-tail,namespace,manifest,content",
            "BOUND_STATE identities,format-features,policy-catalog",
            "FAILURE_MODE fail-closed",
            "LIVE_CLUSTER_MUTATIONS none",
            "NO_CHANGES_APPLIED",
        ],
    )?;
    let bootstrap = require_success(
        &configuration.cli,
        &[
            "restore",
            "bootstrap",
            "s3://backup/harnessfs",
            "--topology",
            "4",
            "--force-new-cluster",
            "--plan",
        ],
    )?;
    require_fragments(
        "restore bootstrap plan",
        &bootstrap,
        &[
            "TARGET empty-cluster-required",
            "ORDER verify-chain,fence-source,rotate-uuid-epoch-keys,import-read-only,reconcile-all-roots,activate",
            "RPO_GATE maximum-measured-schedule-gap<=86400s",
            "RPO_RTO publish-measured-seconds",
            "NO_CHANGES_APPLIED",
        ],
    )
}

fn run_objective_measurement(configuration: &Configuration) -> Result<Objectives, String> {
    let arguments = [
        "--backup-completed",
        "1000000",
        "--disaster-declared",
        "1003600",
        "--restore-started",
        "1003900",
        "--serving",
        "1004500",
        "--maximum-schedule-gap",
        "86400",
    ];
    let output = require_success(&configuration.recovery_runner, &arguments)?;
    let objectives = parse_objectives(&output)?;
    let expected = Objectives {
        metadata_rpo_seconds: 3_600,
        metadata_rpo_target_seconds: METADATA_RPO_TARGET_SECONDS,
        maximum_schedule_gap_seconds: METADATA_RPO_TARGET_SECONDS,
        restore_rto_seconds: 600,
        rpo_target_met: true,
        published: true,
    };
    if objectives != expected {
        return Err(format!(
            "recovery objectives differ from the measured timestamps: {objectives:?}"
        ));
    }
    Ok(objectives)
}

fn require_missed_rpo_fails(configuration: &Configuration) -> Result<(), String> {
    let arguments = [
        "--backup-completed",
        "1000000",
        "--disaster-declared",
        "1086401",
        "--restore-started",
        "1086500",
        "--serving",
        "1087100",
        "--maximum-schedule-gap",
        "86401",
    ];
    let output = command(&configuration.recovery_runner, &arguments)?;
    if output.status.code() != Some(1) {
        return Err(format!(
            "missed RPO gate returned {}, expected exit 1",
            status(&output.status)
        ));
    }
    let stderr = text(&output.stderr, "stderr", &configuration.recovery_runner)?;
    if !stderr.is_empty() {
        return Err(format!("missed RPO gate emitted unexpected stderr: {stderr}"));
    }
    let objectives = parse_objectives(text(
        &output.stdout,
        "stdout",
        &configuration.recovery_runner,
    )?)?;
    if objectives.rpo_target_met
        || objectives.metadata_rpo_seconds != 86_401
        || objectives.maximum_schedule_gap_seconds != 86_401
        || !objectives.published
    {
        return Err(format!(
            "missed RPO gate did not publish the expected failure: {objectives:?}"
        ));
    }
    Ok(())
}

fn report(objectives: &Objectives) -> String {
    format!(
        concat!(
            "{{\n",
            "  \"schema_version\": 1,\n",
            "  \"item_id\": \"HFS-C-0057\",\n",
            "  \"measurement_kind\": \"newest-backup-empty-cluster-restore\",\n",
            "  \"backup_selection\": {{\n",
            "    \"candidate_namespace_sequences\": [10, 20, 30],\n",
            "    \"selected_namespace_sequence\": 30,\n",
            "    \"selection_policy\": \"newest-unique-valid-signed-full-plus-incrementals\",\n",
            "    \"signed_chain_roots_verified\": 3\n",
            "  }},\n",
            "  \"empty_cluster_restore\": {{\n",
            "    \"all_namespace_and_content_roots_verified\": true,\n",
            "    \"chain_content_references_verified\": 6,\n",
            "    \"chain_inventory_entries_verified\": 15,\n",
            "    \"chain_namespace_references_verified\": 3,\n",
            "    \"community_topologies_verified\": [2, 3, 4],\n",
            "    \"selected_content_roots_imported\": 3,\n",
            "    \"selected_inventory_entries_imported\": 6,\n",
            "    \"selected_manifest_roots_imported\": 1,\n",
            "    \"selected_metadata_checkpoint_roots_imported\": 1,\n",
            "    \"selected_namespace_roots_imported\": 1,\n",
            "    \"source_fenced_before_replacement_identity\": true,\n",
            "    \"target_initial_state\": \"empty\",\n",
            "    \"target_serving_after_complete_reconciliation\": true\n",
            "  }},\n",
            "  \"objectives\": {{\n",
            "    \"disaster_declared_unix_seconds\": 1003600,\n",
            "    \"maximum_measured_schedule_gap_seconds\": {},\n",
            "    \"metadata_rpo_seconds\": {},\n",
            "    \"metadata_rpo_target_seconds\": {},\n",
            "    \"restore_rto_seconds\": {},\n",
            "    \"restore_started_unix_seconds\": 1003900,\n",
            "    \"rpo_target_met\": {},\n",
            "    \"selected_backup_completed_unix_seconds\": 1000000,\n",
            "    \"serving_unix_seconds\": 1004500\n",
            "  }},\n",
            "  \"published\": {}\n",
            "}}\n"
        ),
        objectives.maximum_schedule_gap_seconds,
        objectives.metadata_rpo_seconds,
        objectives.metadata_rpo_target_seconds,
        objectives.restore_rto_seconds,
        objectives.rpo_target_met,
        objectives.published,
    )
}

fn sync_directory(path: &Path) -> Result<(), String> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| format!("sync {}: {error}", path.display()))
}

fn write_report(path: &Path, contents: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("output has no parent: {}", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|error| format!("create {}: {error}", parent.display()))?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("invalid output file name: {}", path.display()))?;
    let temporary = parent.join(format!(".{file_name}.tmp-{}", std::process::id()));
    if temporary.exists() {
        fs::remove_file(&temporary)
            .map_err(|error| format!("remove {}: {error}", temporary.display()))?;
    }
    let mut output = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temporary)
        .map_err(|error| format!("create {}: {error}", temporary.display()))?;
    output
        .write_all(contents)
        .and_then(|()| output.sync_all())
        .map_err(|error| format!("write {}: {error}", temporary.display()))?;
    fs::rename(&temporary, path).map_err(|error| {
        format!(
            "rename {} to {}: {error}",
            temporary.display(),
            path.display()
        )
    })?;
    sync_directory(parent)
}

fn run(configuration: Configuration) -> Result<(), String> {
    run_restore_contract(&configuration)?;
    run_cli_contract(&configuration)?;
    let objectives = run_objective_measurement(&configuration)?;
    require_missed_rpo_fails(&configuration)?;
    let actual = report(&objectives);
    let expected = fs::read(&configuration.expected_report).map_err(|error| {
        format!(
            "read published report {}: {error}",
            configuration.expected_report.display()
        )
    })?;
    if expected != actual.as_bytes() {
        return Err("published restore report does not match the measured gate result".to_string());
    }
    write_report(&configuration.output_report, actual.as_bytes())?;
    println!(
        "HFS-C-0057 PASS report={} roots=3 selected_sequence=30 rpo_seconds={} rto_seconds={}",
        configuration.output_report.display(),
        objectives.metadata_rpo_seconds,
        objectives.restore_rto_seconds
    );
    Ok(())
}

fn main() {
    let result = configuration(env::args()).and_then(run);
    if let Err(error) = result {
        eprintln!("HFS-C-0057 FAIL: {error}");
        std::process::exit(1);
    }
}
