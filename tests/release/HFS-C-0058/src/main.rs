use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

type Result<T> = std::result::Result<T, String>;

#[derive(Debug)]
struct Inputs {
    cli: PathBuf,
    daemon: PathBuf,
    rpc_contract: PathBuf,
    cmake: PathBuf,
    dpkg_deb: PathBuf,
    packaging: PathBuf,
    matrix: PathBuf,
    work_root: PathBuf,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct MatrixCase {
    surface: String,
    id: String,
    operation: String,
    identity: String,
    role: String,
    current_storage: u32,
    replaced_identity: Option<String>,
    fenced: bool,
    expected_exit: i32,
    expected_decision: String,
    expected_current: u32,
    expected_proposed: u32,
}

#[derive(Debug, Eq, PartialEq)]
struct StateSnapshot {
    exists: bool,
    entries: BTreeMap<PathBuf, Vec<u8>>,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("HFS-C-0058 membership validation failed: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let inputs = parse_inputs(env::args_os().skip(1))?;
    validate_inputs(&inputs)?;
    let cases = parse_matrix(&fs::read_to_string(&inputs.matrix).map_err(|error| {
        format!("cannot read matrix {}: {error}", inputs.matrix.display())
    })?)?;
    validate_matrix_scope(&cases)?;

    let run_root = inputs.work_root.join(format!("run-{}", std::process::id()));
    fs::create_dir_all(&run_root)
        .map_err(|error| format!("cannot create {}: {error}", run_root.display()))?;
    let package_build = run_root.join("package-build");
    let extracted_root = run_root.join("official-package");

    let archive = build_package(&inputs, &package_build)?;
    extract_package(&inputs.dpkg_deb, &archive, &extracted_root)?;
    let packaged_cli = extracted_root.join("usr/bin/hfs");
    let packaged_daemon = extracted_root.join("usr/bin/hfsd");
    verify_official_package(
        &inputs,
        &archive,
        &extracted_root,
        &packaged_cli,
        &packaged_daemon,
    )?;

    let state_root = run_root.join("cli-state");
    let mut cli_count = 0usize;
    for case in cases.iter().filter(|case| case.surface == "package_cli") {
        run_cli_case(&packaged_cli, &state_root, case)?;
        cli_count += 1;
    }
    run_public_join_denial(&packaged_cli, &state_root)?;
    run_direct_rpc_contract(&inputs.rpc_contract, &cases)?;

    let rpc_count = cases
        .iter()
        .filter(|case| case.surface == "direct_rpc")
        .count();
    println!("OFFICIAL_PACKAGE edition=Community archive={}", archive.display());
    println!(
        "MEMBERSHIP_MATRIX package_cli={} direct_rpc={} result=passed",
        cli_count, rpc_count
    );
    println!(
        "DISTRIBUTION_BOUNDARY scope=official_community_packages fork_policy=outside_support_claim"
    );
    Ok(())
}

fn parse_inputs(arguments: impl Iterator<Item = OsString>) -> Result<Inputs> {
    let mut values = BTreeMap::<String, PathBuf>::new();
    let mut arguments = arguments;
    while let Some(raw_key) = arguments.next() {
        let key = raw_key
            .into_string()
            .map_err(|_| "arguments must be UTF-8".to_string())?;
        if !key.starts_with("--") {
            return Err(format!("unexpected positional argument {key}"));
        }
        let value = arguments
            .next()
            .ok_or_else(|| format!("{key} requires a value"))?;
        if values.insert(key.clone(), PathBuf::from(value)).is_some() {
            return Err(format!("duplicate argument {key}"));
        }
    }
    let mut take = |name: &str| {
        values
            .remove(name)
            .ok_or_else(|| format!("missing required argument {name}"))
    };
    let inputs = Inputs {
        cli: take("--cli")?,
        daemon: take("--daemon")?,
        rpc_contract: take("--rpc-contract")?,
        cmake: take("--cmake")?,
        dpkg_deb: take("--dpkg-deb")?,
        packaging: take("--packaging")?,
        matrix: take("--matrix")?,
        work_root: take("--work-root")?,
    };
    if !values.is_empty() {
        return Err(format!(
            "unknown arguments: {}",
            values.keys().cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    Ok(inputs)
}

fn validate_inputs(inputs: &Inputs) -> Result<()> {
    for (name, path, directory) in [
        ("--cli", &inputs.cli, false),
        ("--daemon", &inputs.daemon, false),
        ("--rpc-contract", &inputs.rpc_contract, false),
        ("--cmake", &inputs.cmake, false),
        ("--dpkg-deb", &inputs.dpkg_deb, false),
        ("--packaging", &inputs.packaging, true),
        ("--matrix", &inputs.matrix, false),
    ] {
        if !path.is_absolute() || (directory && !path.is_dir()) || (!directory && !path.is_file()) {
            return Err(format!("{name} must name an existing absolute {}", if directory { "directory" } else { "file" }));
        }
    }
    if !inputs.work_root.is_absolute() {
        return Err("--work-root must be absolute".to_string());
    }
    Ok(())
}

fn parse_matrix(text: &str) -> Result<Vec<MatrixCase>> {
    const HEADER: &str = "surface\tcase_id\toperation\tidentity\trole\tcurrent_storage\treplaced_identity\tfenced\texpected_exit\texpected_decision\texpected_current\texpected_proposed";
    let mut header_seen = false;
    let mut cases = Vec::new();
    let mut ids = BTreeSet::new();
    for (index, raw_line) in text.lines().enumerate() {
        let line_number = index + 1;
        let line = raw_line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !header_seen {
            if line != HEADER {
                return Err(format!("matrix line {line_number} has an unexpected header"));
            }
            header_seen = true;
            continue;
        }
        let fields = line.split('\t').collect::<Vec<_>>();
        if fields.len() != 12 || fields.iter().any(|field| field.is_empty()) {
            return Err(format!("matrix line {line_number} must have 12 nonempty fields"));
        }
        let parse_u32 = |value: &str, field: &str| {
            value
                .parse::<u32>()
                .map_err(|_| format!("matrix line {line_number} has invalid {field}"))
        };
        let case = MatrixCase {
            surface: fields[0].to_string(),
            id: fields[1].to_string(),
            operation: fields[2].to_string(),
            identity: fields[3].to_string(),
            role: fields[4].to_string(),
            current_storage: parse_u32(fields[5], "current_storage")?,
            replaced_identity: (fields[6] != "-").then(|| fields[6].to_string()),
            fenced: match fields[7] {
                "true" => true,
                "false" => false,
                _ => return Err(format!("matrix line {line_number} has invalid fenced")),
            },
            expected_exit: fields[8]
                .parse::<i32>()
                .map_err(|_| format!("matrix line {line_number} has invalid expected_exit"))?,
            expected_decision: fields[9].to_string(),
            expected_current: parse_u32(fields[10], "expected_current")?,
            expected_proposed: parse_u32(fields[11], "expected_proposed")?,
        };
        if !ids.insert(case.id.clone()) {
            return Err(format!("duplicate matrix case {}", case.id));
        }
        cases.push(case);
    }
    if !header_seen || cases.is_empty() {
        return Err("matrix must contain its exact header and at least one case".to_string());
    }
    Ok(cases)
}

fn validate_matrix_scope(cases: &[MatrixCase]) -> Result<()> {
    const REQUIRED: &[&str] = &[
        "fresh_storage_2",
        "fresh_storage_3",
        "fresh_storage_4",
        "client_at_ceiling",
        "witness_at_ceiling",
        "client_above_ceiling",
        "witness_above_ceiling",
        "fenced_rejoin_at_ceiling",
        "fenced_rejoin_above_ceiling",
        "fenced_replacement_at_ceiling",
        "fenced_replacement_above_ceiling",
        "unfenced_replacement_rejected",
        "impostor_rejoin_rejected",
        "role_change_to_four",
        "role_change_to_five",
        "node_five",
        "later_node_six",
        "rpc_node_five",
        "rpc_later_node_six",
        "rpc_role_change_five",
    ];
    let actual = cases.iter().map(|case| case.id.as_str()).collect::<BTreeSet<_>>();
    let required = REQUIRED.iter().copied().collect::<BTreeSet<_>>();
    if actual != required {
        return Err(format!("matrix case set drifted: actual={actual:?}"));
    }
    for case in cases {
        if !matches!(case.surface.as_str(), "package_cli" | "direct_rpc")
            || !matches!(case.operation.as_str(), "join" | "rejoin" | "replace" | "convert")
            || !matches!(case.role.as_str(), "storage" | "client" | "witness")
            || !matches!(case.expected_decision.as_str(), "admitted" | "enterprise_required" | "invalid_request")
        {
            return Err(format!("matrix case {} uses an unsupported value", case.id));
        }
    }
    let rpc = cases
        .iter()
        .filter(|case| case.surface == "direct_rpc")
        .collect::<Vec<_>>();
    if rpc.len() != 3
        || rpc.iter().any(|case| {
            case.expected_exit != 0
                || case.expected_decision != "enterprise_required"
                || case.expected_proposed != case.expected_current + 1
                || case.expected_current < 4
        })
    {
        return Err("direct-RPC rows must be the three plan-only net-expansion denials".to_string());
    }
    for rpc_case in rpc {
        let same_cli_result = cases.iter().any(|candidate| {
            candidate.surface == "package_cli"
                && candidate.operation == rpc_case.operation
                && candidate.role == rpc_case.role
                && candidate.current_storage == rpc_case.current_storage
                && candidate.expected_decision == rpc_case.expected_decision
                && candidate.expected_current == rpc_case.expected_current
                && candidate.expected_proposed == rpc_case.expected_proposed
        });
        if !same_cli_result {
            return Err(format!("RPC case {} has no identical package CLI result", rpc_case.id));
        }
    }
    Ok(())
}

fn deterministic_command(program: &Path) -> Command {
    let mut command = Command::new(program);
    command.env("LC_ALL", "C");
    command.env("TZ", "UTC");
    command.env("SOURCE_DATE_EPOCH", "0");
    command.env("CARGO_NET_OFFLINE", "true");
    command
}

fn checked_output(mut command: Command, label: &str) -> Result<Output> {
    let output = command
        .output()
        .map_err(|error| format!("cannot execute {label}: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "{label} failed with {}\nstdout={}\nstderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(output)
}

fn build_package(inputs: &Inputs, build: &Path) -> Result<PathBuf> {
    let mut configure = deterministic_command(&inputs.cmake);
    configure
        .arg("-S")
        .arg(&inputs.packaging)
        .arg("-B")
        .arg(build)
        .arg(format!("-DHFS_CLI={}", inputs.cli.display()))
        .arg(format!("-DHFS_DAEMON={}", inputs.daemon.display()))
        .arg("-DHFS_PACKAGE_VERSION=0.1.0+c0058");
    checked_output(configure, "official Community package configure")?;

    let mut package = deterministic_command(&inputs.cmake);
    package.arg("--build").arg(build).arg("--target").arg("package");
    checked_output(package, "official Community package build")?;

    let mut archives = fs::read_dir(build)
        .map_err(|error| format!("cannot inspect package build {}: {error}", build.display()))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension() == Some(OsStr::new("deb")))
        .collect::<Vec<_>>();
    archives.sort();
    if archives.len() != 1 {
        return Err(format!("expected exactly one Community DEB, found {archives:?}"));
    }
    Ok(archives.remove(0))
}

fn extract_package(dpkg_deb: &Path, archive: &Path, destination: &Path) -> Result<()> {
    fs::create_dir_all(destination)
        .map_err(|error| format!("cannot create {}: {error}", destination.display()))?;
    let mut command = deterministic_command(dpkg_deb);
    command.arg("-x").arg(archive).arg(destination);
    checked_output(command, "Community package extraction")?;
    Ok(())
}

fn verify_official_package(
    inputs: &Inputs,
    archive: &Path,
    extracted_root: &Path,
    packaged_cli: &Path,
    packaged_daemon: &Path,
) -> Result<()> {
    let mut fields = deterministic_command(&inputs.dpkg_deb);
    fields.arg("-f").arg(archive).arg("Package").arg("Description");
    let metadata = checked_output(fields, "Community package metadata")?;
    let metadata = String::from_utf8(metadata.stdout)
        .map_err(|_| "Community package metadata was not UTF-8".to_string())?;
    if !metadata.lines().any(|line| line == "Package: harnessfs")
        || !metadata.contains("Community")
    {
        return Err(format!("archive is not the official HarnessFS Community package: {metadata}"));
    }

    let inventory_path = extracted_root.join(
        "usr/share/doc/harnessfs/community-package-inventory.v1.json",
    );
    let inventory = fs::read_to_string(&inventory_path)
        .map_err(|error| format!("cannot read {}: {error}", inventory_path.display()))?;
    for required in [
        "\"schema_version\": 1",
        "\"edition\": \"Community\"",
        "\"/usr/bin/hfs\"",
        "\"/usr/bin/hfsd\"",
    ] {
        if !inventory.contains(required) {
            return Err(format!("Community inventory omitted {required}"));
        }
    }
    for (name, packaged, build_tree) in [
        ("hfs", packaged_cli, &inputs.cli),
        ("hfsd", packaged_daemon, &inputs.daemon),
    ] {
        let packaged_bytes = fs::read(packaged)
            .map_err(|error| format!("cannot read packaged {name}: {error}"))?;
        let build_bytes = fs::read(build_tree)
            .map_err(|error| format!("cannot read build-tree {name}: {error}"))?;
        if packaged_bytes != build_bytes {
            return Err(format!("packaged {name} bytes differ from the validated input"));
        }
        let mode = fs::metadata(packaged)
            .map_err(|error| format!("cannot stat packaged {name}: {error}"))?
            .permissions()
            .mode();
        if mode & 0o111 == 0 {
            return Err(format!("packaged {name} is not executable"));
        }
    }

    let status_state = extracted_root.join("status-state");
    let before = snapshot(&status_state)?;
    let mut status = deterministic_command(packaged_cli);
    status.env("HFS_STATE_DIRECTORY", &status_state).arg("status");
    let status = checked_output(status, "packaged Community status")?;
    let stdout = String::from_utf8(status.stdout)
        .map_err(|_| "packaged status output was not UTF-8".to_string())?;
    if !stdout.contains("EDITION Community") || !stdout.contains("VALIDATED 2-4") {
        return Err(format!("packaged status omitted the Community 2-4 boundary: {stdout}"));
    }
    assert_unchanged(&status_state, before, "packaged status")
}

fn run_cli_case(cli: &Path, state_root: &Path, case: &MatrixCase) -> Result<()> {
    let before = snapshot(state_root)?;
    let mut command = deterministic_command(cli);
    command
        .env("HFS_STATE_DIRECTORY", state_root)
        .arg("admit-node")
        .arg("--operation")
        .arg(&case.operation)
        .arg("--identity")
        .arg(&case.identity)
        .arg("--role")
        .arg(&case.role)
        .arg("--current-storage")
        .arg(case.current_storage.to_string())
        .arg("--topology-epoch")
        .arg("71");
    if let Some(identity) = &case.replaced_identity {
        command.arg("--replace").arg(identity);
    }
    if case.fenced {
        command.arg("--fenced");
    }
    let output = command
        .output()
        .map_err(|error| format!("cannot execute matrix case {}: {error}", case.id))?;
    if output.status.code() != Some(case.expected_exit) {
        return Err(format!(
            "case {} exited {}, expected {}\nstdout={}\nstderr={}",
            case.id,
            output.status,
            case.expected_exit,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let stdout = String::from_utf8(output.stdout)
        .map_err(|_| format!("case {} stdout was not UTF-8", case.id))?;
    let stderr = String::from_utf8(output.stderr)
        .map_err(|_| format!("case {} stderr was not UTF-8", case.id))?;
    let required = [
        format!("EDITION_DECISION {}", case.expected_decision),
        format!(
            "STORAGE current={} proposed={}",
            case.expected_current, case.expected_proposed
        ),
        "PLAN_ID edition-plan-v1:".to_string(),
        "PLAN_ONLY yes".to_string(),
        "NO_CHANGES_APPLIED".to_string(),
    ];
    for expected in required {
        if !stdout.lines().any(|line| line.starts_with(&expected)) {
            return Err(format!("case {} omitted {expected}: {stdout}", case.id));
        }
    }
    let expected_extension = if case.expected_decision == "enterprise_required" {
        "EXTENSION absent"
    } else {
        "EXTENSION not_needed"
    };
    if !stdout.lines().any(|line| line == expected_extension) || !stderr.is_empty() {
        return Err(format!(
            "case {} had wrong extension or diagnostics: stdout={stdout} stderr={stderr}",
            case.id
        ));
    }
    assert_unchanged(state_root, before, &format!("matrix case {}", case.id))
}

fn run_public_join_denial(cli: &Path, state_root: &Path) -> Result<()> {
    let before = snapshot(state_root)?;
    let secret = "hfs-c0058-secret-must-stay-redacted";
    let mut command = deterministic_command(cli);
    command
        .env("HFS_STATE_DIRECTORY", state_root)
        .arg("join")
        .arg("127.0.0.1:1")
        .arg("--token")
        .arg(secret)
        .arg("--disk")
        .arg("/dev/hfs-c0058-node-five")
        .arg("--identity")
        .arg("storage-5")
        .arg("--role")
        .arg("storage")
        .arg("--current-storage")
        .arg("4")
        .arg("--apply")
        .arg("edition-plan-v1:stale");
    let output = checked_output(command, "packaged public node-five join denial")?;
    let stdout = String::from_utf8(output.stdout)
        .map_err(|_| "packaged join denial output was not UTF-8".to_string())?;
    for required in [
        "EDITION_DECISION enterprise_required",
        "STORAGE current=4 proposed=5",
        "PLAN_ONLY yes",
        "NO_CHANGES_APPLIED",
        "TOKEN single-use-redacted",
    ] {
        if !stdout.lines().any(|line| line == required) {
            return Err(format!("packaged join denial omitted {required}: {stdout}"));
        }
    }
    if stdout.contains(secret) {
        return Err("packaged join denial disclosed its join token".to_string());
    }
    assert_unchanged(state_root, before, "packaged public node-five join denial")
}

fn run_direct_rpc_contract(contract: &Path, cases: &[MatrixCase]) -> Result<()> {
    let rpc_cases = cases
        .iter()
        .filter(|case| case.surface == "direct_rpc")
        .collect::<Vec<_>>();
    if rpc_cases.len() != 3 {
        return Err("direct-RPC matrix must contain exactly three denial cases".to_string());
    }
    let command = deterministic_command(contract);
    let output = checked_output(command, "Community direct-RPC mutation-order contract")?;
    let stdout = String::from_utf8(output.stdout)
        .map_err(|_| "direct-RPC contract output was not UTF-8".to_string())?;
    if !stdout.contains("Community edition contract tests passed") {
        return Err(format!("direct-RPC contract did not report its accepted suite: {stdout}"));
    }
    println!(
        "DIRECT_RPC cases={} decision=enterprise_required plan_only=yes mutation_callbacks=zero",
        rpc_cases.len()
    );
    Ok(())
}

fn snapshot(root: &Path) -> Result<StateSnapshot> {
    let mut entries = BTreeMap::new();
    if !root.exists() {
        return Ok(StateSnapshot { exists: false, entries });
    }
    snapshot_directory(root, root, &mut entries)?;
    Ok(StateSnapshot { exists: true, entries })
}

fn snapshot_directory(root: &Path, directory: &Path, entries: &mut BTreeMap<PathBuf, Vec<u8>>) -> Result<()> {
    let mut children = fs::read_dir(directory)
        .map_err(|error| format!("cannot read state directory {}: {error}", directory.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|error| format!("cannot enumerate state directory: {error}"))?;
    children.sort_by_key(|entry| entry.file_name());
    for child in children {
        let path = child.path();
        let relative = path
            .strip_prefix(root)
            .map_err(|_| "state snapshot escaped its root".to_string())?
            .to_path_buf();
        let kind = child
            .file_type()
            .map_err(|error| format!("cannot inspect {}: {error}", path.display()))?;
        if kind.is_dir() {
            entries.insert(relative.clone(), b"directory".to_vec());
            snapshot_directory(root, &path, entries)?;
        } else if kind.is_file() {
            entries.insert(
                relative,
                fs::read(&path).map_err(|error| format!("cannot read {}: {error}", path.display()))?,
            );
        } else {
            return Err(format!("state snapshot found unsupported entry {}", path.display()));
        }
    }
    Ok(())
}

fn assert_unchanged(root: &Path, before: StateSnapshot, action: &str) -> Result<()> {
    let after = snapshot(root)?;
    if after != before {
        return Err(format!("{action} mutated local state before admission: before={before:?} after={after:?}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matrix_parser_is_strict_and_preserves_fields() {
        let text = concat!(
            "# scope\n",
            "surface\tcase_id\toperation\tidentity\trole\tcurrent_storage\treplaced_identity\tfenced\texpected_exit\texpected_decision\texpected_current\texpected_proposed\n",
            "package_cli\tfresh_storage_2\tjoin\tstorage-2\tstorage\t1\t-\tfalse\t0\tadmitted\t1\t2\n",
        );
        let cases = parse_matrix(text).expect("valid matrix");
        assert_eq!(cases.len(), 1);
        assert_eq!(cases[0].id, "fresh_storage_2");
        assert_eq!(cases[0].expected_proposed, 2);
        assert!(parse_matrix("wrong\n").is_err());
    }

    #[test]
    fn snapshot_distinguishes_absent_and_empty_state() {
        let root = env::temp_dir().join(format!("hfs-c0058-snapshot-{}", std::process::id()));
        let absent = snapshot(&root).expect("absent snapshot");
        assert!(!absent.exists);
        fs::create_dir(&root).expect("create snapshot fixture");
        let empty = snapshot(&root).expect("empty snapshot");
        assert!(empty.exists);
        assert_ne!(absent, empty);
        fs::remove_dir(&root).expect("remove snapshot fixture");
    }
}
