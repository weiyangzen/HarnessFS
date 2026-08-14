use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Json {
    Bool(bool),
    Number(i64),
    String(String),
    Array(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

struct Parser<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Parser<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn parse(mut self) -> Result<Json, String> {
        self.space();
        let value = self.value()?;
        self.space();
        if self.position != self.bytes.len() {
            return Err(format!("trailing bytes at offset {}", self.position));
        }
        Ok(value)
    }

    fn value(&mut self) -> Result<Json, String> {
        self.space();
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'\"') => self.string().map(Json::String),
            Some(b't') => self.literal(b"true", Json::Bool(true)),
            Some(b'f') => self.literal(b"false", Json::Bool(false)),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(byte) => Err(format!("unexpected byte {byte:#x} at offset {}", self.position)),
            None => Err("unexpected end of JSON".to_string()),
        }
    }

    fn object(&mut self) -> Result<Json, String> {
        self.take(b'{')?;
        let mut values = BTreeMap::new();
        self.space();
        if self.consume(b'}') {
            return Ok(Json::Object(values));
        }
        loop {
            self.space();
            let key = self.string()?;
            self.space();
            self.take(b':')?;
            let value = self.value()?;
            if values.insert(key.clone(), value).is_some() {
                return Err(format!("duplicate object key {key:?}"));
            }
            self.space();
            if self.consume(b'}') {
                return Ok(Json::Object(values));
            }
            self.take(b',')?;
        }
    }

    fn array(&mut self) -> Result<Json, String> {
        self.take(b'[')?;
        let mut values = Vec::new();
        self.space();
        if self.consume(b']') {
            return Ok(Json::Array(values));
        }
        loop {
            values.push(self.value()?);
            self.space();
            if self.consume(b']') {
                return Ok(Json::Array(values));
            }
            self.take(b',')?;
        }
    }

    fn string(&mut self) -> Result<String, String> {
        self.take(b'\"')?;
        let mut result = String::new();
        let mut plain_start = self.position;
        loop {
            let Some(byte) = self.peek() else {
                return Err("unterminated string".to_string());
            };
            match byte {
                b'\"' => {
                    result.push_str(self.utf8(plain_start, self.position)?);
                    self.position += 1;
                    return Ok(result);
                }
                b'\\' => {
                    result.push_str(self.utf8(plain_start, self.position)?);
                    self.position += 1;
                    let escaped = self.next().ok_or_else(|| "unterminated escape".to_string())?;
                    match escaped {
                        b'\"' => result.push('\"'),
                        b'\\' => result.push('\\'),
                        b'/' => result.push('/'),
                        b'b' => result.push('\u{0008}'),
                        b'f' => result.push('\u{000c}'),
                        b'n' => result.push('\n'),
                        b'r' => result.push('\r'),
                        b't' => result.push('\t'),
                        b'u' => result.push(self.unicode_escape()?),
                        _ => return Err(format!("invalid escape at offset {}", self.position - 1)),
                    }
                    plain_start = self.position;
                }
                0x00..=0x1f => {
                    return Err(format!("control byte in string at offset {}", self.position))
                }
                _ => self.position += 1,
            }
        }
    }

    fn unicode_escape(&mut self) -> Result<char, String> {
        let mut value = 0_u32;
        for _ in 0..4 {
            let byte = self.next().ok_or_else(|| "short unicode escape".to_string())?;
            value = value * 16
                + match byte {
                    b'0'..=b'9' => u32::from(byte - b'0'),
                    b'a'..=b'f' => u32::from(byte - b'a' + 10),
                    b'A'..=b'F' => u32::from(byte - b'A' + 10),
                    _ => return Err("invalid unicode escape".to_string()),
                };
        }
        char::from_u32(value).ok_or_else(|| "invalid unicode scalar".to_string())
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.position;
        self.consume(b'-');
        if self.consume(b'0') {
            if matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("leading zero in number".to_string());
            }
        } else {
            let digit_start = self.position;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.position += 1;
            }
            if digit_start == self.position {
                return Err("number has no digits".to_string());
            }
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err("evidence JSON permits integer numbers only".to_string());
        }
        let text = self.utf8(start, self.position)?;
        text.parse::<i64>()
            .map(Json::Number)
            .map_err(|error| format!("invalid integer {text:?}: {error}"))
    }

    fn literal(&mut self, expected: &[u8], value: Json) -> Result<Json, String> {
        if self.bytes.get(self.position..self.position + expected.len()) == Some(expected) {
            self.position += expected.len();
            Ok(value)
        } else {
            Err(format!("invalid literal at offset {}", self.position))
        }
    }

    fn utf8(&self, begin: usize, end: usize) -> Result<&str, String> {
        std::str::from_utf8(&self.bytes[begin..end])
            .map_err(|error| format!("invalid UTF-8 at offset {begin}: {error}"))
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.position += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let value = self.peek()?;
        self.position += 1;
        Some(value)
    }

    fn consume(&mut self, expected: u8) -> bool {
        if self.peek() == Some(expected) {
            self.position += 1;
            true
        } else {
            false
        }
    }

    fn take(&mut self, expected: u8) -> Result<(), String> {
        if self.consume(expected) {
            Ok(())
        } else {
            Err(format!("expected {expected:#x} at offset {}", self.position))
        }
    }
}

fn object<'a>(value: &'a Json, context: &str) -> Result<&'a BTreeMap<String, Json>, String> {
    match value {
        Json::Object(value) => Ok(value),
        _ => Err(format!("{context} must be an object")),
    }
}

fn array<'a>(value: &'a Json, context: &str) -> Result<&'a [Json], String> {
    match value {
        Json::Array(value) => Ok(value),
        _ => Err(format!("{context} must be an array")),
    }
}

fn field<'a>(values: &'a BTreeMap<String, Json>, key: &str, context: &str) -> Result<&'a Json, String> {
    values.get(key).ok_or_else(|| format!("{context}.{key} is missing"))
}

fn text<'a>(values: &'a BTreeMap<String, Json>, key: &str, context: &str) -> Result<&'a str, String> {
    match field(values, key, context)? {
        Json::String(value) => Ok(value),
        _ => Err(format!("{context}.{key} must be a string")),
    }
}

fn number(values: &BTreeMap<String, Json>, key: &str, context: &str) -> Result<i64, String> {
    match field(values, key, context)? {
        Json::Number(value) => Ok(*value),
        _ => Err(format!("{context}.{key} must be an integer")),
    }
}

fn boolean(values: &BTreeMap<String, Json>, key: &str, context: &str) -> Result<bool, String> {
    match field(values, key, context)? {
        Json::Bool(value) => Ok(*value),
        _ => Err(format!("{context}.{key} must be a boolean")),
    }
}

fn exact_keys(values: &BTreeMap<String, Json>, expected: &[&str], context: &str) -> Result<(), String> {
    let actual: BTreeSet<_> = values.keys().map(String::as_str).collect();
    let expected: BTreeSet<_> = expected.iter().copied().collect();
    if actual != expected {
        return Err(format!("{context} keys differ: actual={actual:?}, expected={expected:?}"));
    }
    Ok(())
}

fn require_text(values: &BTreeMap<String, Json>, key: &str, expected: &str, context: &str) -> Result<(), String> {
    let actual = text(values, key, context)?;
    if actual != expected {
        return Err(format!("{context}.{key}={actual:?}, expected {expected:?}"));
    }
    Ok(())
}

fn require_number(values: &BTreeMap<String, Json>, key: &str, expected: i64, context: &str) -> Result<(), String> {
    let actual = number(values, key, context)?;
    if actual != expected {
        return Err(format!("{context}.{key}={actual}, expected {expected}"));
    }
    Ok(())
}

fn require_bool(values: &BTreeMap<String, Json>, key: &str, expected: bool, context: &str) -> Result<(), String> {
    let actual = boolean(values, key, context)?;
    if actual != expected {
        return Err(format!("{context}.{key}={actual}, expected {expected}"));
    }
    Ok(())
}

fn validate_authority(root: &BTreeMap<String, Json>) -> Result<(), String> {
    let values = object(field(root, "authority", "root")?, "authority")?;
    exact_keys(values, &["authority_epoch", "blueprint_digest", "blueprint_generation", "canonical_source_snapshot_digest"], "authority")?;
    require_text(values, "authority_epoch", "hfs-community-75239429-a70d-41a7-b15d-65748cde63ef", "authority")?;
    require_text(values, "blueprint_digest", "282a9511f5ccf39d2e5ab577d6d9ec7bdd254f09b21519eeb831b248bc6c518c", "authority")?;
    require_number(values, "blueprint_generation", 10, "authority")?;
    require_text(values, "canonical_source_snapshot_digest", "e9e50b6cc1aba2329c3af4ed56cc25b1b1921124f6be80efd32dc5d40e5042af", "authority")
}

fn validate_dependencies(root: &BTreeMap<String, Json>) -> Result<(), String> {
    let values = object(field(root, "dependency_evidence", "root")?, "dependency_evidence")?;
    exact_keys(values, &["HFS-C-0025", "HFS-C-0026", "HFS-C-0040"], "dependency_evidence")?;
    let expected = [
        ("HFS-C-0025", "sha256:1a33e27790b88c0b731862a321ce155198006bf78badc0d2e4c003b6ec419944@Artifacts/evidence/HFS-C-0025/acceptance.yaml"),
        ("HFS-C-0026", "sha256:f538ae0b3db1b13ce108890bbb9986c5dce5b1ae8729c089cc485a5774efd713@Artifacts/evidence/HFS-C-0026/acceptance.yaml"),
        ("HFS-C-0040", "sha256:443fafd8fe263a2caec8a78508253fa5f703ba2428bef5c9a4c7c82811db7123@Artifacts/evidence/HFS-C-0040/acceptance.yaml"),
    ];
    for (item, reference) in expected {
        require_text(values, item, reference, "dependency_evidence")?;
    }
    Ok(())
}

fn validate_scope(root: &BTreeMap<String, Json>) -> Result<(), String> {
    let values = object(field(root, "scope", "root")?, "scope")?;
    exact_keys(values, &["durable_receipts_required", "manifest_protection", "payload_domains", "read_admission", "storage_nodes", "verified_replicas_required_for_read"], "scope")?;
    require_number(values, "storage_nodes", 2, "scope")?;
    require_text(values, "manifest_protection", "REP2", "scope")?;
    require_number(values, "durable_receipts_required", 2, "scope")?;
    require_number(values, "verified_replicas_required_for_read", 1, "scope")?;
    require_text(values, "read_admission", "metadata_quorum_and_at_least_one_verified_replica", "scope")?;
    let domains = array(field(values, "payload_domains", "scope")?, "scope.payload_domains")?;
    if domains != [Json::String("storage_a".to_string()), Json::String("storage_b".to_string())] {
        return Err("scope.payload_domains must be exactly storage_a, storage_b".to_string());
    }
    Ok(())
}

fn validate_row(value: &Json, expected_mode: &str, lost: &str) -> Result<(), String> {
    let context = format!("failure_matrix[{expected_mode},loss={lost}]");
    let row = object(value, &context)?;
    exact_keys(row, &["case_id", "file_state", "lost_payload_domain", "metadata", "metadata_mode", "payload", "recovery", "surviving_payload_domain"], &context)?;
    require_text(row, "metadata_mode", expected_mode, &context)?;
    require_text(row, "lost_payload_domain", lost, &context)?;
    let survivor = if lost == "storage_a" { "storage_b" } else { "storage_a" };
    require_text(row, "surviving_payload_domain", survivor, &context)?;
    require_text(row, "case_id", &format!("{expected_mode}-loss-{lost}"), &context)?;

    let witness = expected_mode == "independent_witness";
    let metadata = object(field(row, "metadata", &context)?, &format!("{context}.metadata"))?;
    exact_keys(metadata, &["namespace_mutations_allowed", "quorum_available", "quorum_required", "reachable_voters", "voters"], &format!("{context}.metadata"))?;
    require_number(metadata, "voters", if witness { 3 } else { 2 }, &context)?;
    require_number(metadata, "reachable_voters", if witness { 2 } else { 1 }, &context)?;
    require_number(metadata, "quorum_required", 2, &context)?;
    require_bool(metadata, "quorum_available", witness, &context)?;
    require_bool(metadata, "namespace_mutations_allowed", witness, &context)?;

    let payload = object(field(row, "payload", &context)?, &format!("{context}.payload"))?;
    exact_keys(payload, &["payload_decodable", "protection_satisfied", "rep2_width", "self_heals_in_place", "verified_survivors"], &format!("{context}.payload"))?;
    require_number(payload, "rep2_width", 2, &context)?;
    require_number(payload, "verified_survivors", 1, &context)?;
    require_bool(payload, "payload_decodable", true, &context)?;
    require_bool(payload, "protection_satisfied", false, &context)?;
    require_bool(payload, "self_heals_in_place", false, &context)?;

    let file = object(field(row, "file_state", &context)?, &format!("{context}.file_state"))?;
    exact_keys(file, &["committed_bytes_unchanged", "committed_generation_unchanged", "committed_manifest_root_unchanged", "publication_allowed", "read_state", "readable", "unverified_bytes_returned", "writable"], &format!("{context}.file_state"))?;
    require_bool(file, "readable", witness, &context)?;
    require_text(file, "read_state", if witness { "degraded_verified_replica" } else { "stopped_no_metadata_quorum" }, &context)?;
    require_bool(file, "writable", false, &context)?;
    require_bool(file, "publication_allowed", false, &context)?;
    require_bool(file, "committed_manifest_root_unchanged", true, &context)?;
    require_bool(file, "committed_generation_unchanged", true, &context)?;
    require_bool(file, "committed_bytes_unchanged", true, &context)?;
    require_bool(file, "unverified_bytes_returned", false, &context)?;

    let recovery = object(field(row, "recovery", &context)?, &format!("{context}.recovery"))?;
    exact_keys(recovery, &["committed_bytes_unchanged", "committed_generation_unchanged", "committed_manifest_root_unchanged", "metadata_quorum_available", "publication_allowed", "readable", "replicas_reverified", "returned_payload_domain", "writable"], &format!("{context}.recovery"))?;
    require_text(recovery, "returned_payload_domain", lost, &context)?;
    require_number(recovery, "replicas_reverified", 2, &context)?;
    for key in ["metadata_quorum_available", "publication_allowed", "readable", "writable", "committed_manifest_root_unchanged", "committed_generation_unchanged", "committed_bytes_unchanged"] {
        require_bool(recovery, key, true, &context)?;
    }
    Ok(())
}

fn validate_matrix(root: &BTreeMap<String, Json>) -> Result<(), String> {
    let rows = array(field(root, "failure_matrix", "root")?, "failure_matrix")?;
    if rows.len() != 4 {
        return Err(format!("failure_matrix has {} rows, expected 4", rows.len()));
    }
    let mut by_key = BTreeMap::new();
    for row in rows {
        let values = object(row, "failure_matrix row")?;
        let key = (text(values, "metadata_mode", "failure_matrix row")?.to_string(), text(values, "lost_payload_domain", "failure_matrix row")?.to_string());
        if by_key.insert(key.clone(), row).is_some() {
            return Err(format!("duplicate failure-matrix case {key:?}"));
        }
    }
    for mode in ["two_of_two_cp", "independent_witness"] {
        for lost in ["storage_a", "storage_b"] {
            let key = (mode.to_string(), lost.to_string());
            let row = by_key.get(&key).ok_or_else(|| format!("missing failure-matrix case {key:?}"))?;
            validate_row(row, mode, lost)?;
        }
    }
    Ok(())
}

fn validate_summary(root: &BTreeMap<String, Json>) -> Result<(), String> {
    let summary = object(field(root, "coverage_summary", "root")?, "coverage_summary")?;
    exact_keys(summary, &["cases", "metadata_modes", "payload_domains", "symmetric_payload_loss"], "coverage_summary")?;
    require_number(summary, "cases", 4, "coverage_summary")?;
    require_number(summary, "metadata_modes", 2, "coverage_summary")?;
    require_number(summary, "payload_domains", 2, "coverage_summary")?;
    require_bool(summary, "symmetric_payload_loss", true, "coverage_summary")?;
    let decision = object(field(root, "decision", "root")?, "decision")?;
    exact_keys(decision, &["basis", "status"], "decision")?;
    require_text(decision, "status", "satisfied", "decision")?;
    if text(decision, "basis", "decision")?.is_empty() {
        return Err("decision.basis must be nonempty".to_string());
    }
    Ok(())
}

fn json_strings(value: &Json, context: &str) -> Result<Vec<String>, String> {
    array(value, context)?.iter().map(|entry| match entry {
        Json::String(value) => Ok(value.clone()),
        _ => Err(format!("{context} entries must be strings")),
    }).collect()
}

fn validate_validations(root: &BTreeMap<String, Json>) -> Result<(), String> {
    let profiles = array(field(root, "validation_profiles", "root")?, "validation_profiles")?;
    if profiles.len() != 2 {
        return Err("validation_profiles must contain exactly two entries".to_string());
    }
    let expected = [
        ("fault", vec!["ctest", "--test-dir", "<fresh-build-root>/rust-unit/tree", "--output-on-failure", "-R", "^rust\\.publication_crash_matrix$"]),
        ("distributed-layout", vec!["ctest", "--test-dir", "<fresh-build-root>/cpp-unit/tree", "--output-on-failure", "-L", "^distributed-layout$"]),
    ];
    for (index, (profile, argv)) in expected.iter().enumerate() {
        let context = format!("validation_profiles[{index}]");
        let values = object(&profiles[index], &context)?;
        exact_keys(values, &["argv", "environment", "oracle", "profile", "proof_role"], &context)?;
        require_text(values, "profile", profile, &context)?;
        let actual = json_strings(field(values, "argv", &context)?, &format!("{context}.argv"))?;
        if actual != argv.iter().map(|value| value.to_string()).collect::<Vec<_>>() {
            return Err(format!("{context}.argv drifted"));
        }
        let environment = object(field(values, "environment", &context)?, &format!("{context}.environment"))?;
        exact_keys(environment, &["CARGO_NET_OFFLINE", "LC_ALL", "SOURCE_DATE_EPOCH", "TZ"], &format!("{context}.environment"))?;
        for (key, value) in [("CARGO_NET_OFFLINE", "true"), ("LC_ALL", "C"), ("SOURCE_DATE_EPOCH", "0"), ("TZ", "UTC")] {
            require_text(environment, key, value, &context)?;
        }
        if text(values, "oracle", &context)?.is_empty() || text(values, "proof_role", &context)?.is_empty() {
            return Err(format!("{context} oracle and proof_role must be nonempty"));
        }
    }
    Ok(())
}

fn validate_invariants(root: &BTreeMap<String, Json>) -> Result<(), String> {
    let invariants = json_strings(field(root, "invariants", "root")?, "invariants")?;
    if invariants.len() != 8 || invariants.iter().any(String::is_empty) || invariants.iter().collect::<BTreeSet<_>>().len() != 8 {
        return Err("invariants must contain eight unique nonempty entries".to_string());
    }
    Ok(())
}

fn validate_manifest(value: &Json) -> Result<(), String> {
    let root = object(value, "root")?;
    exact_keys(root, &["acceptance", "authority", "coverage_summary", "decision", "dependency_evidence", "design_reference", "failure_matrix", "invariants", "item_id", "schema", "schema_version", "scope", "source_bindings", "validation_profiles"], "root")?;
    require_text(root, "item_id", "HFS-C-0059", "root")?;
    require_text(root, "schema", "harnessfs.community.rep2-manifest-recovery-evidence.v1", "root")?;
    require_number(root, "schema_version", 1, "root")?;
    require_text(root, "design_reference", "HarnessFS Design Specification section 12.1 gate 14", "root")?;
    require_text(root, "acceptance", "files with REP2 manifests remain consistent after either payload-domain loss and expose the documented quorum/read state", "root")?;
    validate_authority(root)?;
    validate_dependencies(root)?;
    validate_scope(root)?;
    validate_matrix(root)?;
    validate_summary(root)?;
    validate_validations(root)?;
    validate_invariants(root)?;
    validate_source_bindings(root, None)
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn validate_source_bindings(root: &BTreeMap<String, Json>, source_root: Option<&Path>) -> Result<(), String> {
    let bindings = array(field(root, "source_bindings", "root")?, "source_bindings")?;
    if bindings.len() != 7 {
        return Err("source_bindings must contain exactly seven entries".to_string());
    }
    let expected_paths = BTreeSet::from([
        "include/harnessfs/manifest/manifest.hpp",
        "src/manifest/manifest.cc",
        "tests/cpp/manifest/manifest_contract_test.cc",
        "tests/cpp/distributed/hot/hot_contract_test.cc",
        "tests/fault/failover/failover_history_matrix_test.cc",
        "tests/fault/publication/src/lib.rs",
        "tests/fault/distributed_layout/cold_loss_matrix_test.cc",
    ]);
    let mut actual_paths = BTreeSet::new();
    for (index, binding) in bindings.iter().enumerate() {
        let context = format!("source_bindings[{index}]");
        let values = object(binding, &context)?;
        exact_keys(values, &["path", "role", "sha256"], &context)?;
        let path = text(values, "path", &context)?;
        let digest = text(values, "sha256", &context)?;
        if Path::new(path).is_absolute() || path.split('/').any(|part| part == ".." || part.is_empty()) {
            return Err(format!("{context}.path is unsafe"));
        }
        if !actual_paths.insert(path) || text(values, "role", &context)?.is_empty() || !valid_digest(digest) {
            return Err(format!("{context} has duplicate path, empty role, or invalid digest"));
        }
        if let Some(source_root) = source_root {
            verify_digest(&source_root.join(path), digest)?;
        }
    }
    if actual_paths != expected_paths {
        return Err(format!("source binding paths differ: {actual_paths:?}"));
    }
    Ok(())
}

fn verify_digest(path: &Path, expected: &str) -> Result<(), String> {
    if !path.is_file() {
        return Err(format!("source binding is missing: {}", path.display()));
    }
    let output = Command::new("sha256sum")
        .arg("--")
        .arg(path)
        .output()
        .map_err(|error| format!("execute sha256sum for {}: {error}", path.display()))?;
    if !output.status.success() {
        return Err(format!("sha256sum failed for {}", path.display()));
    }
    let stdout = std::str::from_utf8(&output.stdout)
        .map_err(|error| format!("sha256sum emitted non-UTF-8: {error}"))?;
    let actual = stdout.split_whitespace().next().unwrap_or_default();
    if actual != expected {
        return Err(format!("source digest mismatch for {}: {actual}, expected {expected}", path.display()));
    }
    Ok(())
}

fn load_and_validate(path: &Path, source_root: Option<&Path>) -> Result<(), String> {
    let bytes = fs::read(path).map_err(|error| format!("read {}: {error}", path.display()))?;
    let value = Parser::new(&bytes).parse()?;
    validate_manifest(&value)?;
    if let Some(source_root) = source_root {
        let root = object(&value, "root")?;
        validate_source_bindings(root, Some(source_root))?;
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let mut arguments = env::args_os();
    let program = arguments.next().unwrap_or_default();
    let manifest = arguments.next().map(PathBuf::from).ok_or_else(|| format!("usage: {} <evidence.json> [source-root]", Path::new(&program).display()))?;
    let source_root = arguments.next().map(PathBuf::from);
    if arguments.next().is_some() {
        return Err("too many arguments".to_string());
    }
    load_and_validate(&manifest, source_root.as_deref())?;
    println!("validated HFS-C-0059: 4 symmetric REP2 payload-loss cases with exact quorum/read state");
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("REP2 manifest-recovery evidence rejected: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MANIFEST: &str = include_str!("../../../../Artifacts/evidence/HFS-C-0059/rep2-manifest-recovery.v1.json");

    fn validate(text: &str) -> Result<(), String> {
        let value = Parser::new(text.as_bytes()).parse()?;
        validate_manifest(&value)
    }

    #[test]
    fn canonical_manifest_passes() {
        validate(MANIFEST).unwrap();
    }

    #[test]
    fn missing_symmetric_case_fails_closed() {
        let value = Parser::new(MANIFEST.as_bytes()).parse().unwrap();
        let mut root = match value { Json::Object(root) => root, _ => unreachable!() };
        match root.get_mut("failure_matrix").unwrap() {
            Json::Array(rows) => { rows.pop(); }
            _ => unreachable!(),
        }
        assert!(validate_manifest(&Json::Object(root)).is_err());
    }

    #[test]
    fn readable_without_metadata_quorum_fails_closed() {
        let changed = MANIFEST.replacen("\"readable\": false", "\"readable\": true", 1);
        assert!(validate(&changed).is_err());
    }

    #[test]
    fn under_protected_publication_fails_closed() {
        let changed = MANIFEST.replacen("\"publication_allowed\": false", "\"publication_allowed\": true", 1);
        assert!(validate(&changed).is_err());
    }

    #[test]
    fn committed_identity_change_fails_closed() {
        let changed = MANIFEST.replacen("\"committed_manifest_root_unchanged\": true", "\"committed_manifest_root_unchanged\": false", 1);
        assert!(validate(&changed).is_err());
    }

    #[test]
    fn dependency_digest_drift_fails_closed() {
        let changed = MANIFEST.replacen("1a33e27790b88c0b731862a321ce155198006bf78badc0d2e4c003b6ec419944", "0a33e27790b88c0b731862a321ce155198006bf78badc0d2e4c003b6ec419944", 1);
        assert!(validate(&changed).is_err());
    }

    #[test]
    fn validation_selector_drift_fails_closed() {
        let changed = MANIFEST.replacen("^distributed-layout$", "distributed-layout", 1);
        assert!(validate(&changed).is_err());
    }

    #[test]
    fn duplicate_json_key_is_rejected() {
        assert!(Parser::new(br#"{"a":1,"a":2}"#).parse().is_err());
    }
}
