#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const DECLARATION: &str = "compatibility/community-upgrade-v1.json";
const MATRIX: &str =
    "Artifacts/evidence/HFS-C-0053/supported-version-compatibility-v1.json";
const COMMUNITY_STORAGE_COUNTS: [u64; 3] = [2, 3, 4];
const ROLLBACK_PHASES: [&str; 7] = [
    "preflight",
    "draining",
    "installing",
    "remounting",
    "self_testing",
    "waiting_clean",
    "complete",
];
const UPGRADE_CUTS: [&str; 6] = [
    "preflight_validated",
    "queues_drained",
    "package_installed",
    "node_remounted",
    "self_test_passed",
    "node_clean",
];

#[derive(Clone, Debug, Eq, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Number(u64),
    String(String),
    Array(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

struct Parser<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            position: 0,
        }
    }

    fn parse(mut self) -> Result<Json, String> {
        let value = self.value()?;
        self.whitespace();
        if self.position != self.bytes.len() {
            return Err(format!("unexpected trailing JSON at byte {}", self.position));
        }
        Ok(value)
    }

    fn value(&mut self) -> Result<Json, String> {
        self.whitespace();
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'\"') => self.string().map(Json::String),
            Some(b't') => self.literal(b"true", Json::Bool(true)),
            Some(b'f') => self.literal(b"false", Json::Bool(false)),
            Some(b'n') => self.literal(b"null", Json::Null),
            Some(b'0'..=b'9') => self.number().map(Json::Number),
            _ => Err(format!("expected JSON value at byte {}", self.position)),
        }
    }

    fn object(&mut self) -> Result<Json, String> {
        self.expect(b'{')?;
        let mut fields = BTreeMap::new();
        self.whitespace();
        if self.consume(b'}') {
            return Ok(Json::Object(fields));
        }
        loop {
            self.whitespace();
            let key = self.string()?;
            self.whitespace();
            self.expect(b':')?;
            let value = self.value()?;
            if fields.insert(key.clone(), value).is_some() {
                return Err(format!("duplicate JSON key {key:?}"));
            }
            self.whitespace();
            if self.consume(b'}') {
                break;
            }
            self.expect(b',')?;
        }
        Ok(Json::Object(fields))
    }

    fn array(&mut self) -> Result<Json, String> {
        self.expect(b'[')?;
        let mut values = Vec::new();
        self.whitespace();
        if self.consume(b']') {
            return Ok(Json::Array(values));
        }
        loop {
            values.push(self.value()?);
            self.whitespace();
            if self.consume(b']') {
                break;
            }
            self.expect(b',')?;
        }
        Ok(Json::Array(values))
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect(b'\"')?;
        let mut result = String::new();
        loop {
            let byte = self
                .next()
                .ok_or_else(|| "unterminated JSON string".to_string())?;
            match byte {
                b'\"' => return Ok(result),
                b'\\' => {
                    let escaped = self
                        .next()
                        .ok_or_else(|| "unterminated JSON escape".to_string())?;
                    result.push(match escaped {
                        b'\"' => '\"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{0008}',
                        b'f' => '\u{000c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        _ => return Err("unsupported JSON escape".to_string()),
                    });
                }
                0x00..=0x1f => return Err("control byte in JSON string".to_string()),
                0x20..=0x7f => result.push(char::from(byte)),
                _ => return Err("manifest JSON must use ASCII strings".to_string()),
            }
        }
    }

    fn number(&mut self) -> Result<u64, String> {
        let start = self.position;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.position += 1;
        }
        let text = std::str::from_utf8(&self.bytes[start..self.position])
            .map_err(|error| error.to_string())?;
        if text.len() > 1 && text.starts_with('0') {
            return Err("noncanonical JSON number".to_string());
        }
        text.parse::<u64>().map_err(|error| error.to_string())
    }

    fn literal(&mut self, expected: &[u8], value: Json) -> Result<Json, String> {
        if self.bytes.get(self.position..self.position + expected.len()) == Some(expected) {
            self.position += expected.len();
            Ok(value)
        } else {
            Err(format!("invalid JSON literal at byte {}", self.position))
        }
    }

    fn whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.position += 1;
        }
    }

    fn expect(&mut self, expected: u8) -> Result<(), String> {
        if self.consume(expected) {
            Ok(())
        } else {
            Err(format!(
                "expected {:?} at byte {}",
                char::from(expected),
                self.position
            ))
        }
    }

    fn consume(&mut self, expected: u8) -> bool {
        if self.peek() == Some(expected) {
            self.position += 1;
            true
        } else {
            false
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
}

fn object(value: &Json) -> Result<&BTreeMap<String, Json>, String> {
    match value {
        Json::Object(value) => Ok(value),
        _ => Err("expected JSON object".to_string()),
    }
}

fn array<'a>(fields: &'a BTreeMap<String, Json>, key: &str) -> Result<&'a [Json], String> {
    match fields.get(key) {
        Some(Json::Array(value)) => Ok(value),
        _ => Err(format!("{key} must be an array")),
    }
}

fn string<'a>(fields: &'a BTreeMap<String, Json>, key: &str) -> Result<&'a str, String> {
    match fields.get(key) {
        Some(Json::String(value)) => Ok(value),
        _ => Err(format!("{key} must be a string")),
    }
}

fn number(fields: &BTreeMap<String, Json>, key: &str) -> Result<u64, String> {
    match fields.get(key) {
        Some(Json::Number(value)) => Ok(*value),
        _ => Err(format!("{key} must be an unsigned integer")),
    }
}

fn boolean(fields: &BTreeMap<String, Json>, key: &str) -> Result<bool, String> {
    match fields.get(key) {
        Some(Json::Bool(value)) => Ok(*value),
        _ => Err(format!("{key} must be a boolean")),
    }
}

fn strings(fields: &BTreeMap<String, Json>, key: &str) -> Result<Vec<String>, String> {
    array(fields, key)?
        .iter()
        .map(|value| match value {
            Json::String(value) => Ok(value.clone()),
            _ => Err(format!("{key} entries must be strings")),
        })
        .collect()
}

fn require(condition: bool, message: impl Into<String>) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(message.into())
    }
}

fn parse_version(value: &str) -> Result<(u64, u64), String> {
    let (major, minor) = value
        .split_once('.')
        .ok_or_else(|| format!("invalid minor version {value:?}"))?;
    let parsed = (
        major.parse::<u64>().map_err(|error| error.to_string())?,
        minor.parse::<u64>().map_err(|error| error.to_string())?,
    );
    require(format!("{}.{}", parsed.0, parsed.1) == value, "noncanonical version")?;
    Ok(parsed)
}

fn parse_feature_bits(value: &str) -> Result<u64, String> {
    let digits = value
        .strip_prefix("0x")
        .ok_or_else(|| format!("feature bits are not hexadecimal: {value}"))?;
    require(digits.len() == 16, "feature bits must contain 16 hex digits")?;
    u64::from_str_radix(digits, 16).map_err(|error| error.to_string())
}

#[derive(Clone)]
struct Participant {
    name: String,
    voter: bool,
}

struct Layout {
    data_shards: usize,
    nodes: Vec<String>,
}

fn prove_single_participant_availability(storage: u64) -> Result<(), String> {
    let mut participants = Vec::new();
    for index in 1..=storage {
        participants.push(Participant {
            name: format!("node-{index}"),
            voter: storage == 2 || index <= 3,
        });
    }
    if storage == 2 {
        participants.push(Participant {
            name: "witness".to_string(),
            voter: true,
        });
    }
    let mut layouts = vec![Layout {
        data_shards: 1,
        nodes: vec!["node-1".to_string(), "node-2".to_string()],
    }];
    if storage >= 3 {
        layouts.push(Layout {
            data_shards: 1,
            nodes: vec!["node-1".into(), "node-2".into(), "node-3".into()],
        });
        layouts.push(Layout {
            data_shards: 2,
            nodes: vec!["node-1".into(), "node-2".into(), "node-3".into()],
        });
    }
    if storage == 4 {
        layouts.push(Layout {
            data_shards: 2,
            nodes: vec![
                "node-1".into(),
                "node-2".into(),
                "node-3".into(),
                "node-4".into(),
            ],
        });
    }
    let voters = participants.iter().filter(|node| node.voter).count();
    let quorum = voters / 2 + 1;
    for offline in &participants {
        let reachable_voters = participants
            .iter()
            .filter(|node| node.voter && node.name != offline.name)
            .count();
        require(
            reachable_voters >= quorum,
            format!("{storage}-storage topology loses quorum at {}", offline.name),
        )?;
        for layout in &layouts {
            let readable = layout
                .nodes
                .iter()
                .filter(|node| **node != offline.name)
                .count();
            require(
                readable >= layout.data_shards,
                format!(
                    "{storage}-storage topology loses readable data at {}",
                    offline.name
                ),
            )?;
        }
    }
    Ok(())
}

fn require_exact_strings(actual: Vec<String>, expected: &[&str], field: &str) -> Result<(), String> {
    let actual: BTreeSet<_> = actual.into_iter().collect();
    let expected: BTreeSet<_> = expected.iter().map(|value| (*value).to_string()).collect();
    require(actual == expected, format!("{field} is incomplete or contains extras"))
}

fn validate_oracles(root: &BTreeMap<String, Json>) -> Result<(), String> {
    let mut profiles = BTreeMap::new();
    for value in array(root, "validation_oracles")? {
        let oracle = object(value)?;
        let profile = string(oracle, "profile")?.to_string();
        let selector = string(oracle, "selector")?.to_string();
        let proves: BTreeSet<_> = strings(oracle, "proves")?.into_iter().collect();
        require(
            profiles.insert(profile.clone(), (selector, proves)).is_none(),
            format!("duplicate validation oracle {profile}"),
        )?;
    }
    let package = profiles
        .get("package")
        .ok_or_else(|| "missing package oracle".to_string())?;
    require(package.0 == "-L ^package$", "wrong package selector")?;
    require(
        package.1
            == ["package_downgrade", "package_upgrade", "signed_package"]
                .into_iter()
                .map(str::to_string)
                .collect(),
        "package oracle has incomplete proof scope",
    )?;
    let upgrade = profiles
        .get("upgrade")
        .ok_or_else(|| "missing upgrade oracle".to_string())?;
    require(upgrade.0 == "-L ^upgrade$", "wrong upgrade selector")?;
    require(
        upgrade.1
            == [
                "format_compatibility",
                "quorum",
                "readable_committed_data",
                "rollback_every_phase",
                "wire_compatibility",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
        "upgrade oracle has incomplete proof scope",
    )?;
    let fault = profiles
        .get("fault")
        .ok_or_else(|| "missing fault oracle".to_string())?;
    require(
        fault.0 == "-R ^rust\\.publication_crash_matrix$",
        "wrong publication fault selector",
    )?;
    require(
        fault.1
            == ["old_or_new_committed_generation", "proof_gated_gc"]
                .into_iter()
                .map(str::to_string)
                .collect(),
        "fault oracle has incomplete proof scope",
    )?;
    require(profiles.len() == 3, "unexpected validation oracle")
}

pub fn validate_documents(declaration: &str, matrix: &str) -> Result<usize, String> {
    let declaration_json = Parser::new(declaration).parse()?;
    let declaration = object(&declaration_json)?;
    require(number(declaration, "schema_version")? == 1, "unsupported declaration schema")?;
    require(string(declaration, "edition")? == "Community", "wrong declaration edition")?;
    let current = string(declaration, "current_minor")?;
    let current_version = parse_version(current)?;
    let priors = strings(declaration, "supported_prior_minors")?;
    require(!priors.is_empty(), "no supported prior Community minor")?;
    let unique_priors: BTreeSet<_> = priors.iter().cloned().collect();
    require(unique_priors.len() == priors.len(), "duplicate supported prior minor")?;
    for prior in &priors {
        let parsed = parse_version(prior)?;
        require(
            parsed.0 == current_version.0 && parsed < current_version,
            format!("supported source {prior} is not an earlier Community minor"),
        )?;
    }

    let rolling = object(
        declaration
            .get("rolling_upgrade")
            .ok_or_else(|| "missing rolling_upgrade".to_string())?,
    )?;
    require(
        string(rolling, "node_order")? == "canary_then_one_at_a_time",
        "upgrade is not canary-first and one-at-a-time",
    )?;
    require(
        !boolean(rolling, "automatic_format_activation")?,
        "automatic format activation closes rollback",
    )?;
    require(
        string(rolling, "rollback_window")?
            == "open_until_explicit_incompatible_feature_gate",
        "rollback window is not tied to the explicit format gate",
    )?;
    let negotiated_wire = string(rolling, "negotiated_wire_minor")?;
    let persistent_format = string(rolling, "persistent_format")?;
    require(
        unique_priors.contains(negotiated_wire),
        "negotiated skew wire minor is not supported",
    )?;

    let features = object(
        declaration
            .get("format_features")
            .ok_or_else(|| "missing format_features".to_string())?,
    )?;
    let persistent_bits = parse_feature_bits(string(features, persistent_format)?)?;
    let current_bits = parse_feature_bits(string(features, current)?)?;
    require(
        persistent_bits & !current_bits == 0,
        "current release removed a persistent format feature",
    )?;
    for prior in &priors {
        parse_feature_bits(string(features, prior)?)?;
    }
    require_exact_strings(
        strings(declaration, "required_preflight_proofs")?,
        &[
            "signed_package",
            "stable_topology_epoch",
            "surviving_metadata_quorum",
            "every_layout_readable",
            "snapshot_read_probe",
            "retained_generation_read_probe",
            "proof_gated_gc",
        ],
        "required_preflight_proofs",
    )?;

    let matrix_json = Parser::new(matrix).parse()?;
    let matrix_root = object(&matrix_json)?;
    require(number(matrix_root, "schema_version")? == 1, "unsupported matrix schema")?;
    require(string(matrix_root, "item_id")? == "HFS-C-0053", "wrong item id")?;
    require(string(matrix_root, "edition")? == "Community", "wrong matrix edition")?;
    require(string(matrix_root, "declaration")? == DECLARATION, "wrong declaration path")?;
    require(string(matrix_root, "current_minor")? == current, "matrix target drift")?;
    require(
        strings(matrix_root, "supported_prior_minors")? == priors,
        "matrix supported-minor list drift",
    )?;
    validate_oracles(matrix_root)?;

    let mut covered = BTreeSet::new();
    let cases = array(matrix_root, "matrix")?;
    for value in cases {
        let case = object(value)?;
        let source = string(case, "source_minor")?;
        let target = string(case, "target_minor")?;
        let storage = number(case, "storage_nodes")?;
        require(unique_priors.contains(source), "matrix contains unsupported source")?;
        require(target == current, "matrix contains wrong target")?;
        require(
            COMMUNITY_STORAGE_COUNTS.contains(&storage),
            "matrix contains unsupported topology",
        )?;
        require(
            covered.insert((source.to_string(), storage)),
            "duplicate source/topology matrix cell",
        )?;
        require(
            string(case, "wire_during_skew")? == negotiated_wire,
            "wire version changes during skew",
        )?;
        for field in [
            "persistent_before",
            "persistent_during",
            "persistent_after_rollback",
        ] {
            require(
                string(case, field)? == persistent_format,
                format!("{field} changes the persistent format"),
            )?;
        }
        require(
            string(case, "format_features_during")? == string(features, persistent_format)?,
            "format features activate inside the rollback window",
        )?;
        require(
            !boolean(case, "automatic_format_activation")?,
            "matrix permits automatic format activation",
        )?;
        require(string(case, "rollback_window")? == "open", "rollback window closed")?;
        require(boolean(case, "upgrade_passed")?, "upgrade is not accepted")?;
        require(boolean(case, "rollback_passed")?, "rollback is not accepted")?;
        require(
            boolean(case, "quorum_during_each_participant_restart")?,
            "matrix reports a quorum violation",
        )?;
        require(
            boolean(case, "committed_data_readable_during_each_participant_restart")?,
            "matrix reports unreadable committed data",
        )?;
        require_exact_strings(
            strings(case, "rollback_phases")?,
            &ROLLBACK_PHASES,
            "rollback_phases",
        )?;
        require_exact_strings(
            strings(case, "upgrade_crash_cut_points")?,
            &UPGRADE_CUTS,
            "upgrade_crash_cut_points",
        )?;
        prove_single_participant_availability(storage)?;
    }
    let expected: BTreeSet<_> = priors
        .iter()
        .flat_map(|prior| {
            COMMUNITY_STORAGE_COUNTS
                .into_iter()
                .map(move |storage| (prior.clone(), storage))
        })
        .collect();
    require(
        covered == expected,
        "matrix does not cover every supported prior minor on 2-4 storage nodes",
    )?;
    Ok(cases.len())
}

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repository root")
}

pub fn validate_repository(root: &Path) -> Result<usize, String> {
    let read = |relative: &str| {
        fs::read_to_string(root.join(relative))
            .map_err(|error| format!("read {relative}: {error}"))
    };
    validate_documents(&read(DECLARATION)?, &read(MATRIX)?)
}

pub fn main_entry<I>(arguments: I) -> Result<(), String>
where
    I: IntoIterator<Item = String>,
{
    let mut arguments = arguments.into_iter();
    let program = arguments.next().unwrap_or_else(|| "compatibility-validator".to_string());
    let root = match (arguments.next(), arguments.next()) {
        (None, None) => repository_root(),
        (Some(root), None) => PathBuf::from(root),
        _ => return Err(format!("usage: {program} [REPOSITORY_ROOT]")),
    };
    let cases = validate_repository(&root)?;
    println!(
        "HFS-C-0053 accepted {cases} supported-version/topology upgrade and rollback cells"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn documents() -> (String, String) {
        let root = repository_root();
        (
            fs::read_to_string(root.join(DECLARATION)).unwrap(),
            fs::read_to_string(root.join(MATRIX)).unwrap(),
        )
    }

    #[test]
    fn repository_manifest_covers_every_supported_prior_minor() {
        assert_eq!(validate_repository(&repository_root()).unwrap(), 3);
    }

    #[test]
    fn missing_supported_minor_cells_fail_closed() {
        let (declaration, matrix) = documents();
        let declaration = declaration.replace(
            "\"supported_prior_minors\": [\"1.0\"]",
            "\"supported_prior_minors\": [\"0.9\", \"1.0\"]",
        );
        assert!(validate_documents(&declaration, &matrix).is_err());
    }

    #[test]
    fn duplicate_topology_cell_fails_closed() {
        let (declaration, matrix) = documents();
        let matrix = matrix.replacen("\"storage_nodes\": 3", "\"storage_nodes\": 2", 1);
        assert!(validate_documents(&declaration, &matrix).is_err());
    }

    #[test]
    fn format_activation_inside_rollback_window_fails_closed() {
        let (declaration, matrix) = documents();
        let matrix = matrix.replacen(
            "\"automatic_format_activation\": false",
            "\"automatic_format_activation\": true",
            1,
        );
        assert!(validate_documents(&declaration, &matrix).is_err());
    }

    #[test]
    fn availability_violation_fails_closed() {
        let (declaration, matrix) = documents();
        let matrix = matrix.replacen(
            "\"quorum_during_each_participant_restart\": true",
            "\"quorum_during_each_participant_restart\": false",
            1,
        );
        assert!(validate_documents(&declaration, &matrix).is_err());
    }

    #[test]
    fn omitted_rollback_phase_fails_closed() {
        let (declaration, matrix) = documents();
        let matrix = matrix.replacen("        \"complete\"\n", "", 1);
        assert!(validate_documents(&declaration, &matrix).is_err());
    }

    #[test]
    fn malformed_and_duplicate_json_fail_closed() {
        assert!(Parser::new("{\"a\": 1, \"a\": 2}").parse().is_err());
        assert!(Parser::new("{\"a\": -1}").parse().is_err());
        assert!(Parser::new("[] trailing").parse().is_err());
    }
}
