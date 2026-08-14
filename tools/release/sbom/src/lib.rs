mod hash;
mod json;

use hash::{hex, sha1, sha256};
use json::{parse, quote, Json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const POLICY_PATH: &str = "tools/release/license/policy.v1.json";
pub const INVENTORY_PATH: &str = "sbom/community-components.v1.json";
pub const NOTICE_PATH: &str = "NOTICE";
pub const SPDX_PATH: &str = "sbom/harnessfs-community.spdx.json";
pub const PROVENANCE_PATH: &str = "provenance/harnessfs-community.source.intoto.json";

#[derive(Clone, Debug)]
pub struct Policy {
    pub license: String,
    license_file: String,
    license_sha256: String,
    approved: BTreeSet<String>,
    compatible: BTreeSet<String>,
    covered_paths: Vec<String>,
    generated_paths: BTreeSet<String>,
}

#[derive(Clone, Debug)]
pub struct Project {
    id: String,
    name: String,
    version: String,
    supplier: String,
    license: String,
    source: String,
}

#[derive(Clone, Debug)]
pub struct ShippedComponent {
    id: String,
    name: String,
    version: String,
    install_path: String,
    license: String,
    source_path: String,
    source_sha256: String,
    dependencies: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct Dependency {
    id: String,
    name: String,
    package_name: String,
    version: String,
    license: String,
    download_location: String,
    sha256: String,
    distribution: String,
    source_obligation: String,
}

#[derive(Clone, Debug)]
pub struct Inventory {
    namespace: String,
    project: Project,
    shipped: Vec<ShippedComponent>,
    dependencies: Vec<Dependency>,
}

#[derive(Clone, Debug)]
pub struct SourceFile {
    path: String,
    sha1: String,
    sha256: String,
}

#[derive(Clone, Debug)]
pub struct Scan {
    pub files: Vec<SourceFile>,
    pub tree_sha256: String,
    pub verification_code: String,
}

fn read_text(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))
}

fn required<'a>(object: &'a BTreeMap<String, Json>, key: &str) -> Result<&'a Json, String> {
    object.get(key).ok_or_else(|| format!("missing required field '{key}'"))
}

fn required_string(object: &BTreeMap<String, Json>, key: &str) -> Result<String, String> {
    let value = required(object, key)?.string()?;
    if value.is_empty() {
        return Err(format!("field '{key}' must not be empty"));
    }
    Ok(value.to_owned())
}

fn string_array(object: &BTreeMap<String, Json>, key: &str) -> Result<Vec<String>, String> {
    required(object, key)?
        .array()?
        .iter()
        .map(|value| {
            let text = value.string()?;
            if text.is_empty() {
                Err(format!("'{key}' contains an empty value"))
            } else {
                Ok(text.to_owned())
            }
        })
        .collect()
}

fn schema_one(object: &BTreeMap<String, Json>) -> Result<(), String> {
    if required(object, "schema_version")?.integer()? != 1 {
        return Err("schema_version must be 1".into());
    }
    Ok(())
}

pub fn load_policy(root: &Path) -> Result<Policy, String> {
    let value = parse(&read_text(&root.join(POLICY_PATH))?)?;
    let object = value.object()?;
    schema_one(object)?;
    let policy = Policy {
        license: required_string(object, "license_expression")?,
        license_file: required_string(object, "license_file")?,
        license_sha256: required_string(object, "license_sha256")?,
        approved: string_array(object, "approved_osi_licenses")?.into_iter().collect(),
        compatible: string_array(object, "compatible_dependency_licenses")?
            .into_iter()
            .collect(),
        covered_paths: string_array(object, "covered_paths")?,
        generated_paths: string_array(object, "generated_paths")?.into_iter().collect(),
    };
    if !policy.approved.contains(&policy.license) {
        return Err(format!("first-party license '{}' is not approved", policy.license));
    }
    if policy.license_sha256.len() != 64
        || !policy.license_sha256.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err("license_sha256 must be 64 lowercase hexadecimal digits".into());
    }
    let license_bytes = fs::read(root.join(&policy.license_file))
        .map_err(|error| format!("{}: {error}", policy.license_file))?;
    let actual = hex(&sha256(&license_bytes));
    if actual != policy.license_sha256 {
        return Err(format!(
            "frozen license digest mismatch: expected {}, got {actual}",
            policy.license_sha256
        ));
    }
    Ok(policy)
}

pub fn parse_inventory(text: &str, policy: &Policy) -> Result<Inventory, String> {
    let value = parse(text).map_err(|error| format!("component inventory: {error}"))?;
    let object = value.object()?;
    schema_one(object)?;
    let project_object = required(object, "project")?.object()?;
    let project = Project {
        id: required_string(project_object, "id")?,
        name: required_string(project_object, "name")?,
        version: required_string(project_object, "version")?,
        supplier: required_string(project_object, "supplier")?,
        license: required_string(project_object, "license")?,
        source: required_string(project_object, "source")?,
    };
    if project.license != policy.license || !policy.approved.contains(&project.license) {
        return Err(format!("project license '{}' is not the frozen approved license", project.license));
    }
    let namespace = required_string(object, "document_namespace")?;
    if !namespace.starts_with("https://") {
        return Err("document_namespace must be an HTTPS URI".into());
    }

    let mut shipped = Vec::new();
    for value in required(object, "shipped_components")?.array()? {
        let entry = value.object()?;
        shipped.push(ShippedComponent {
            id: required_string(entry, "id")?,
            name: required_string(entry, "name")?,
            version: required_string(entry, "version")?,
            install_path: required_string(entry, "install_path")?,
            license: required_string(entry, "license")?,
            source_path: required_string(entry, "source_path")?,
            source_sha256: required_string(entry, "source_sha256")?,
            dependencies: string_array(entry, "dependencies")?,
        });
    }
    if shipped.is_empty() {
        return Err("shipped_components must not be empty".into());
    }

    let mut dependencies = Vec::new();
    for value in required(object, "dependencies")?.array()? {
        let entry = value.object()?;
        let dependency = Dependency {
            id: required_string(entry, "id")?,
            name: required_string(entry, "name")?,
            package_name: required_string(entry, "package_name")?,
            version: required_string(entry, "version")?,
            license: required_string(entry, "license")?,
            download_location: required_string(entry, "download_location")?,
            sha256: required_string(entry, "sha256")?,
            distribution: required_string(entry, "distribution")?,
            source_obligation: required_string(entry, "source_obligation")?,
        };
        if !policy.compatible.contains(&dependency.license) {
            return Err(format!(
                "dependency '{}' has unapproved or incompatible license '{}'",
                dependency.id, dependency.license
            ));
        }
        if !dependency.download_location.starts_with("https://") {
            return Err(format!("dependency '{}' source URL is not HTTPS", dependency.id));
        }
        validate_sha256(&dependency.sha256, &format!("dependency '{}'", dependency.id))?;
        if dependency.distribution != "system-dynamic" {
            return Err(format!("dependency '{}' has unsupported distribution mode", dependency.id));
        }
        dependencies.push(dependency);
    }

    let mut ids = BTreeSet::new();
    let mut installs = BTreeSet::new();
    for component in &shipped {
        validate_id(&component.id)?;
        if !ids.insert(component.id.clone()) {
            return Err(format!("duplicate component id '{}'", component.id));
        }
        if !installs.insert(component.install_path.clone()) {
            return Err(format!("duplicate install path '{}'", component.install_path));
        }
        if component.license != policy.license {
            return Err(format!("shipped component '{}' is unlicensed", component.id));
        }
        if !component.install_path.starts_with('/') || component.source_path.starts_with('/') {
            return Err(format!("component '{}' has an invalid source/install path", component.id));
        }
        validate_sha256(&component.source_sha256, &format!("component '{}'", component.id))?;
    }
    let mut package_names = BTreeSet::new();
    for dependency in &dependencies {
        validate_id(&dependency.id)?;
        if !ids.insert(dependency.id.clone()) {
            return Err(format!("duplicate component id '{}'", dependency.id));
        }
        if !package_names.insert(dependency.package_name.clone()) {
            return Err(format!("duplicate dependency package '{}'", dependency.package_name));
        }
    }
    let dependency_ids: BTreeSet<_> = dependencies.iter().map(|dependency| dependency.id.as_str()).collect();
    let mut referenced_dependencies = BTreeSet::new();
    for component in &shipped {
        let mut component_dependencies = BTreeSet::new();
        for dependency in &component.dependencies {
            validate_id(dependency)?;
            if !component_dependencies.insert(dependency.as_str()) {
                return Err(format!(
                    "component '{}' repeats dependency '{}'",
                    component.id, dependency
                ));
            }
            if !dependency_ids.contains(dependency.as_str()) {
                return Err(format!(
                    "component '{}' references unknown dependency '{}'",
                    component.id, dependency
                ));
            }
            referenced_dependencies.insert(dependency.as_str());
        }
    }
    if referenced_dependencies != dependency_ids {
        return Err(format!(
            "dependency graph has unreferenced entries: {:?}",
            dependency_ids.difference(&referenced_dependencies).collect::<Vec<_>>()
        ));
    }
    Ok(Inventory { namespace, project, shipped, dependencies })
}

fn validate_sha256(value: &str, context: &str) -> Result<(), String> {
    if value.len() != 64
        || !value.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(format!("{context} has no pinned SHA-256 digest"));
    }
    Ok(())
}

fn validate_id(id: &str) -> Result<(), String> {
    if !id.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        || !id.bytes().next().is_some_and(|byte| byte.is_ascii_lowercase())
    {
        return Err(format!("component id '{id}' is not canonical"));
    }
    Ok(())
}

pub fn load_inventory(root: &Path, policy: &Policy) -> Result<Inventory, String> {
    let inventory = parse_inventory(&read_text(&root.join(INVENTORY_PATH))?, policy)?;
    validate_inventory_against_source(root, &inventory, policy)?;
    Ok(inventory)
}

fn validate_inventory_against_source(
    root: &Path,
    inventory: &Inventory,
    policy: &Policy,
) -> Result<(), String> {
    for component in &inventory.shipped {
        let path = root.join(&component.source_path);
        if !path.is_file() {
            return Err(format!("component '{}' source is missing: {}", component.id, component.source_path));
        }
        let covered = policy.covered_paths.iter().any(|covered| {
            component.source_path == *covered
                || component.source_path.strip_prefix(covered).is_some_and(|tail| tail.starts_with('/'))
        });
        if !covered || policy.generated_paths.contains(&component.source_path) {
            return Err(format!(
                "component '{}' source is outside the licensed source graph",
                component.id
            ));
        }
        let actual = hex(&sha256(&fs::read(&path).map_err(|error| format!("{}: {error}", path.display()))?));
        if actual != component.source_sha256 {
            return Err(format!(
                "component '{}' source digest mismatch: expected {}, got {actual}",
                component.id, component.source_sha256
            ));
        }
    }
    let package_inventory = parse(&read_text(&root.join("packaging/community-package-inventory.v1.json"))?)?;
    let package_object = package_inventory.object()?;
    let mut expected_installs = BTreeSet::new();
    for value in required(package_object, "product_executables")?.array()? {
        let value = value.string()?.to_owned();
        if !expected_installs.insert(value.clone()) {
            return Err(format!("package inventory repeats install path '{value}'"));
        }
    }
    expected_installs.insert("/lib/systemd/system/harnessfs.service".into());
    let actual_installs: BTreeSet<_> = inventory.shipped.iter()
        .map(|component| component.install_path.clone()).collect();
    if expected_installs != actual_installs {
        return Err(format!(
            "shipped inventory mismatch: package has {expected_installs:?}, inventory has {actual_installs:?}"
        ));
    }

    let packaging = read_text(&root.join("packaging/CMakeLists.txt"))?;
    let marker = "set(CPACK_DEBIAN_PACKAGE_DEPENDS";
    let start = packaging.find(marker)
        .ok_or_else(|| "packaging dependency declaration is missing".to_string())?
        + marker.len();
    let start = packaging[start..].find('"')
        .ok_or_else(|| "packaging dependency value is missing".to_string())?
        + start + 1;
    let end = packaging[start..].find('"')
        .ok_or_else(|| "unterminated packaging dependency declaration".to_string())?
        + start;
    let mut expected_dependencies = BTreeSet::new();
    for dependency in packaging[start..end].split(',').map(str::trim).filter(|value| !value.is_empty()) {
        if !expected_dependencies.insert(dependency.to_owned()) {
            return Err(format!("packaging repeats dependency '{dependency}'"));
        }
    }

    discover_locked_dependencies(root, &mut expected_dependencies, inventory)?;
    let actual_dependencies: BTreeSet<_> = inventory.dependencies.iter()
        .map(|dependency| dependency.package_name.clone()).collect();
    if expected_dependencies != actual_dependencies {
        return Err(format!(
            "dependency inventory mismatch: discovered {expected_dependencies:?}, inventory has {actual_dependencies:?}"
        ));
    }
    Ok(())
}

fn discover_locked_dependencies(
    root: &Path,
    expected: &mut BTreeSet<String>,
    inventory: &Inventory,
) -> Result<(), String> {
    let lock = parse(&read_text(&root.join("tools/build/dependencies.v1.json"))?)?;
    let object = lock.object()?;
    for value in required(object, "cpp")?.array()? {
        let entry = value.object()?;
        let name = required_string(entry, "name")?;
        let version = required_string(entry, "version")?;
        let checksum = required_string(entry, "sha256")?;
        let license = required_string(entry, "license")?;
        let source = required_string(entry, "source")?;
        required_string(entry, "source_obligation")?;
        if !expected.insert(name.clone()) {
            return Err(format!("dependency '{name}' is discovered more than once"));
        }
        let inventory_entry = inventory.dependencies.iter()
            .find(|dependency| dependency.package_name == name)
            .ok_or_else(|| format!("locked C++ dependency '{name}' is absent from inventory"))?;
        if inventory_entry.version != version
            || inventory_entry.sha256 != checksum
            || inventory_entry.license != license
            || inventory_entry.download_location != source
        {
            return Err(format!("locked C++ dependency '{name}' differs from release inventory"));
        }
    }
    let mut paths = Vec::new();
    collect_named_files(root, root, "Cargo.lock", &mut paths)?;
    let mut cargo_pins: BTreeMap<String, (String, String)> = BTreeMap::new();
    for path in paths {
        let text = read_text(&path)?;
        for block in text.split("[[package]]").skip(1) {
            let field = |key: &str| {
                block.lines().find_map(|line| {
                    line.trim()
                        .strip_prefix(&format!("{key} = \""))
                        .and_then(|value| value.strip_suffix('"'))
                        .map(str::to_owned)
                })
            };
            if field("source").is_some() {
                let name = field("name")
                    .ok_or_else(|| format!("{} has an external package without name", path.display()))?;
                let version = field("version")
                    .ok_or_else(|| format!("external Cargo package '{name}' has no version"))?;
                let checksum = field("checksum")
                    .ok_or_else(|| format!("external Cargo package '{name}' has no checksum"))?;
                if let Some((known_version, known_checksum)) = cargo_pins.get(&name) {
                    if known_version != &version || known_checksum != &checksum {
                        return Err(format!("Cargo package '{name}' has conflicting lockfile pins"));
                    }
                } else {
                    cargo_pins.insert(name.clone(), (version.clone(), checksum.clone()));
                }
                expected.insert(name.clone());
                let entry = inventory.dependencies.iter()
                    .find(|dependency| dependency.package_name == name)
                    .ok_or_else(|| format!("external Cargo package '{name}' is absent from inventory"))?;
                if entry.version != version || entry.sha256 != checksum {
                    return Err(format!(
                        "Cargo package '{name}' pin differs from inventory: lock {version}/{checksum}, inventory {}/{}",
                        entry.version, entry.sha256
                    ));
                }
            }
        }
    }
    Ok(())
}

fn collect_named_files(root: &Path, directory: &Path, name: &str, output: &mut Vec<PathBuf>) -> Result<(), String> {
    for entry in fs::read_dir(directory).map_err(|error| format!("{}: {error}", directory.display()))? {
        let entry = entry.map_err(|error| format!("{}: {error}", directory.display()))?;
        let path = entry.path();
        let relative = path.strip_prefix(root).unwrap();
        if relative.components().next().is_some_and(|part| part.as_os_str() == ".git") {
            continue;
        }
        let kind = entry.file_type().map_err(|error| format!("{}: {error}", path.display()))?;
        if kind.is_dir() && entry.file_name() == "target" {
            // Cargo output is reproducible build material, not a source dependency
            // lock.  Release verification must be invariant to an in-tree build.
            continue;
        } else if kind.is_dir() {
            collect_named_files(root, &path, name, output)?;
        } else if kind.is_file() && entry.file_name() == name {
            output.push(path);
        }
    }
    output.sort();
    Ok(())
}

pub fn scan_source(root: &Path, policy: &Policy) -> Result<Scan, String> {
    let configured: BTreeSet<_> = policy.covered_paths.iter().map(String::as_str).collect();
    for entry in fs::read_dir(root).map_err(|error| format!("{}: {error}", root.display()))? {
        let entry = entry.map_err(|error| format!("{}: {error}", root.display()))?;
        let name = entry.file_name().into_string()
            .map_err(|_| "non-UTF-8 top-level source path".to_string())?;
        if name != ".git" && !configured.contains(name.as_str()) {
            return Err(format!("unlicensed top-level source path is outside policy: {name}"));
        }
    }
    let mut paths = Vec::new();
    let mut covered = BTreeSet::new();
    for configured in &policy.covered_paths {
        if !covered.insert(configured) {
            return Err(format!("duplicate covered path '{configured}'"));
        }
        if configured.starts_with('/') || configured.split('/').any(|part| part == ".." || part.is_empty()) {
            return Err(format!("invalid covered path '{configured}'"));
        }
        let path = root.join(configured);
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| format!("covered path '{configured}' is missing: {error}"))?;
        if metadata.file_type().is_symlink() {
            return Err(format!("covered path '{configured}' is a symlink"));
        }
        if metadata.is_dir() {
            collect_source_files(root, &path, policy, &mut paths)?;
        } else if metadata.is_file() && !policy.generated_paths.contains(configured) {
            paths.push(configured.clone());
        } else if !metadata.is_file() {
            return Err(format!("covered path '{configured}' is not a regular file"));
        }
    }
    paths.sort_by(|left, right| {
        left.starts_with('.').cmp(&right.starts_with('.')).then_with(|| left.cmp(right))
    });
    if paths.is_empty() {
        return Err("license scope contains no files".into());
    }
    paths.dedup();
    let mut files = Vec::with_capacity(paths.len());
    let mut tree_material = Vec::new();
    let mut verification_material = String::new();
    for path in paths {
        let bytes = fs::read(root.join(&path)).map_err(|error| format!("{path}: {error}"))?;
        validate_embedded_license(&path, &bytes, policy)?;
        let digest1 = hex(&sha1(&bytes));
        let digest256_bytes = sha256(&bytes);
        let digest256 = hex(&digest256_bytes);
        tree_material.extend_from_slice(path.as_bytes());
        tree_material.push(0);
        tree_material.extend_from_slice(&digest256_bytes);
        tree_material.push(0);
        verification_material.push_str(&digest1);
        files.push(SourceFile { path, sha1: digest1, sha256: digest256 });
    }
    Ok(Scan {
        files,
        tree_sha256: hex(&sha256(&tree_material)),
        verification_code: hex(&sha1(verification_material.as_bytes())),
    })
}

fn collect_source_files(root: &Path, directory: &Path, policy: &Policy, output: &mut Vec<String>) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(directory)
        .map_err(|error| format!("{}: {error}", directory.display()))?
        .collect::<Result<_, _>>().map_err(|error| format!("{}: {error}", directory.display()))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let relative = path.strip_prefix(root).unwrap().to_str()
            .ok_or_else(|| format!("non-UTF-8 source path: {}", path.display()))?
            .replace('\\', "/");
        if policy.generated_paths.contains(&relative) {
            continue;
        }
        let kind = entry.file_type().map_err(|error| format!("{relative}: {error}"))?;
        if kind.is_symlink() {
            return Err(format!("symlink in first-party source scope: {relative}"));
        } else if kind.is_dir() && entry.file_name() == "target" {
            // Never let local Cargo output make the source SBOM host-dependent.
            continue;
        } else if kind.is_dir() {
            collect_source_files(root, &path, policy, output)?;
        } else if kind.is_file() {
            output.push(relative);
        } else {
            return Err(format!("non-regular file in first-party source scope: {relative}"));
        }
    }
    Ok(())
}

fn validate_embedded_license(path: &str, bytes: &[u8], policy: &Policy) -> Result<(), String> {
    let Ok(text) = std::str::from_utf8(bytes) else { return Ok(()); };
    for line in text.lines() {
        let trimmed = line.trim_start();
        let is_comment = trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
            || trimmed.starts_with(';');
        if is_comment {
            let Some((_, declared)) = trimmed.split_once("SPDX-License-Identifier:") else {
                continue;
            };
            let declared = declared.trim().trim_end_matches("*/").trim();
            if declared != policy.license {
                return Err(format!(
                    "{path} declares SPDX license '{declared}', expected '{}'",
                    policy.license
                ));
            }
        }
    }
    Ok(())
}

pub fn render_notice(inventory: &Inventory) -> String {
    let mut output = format!(
        "HarnessFS Community\nCopyright 2026 HarnessFS Community contributors\n\n\
         This product is licensed under the Apache License, Version 2.0.\n\
         See LICENSE for the complete terms.\n\nThird-party runtime dependencies\n"
    );
    for dependency in &inventory.dependencies {
        output.push_str(&format!(
            "\n{} {} ({})\nLicense: {}\nSource: {}\nSHA-256: {}\nObligation: {}\n",
            dependency.name,
            dependency.version,
            dependency.package_name,
            dependency.license,
            dependency.download_location,
            dependency.sha256,
            dependency.source_obligation
        ));
    }
    output
}

fn spdx_id(prefix: &str, id: &str) -> String {
    format!("SPDXRef-{prefix}-{id}")
}

pub fn render_spdx(inventory: &Inventory, scan: &Scan) -> String {
    let project_id = spdx_id("Package", &inventory.project.id);
    let mut output = String::new();
    output.push_str("{\n  \"spdxVersion\": \"SPDX-2.3\",\n  \"dataLicense\": \"CC0-1.0\",\n");
    output.push_str("  \"SPDXID\": \"SPDXRef-DOCUMENT\",\n  \"name\": \"HarnessFS-Community-source\",\n");
    output.push_str(&format!("  \"documentNamespace\": {},\n", quote(&inventory.namespace)));
    output.push_str("  \"creationInfo\": {\"created\":\"1970-01-01T00:00:00Z\",\"creators\":[\"Tool: hfs-community-release-0.1.0\"],\"licenseListVersion\":\"3.24\"},\n");
    output.push_str("  \"packages\": [\n");
    output.push_str(&format!(
        "    {{\"name\":{},\"SPDXID\":{},\"versionInfo\":{},\"supplier\":{},\"downloadLocation\":{},\"filesAnalyzed\":true,\"packageVerificationCode\":{{\"packageVerificationCodeValue\":{}}},\"checksums\":[{{\"algorithm\":\"SHA256\",\"checksumValue\":{}}}],\"licenseConcluded\":{},\"licenseDeclared\":{},\"copyrightText\":\"Copyright 2026 HarnessFS Community contributors\"}}",
        quote(&inventory.project.name), quote(&project_id), quote(&inventory.project.version),
        quote(&inventory.project.supplier), quote(&inventory.project.source),
        quote(&scan.verification_code), quote(&scan.tree_sha256), quote(&inventory.project.license),
        quote(&inventory.project.license)
    ));
    for component in &inventory.shipped {
        let source = scan.files.iter().find(|file| file.path == component.source_path).unwrap();
        output.push_str(&format!(
            ",\n    {{\"name\":{},\"SPDXID\":{},\"versionInfo\":{},\"downloadLocation\":\"NOASSERTION\",\"filesAnalyzed\":false,\"checksums\":[{{\"algorithm\":\"SHA256\",\"checksumValue\":{}}}],\"licenseConcluded\":{},\"licenseDeclared\":{},\"copyrightText\":\"Copyright 2026 HarnessFS Community contributors\",\"comment\":{}}}",
            quote(&component.name), quote(&spdx_id("Component", &component.id)),
            quote(&component.version), quote(&source.sha256), quote(&component.license),
            quote(&component.license), quote(&format!("Installed at {}; pinned digest covers build entry source {}", component.install_path, component.source_path))
        ));
    }
    for dependency in &inventory.dependencies {
        output.push_str(&format!(
            ",\n    {{\"name\":{},\"SPDXID\":{},\"versionInfo\":{},\"downloadLocation\":{},\"filesAnalyzed\":false,\"checksums\":[{{\"algorithm\":\"SHA256\",\"checksumValue\":{}}}],\"licenseConcluded\":{},\"licenseDeclared\":{},\"copyrightText\":\"NOASSERTION\",\"comment\":{}}}",
            quote(&dependency.name), quote(&spdx_id("Dependency", &dependency.id)),
            quote(&dependency.version), quote(&dependency.download_location), quote(&dependency.sha256),
            quote(&dependency.license), quote(&dependency.license), quote(&dependency.source_obligation)
        ));
    }
    output.push_str("\n  ],\n  \"files\": [\n");
    for (index, file) in scan.files.iter().enumerate() {
        if index != 0 { output.push_str(",\n"); }
        output.push_str(&format!(
            "    {{\"fileName\":{},\"SPDXID\":\"SPDXRef-File-{index:06}\",\"checksums\":[{{\"algorithm\":\"SHA1\",\"checksumValue\":{}}},{{\"algorithm\":\"SHA256\",\"checksumValue\":{}}}],\"licenseConcluded\":{},\"licenseInfoInFiles\":[{}],\"copyrightText\":\"NOASSERTION\"}}",
            quote(&format!("./{}", file.path)), quote(&file.sha1), quote(&file.sha256),
            quote(&inventory.project.license), quote(&inventory.project.license)
        ));
    }
    output.push_str("\n  ],\n  \"relationships\": [\n");
    output.push_str(&format!(
        "    {{\"spdxElementId\":\"SPDXRef-DOCUMENT\",\"relationshipType\":\"DESCRIBES\",\"relatedSpdxElement\":{}}}",
        quote(&project_id)
    ));
    for index in 0..scan.files.len() {
        output.push_str(&format!(
            ",\n    {{\"spdxElementId\":{},\"relationshipType\":\"CONTAINS\",\"relatedSpdxElement\":\"SPDXRef-File-{index:06}\"}}",
            quote(&project_id)
        ));
    }
    for component in &inventory.shipped {
        let component_id = spdx_id("Component", &component.id);
        let source_index = scan.files.iter()
            .position(|file| file.path == component.source_path)
            .expect("validated component source must be in the scan");
        output.push_str(&format!(
            ",\n    {{\"spdxElementId\":{},\"relationshipType\":\"CONTAINS\",\"relatedSpdxElement\":{}}}",
            quote(&project_id), quote(&component_id)
        ));
        output.push_str(&format!(
            ",\n    {{\"spdxElementId\":\"SPDXRef-File-{source_index:06}\",\"relationshipType\":\"GENERATES\",\"relatedSpdxElement\":{}}}",
            quote(&component_id)
        ));
        for dependency in &component.dependencies {
            output.push_str(&format!(
                ",\n    {{\"spdxElementId\":{},\"relationshipType\":\"DEPENDS_ON\",\"relatedSpdxElement\":{}}}",
                quote(&component_id), quote(&spdx_id("Dependency", dependency))
            ));
        }
    }
    output.push_str("\n  ]\n}\n");
    output
}

pub fn render_provenance(scan: &Scan, spdx: &[u8], inventory: &[u8], artifacts: &[(String, Vec<u8>)]) -> String {
    let subjects: Vec<(String, String)> = if artifacts.is_empty() {
        vec![("harnessfs-community-source".into(), scan.tree_sha256.clone())]
    } else {
        artifacts.iter().map(|(name, bytes)| (name.clone(), hex(&sha256(bytes)))).collect()
    };
    let mut output = String::from("{\n  \"_type\": \"https://in-toto.io/Statement/v1\",\n  \"subject\": [\n");
    for (index, (name, digest)) in subjects.iter().enumerate() {
        if index != 0 { output.push_str(",\n"); }
        output.push_str(&format!("    {{\"name\":{},\"digest\":{{\"sha256\":{}}}}}", quote(name), quote(digest)));
    }
    output.push_str("\n  ],\n  \"predicateType\": \"https://slsa.dev/provenance/v1\",\n  \"predicate\": {\n");
    output.push_str("    \"buildDefinition\": {\"buildType\":\"https://harnessfs.invalid/build/community-v1\",\"externalParameters\":{\"environment\":{\"CARGO_NET_OFFLINE\":\"true\",\"LC_ALL\":\"C\",\"SOURCE_DATE_EPOCH\":\"0\",\"TZ\":\"UTC\"},\"profile\":\"package\"},\"internalParameters\":{},\"resolvedDependencies\":[\n");
    output.push_str(&format!(
        "      {{\"uri\":\"git+https://harnessfs.invalid/community/source\",\"digest\":{{\"sha256\":{}}}}},\n      {{\"uri\":{},\"digest\":{{\"sha256\":{}}}}},\n      {{\"uri\":{},\"digest\":{{\"sha256\":{}}}}}\n",
        quote(&scan.tree_sha256), quote(INVENTORY_PATH), quote(&hex(&sha256(inventory))),
        quote(SPDX_PATH), quote(&hex(&sha256(spdx)))
    ));
    output.push_str("    ]},\n    \"runDetails\": {\"builder\":{\"id\":\"https://harnessfs.invalid/builders/community-release-v1\"},\"metadata\":{\"invocationId\":\"SOURCE_DATE_EPOCH-0\"},\"byproducts\":[]}\n  }\n}\n");
    output
}

fn prepare(root: &Path, write_notice: bool) -> Result<(Policy, Inventory, Scan, Vec<u8>, String, String), String> {
    let policy = load_policy(root)?;
    let inventory_text = read_text(&root.join(INVENTORY_PATH))?;
    let inventory = parse_inventory(&inventory_text, &policy)?;
    validate_inventory_against_source(root, &inventory, &policy)?;
    let notice = render_notice(&inventory);
    if write_notice {
        fs::write(root.join(NOTICE_PATH), notice.as_bytes())
            .map_err(|error| format!("{NOTICE_PATH}: {error}"))?;
    } else {
        let actual = read_text(&root.join(NOTICE_PATH))?;
        if actual != notice {
            return Err("NOTICE is stale; run generate".into());
        }
    }
    let scan = scan_source(root, &policy)?;
    let spdx = render_spdx(&inventory, &scan);
    let inventory_bytes = inventory_text.into_bytes();
    let provenance = render_provenance(&scan, spdx.as_bytes(), &inventory_bytes, &[]);
    Ok((policy, inventory, scan, inventory_bytes, spdx, provenance))
}

pub fn generate(root: &Path) -> Result<(), String> {
    let (_, _, _, _, spdx, provenance) = prepare(root, true)?;
    fs::create_dir_all(root.join("sbom")).map_err(|error| error.to_string())?;
    fs::create_dir_all(root.join("provenance")).map_err(|error| error.to_string())?;
    fs::write(root.join(SPDX_PATH), spdx.as_bytes()).map_err(|error| error.to_string())?;
    fs::write(root.join(PROVENANCE_PATH), provenance.as_bytes()).map_err(|error| error.to_string())?;
    Ok(())
}

pub fn verify(root: &Path) -> Result<Scan, String> {
    let (_, _, scan, _, spdx, provenance) = prepare(root, false)?;
    compare_file(root, SPDX_PATH, spdx.as_bytes())?;
    compare_file(root, PROVENANCE_PATH, provenance.as_bytes())?;
    Ok(scan)
}

fn compare_file(root: &Path, relative: &str, expected: &[u8]) -> Result<(), String> {
    let actual = fs::read(root.join(relative)).map_err(|error| format!("{relative}: {error}"))?;
    if actual != expected {
        return Err(format!("{relative} is stale or non-deterministic; run generate"));
    }
    Ok(())
}

pub fn attest(
    root: &Path,
    artifacts: &[(String, PathBuf)],
    statement: &Path,
    private_key: &Path,
    signature: &Path,
    public_key: &Path,
) -> Result<(), String> {
    let scan = verify(root)?;
    let bytes = read_artifacts(artifacts)?;
    let rendered = render_artifact_provenance(root, &scan, &bytes)?;
    fs::write(statement, rendered.as_bytes()).map_err(|error| format!("{}: {error}", statement.display()))?;
    run_openssl(&["pkey", "-in"], private_key, &["-pubout", "-out"], public_key)?;
    let status = Command::new("openssl")
        .args(["dgst", "-sha256", "-sign"])
        .arg(private_key).args(["-out"]).arg(signature).arg(statement)
        .status().map_err(|error| format!("unable to execute openssl: {error}"))?;
    if !status.success() { return Err("OpenSSL failed to sign provenance".into()); }
    verify_attestation(root, artifacts, statement, signature, public_key)
}

fn read_artifacts(artifacts: &[(String, PathBuf)]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let names: BTreeSet<_> = artifacts.iter().map(|(name, _)| name.as_str()).collect();
    let required: BTreeSet<_> = ["hfs", "hfsd", "harnessfs-deb"].into_iter().collect();
    if names != required || artifacts.len() != required.len() {
        return Err("artifacts must contain hfs, hfsd, and harnessfs-deb exactly once".into());
    }
    let mut bytes = Vec::new();
    for (name, path) in artifacts {
        let value = fs::read(path).map_err(|error| format!("artifact {name} ({}): {error}", path.display()))?;
        bytes.push((name.clone(), value));
    }
    bytes.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(bytes)
}

fn render_artifact_provenance(
    root: &Path,
    scan: &Scan,
    artifacts: &[(String, Vec<u8>)],
) -> Result<String, String> {
    let spdx = fs::read(root.join(SPDX_PATH)).map_err(|error| error.to_string())?;
    let inventory = fs::read(root.join(INVENTORY_PATH)).map_err(|error| error.to_string())?;
    Ok(render_provenance(scan, &spdx, &inventory, artifacts))
}

pub fn verify_attestation(
    root: &Path,
    artifacts: &[(String, PathBuf)],
    statement: &Path,
    signature: &Path,
    public_key: &Path,
) -> Result<(), String> {
    let scan = verify(root)?;
    let bytes = read_artifacts(artifacts)?;
    let expected = render_artifact_provenance(root, &scan, &bytes)?;
    let actual = fs::read(statement)
        .map_err(|error| format!("{}: {error}", statement.display()))?;
    if actual != expected.as_bytes() {
        return Err("signed provenance does not match current source, SBOM, inventory, and artifacts".into());
    }
    verify_signature(statement, signature, public_key)
}

fn run_openssl(prefix: &[&str], input: &Path, suffix: &[&str], output: &Path) -> Result<(), String> {
    let status = Command::new("openssl").args(prefix).arg(input).args(suffix).arg(output)
        .status().map_err(|error| format!("unable to execute openssl: {error}"))?;
    if status.success() { Ok(()) } else { Err("OpenSSL public-key derivation failed".into()) }
}

pub fn verify_signature(statement: &Path, signature: &Path, public_key: &Path) -> Result<(), String> {
    for path in [statement, signature, public_key] {
        if !path.is_file() { return Err(format!("required attestation input is missing: {}", path.display())); }
    }
    let output = Command::new("openssl").args(["dgst", "-sha256", "-verify"])
        .arg(public_key).args(["-signature"]).arg(signature).arg(statement)
        .output().map_err(|error| format!("unable to execute openssl: {error}"))?;
    if output.status.success() && output.stdout == b"Verified OK\n" {
        Ok(())
    } else {
        Err(format!("provenance signature rejected: {}{}",
            String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..").canonicalize().unwrap()
    }

    fn fixture(name: &str) -> String {
        read_text(&root().join("tests/release/sbom/fixtures").join(name)).unwrap()
    }

    #[test]
    fn repository_graph_is_complete_and_deterministic() {
        let root = root();
        let policy = load_policy(&root).unwrap();
        let inventory = load_inventory(&root, &policy).unwrap();
        let first = scan_source(&root, &policy).unwrap();
        let second = scan_source(&root, &policy).unwrap();
        assert_eq!(first.tree_sha256, second.tree_sha256);
        assert_eq!(first.files.len(), second.files.len());
        assert!(first.files.len() > 500);
        assert!(first.files.iter().all(|file| !file.path.split('/').any(|part| part == "target")));
        assert_eq!(render_notice(&inventory), read_text(&root.join(NOTICE_PATH)).unwrap());
        assert_eq!(render_spdx(&inventory, &first), render_spdx(&inventory, &second));
        verify(&root).unwrap();
        assert!(validate_embedded_license(
            "fixture.cc",
            b"// SPDX-License-Identifier: MIT\n",
            &policy
        ).is_err());
    }

    #[test]
    fn malformed_missing_duplicate_and_unlicensed_fixtures_fail_closed() {
        let policy = load_policy(&root()).unwrap();
        for (name, expected) in [
            ("malformed.json", "component inventory"),
            ("missing.json", "source_sha256"),
            ("duplicate.json", "duplicate component id"),
            ("unlicensed.json", "unlicensed"),
        ] {
            let error = parse_inventory(&fixture(name), &policy)
                .expect_err(&format!("fixture {name} was accepted"));
            assert!(error.contains(expected), "fixture {name} failed for the wrong reason: {error}");
        }
    }

    #[test]
    fn detached_signature_is_reproducible_and_tamper_evident() {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let directory = std::env::temp_dir().join(format!("hfs-release-test-{}-{nonce}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let key = directory.join("key.pem");
        let public = directory.join("key.pub");
        let statement = directory.join("statement.json");
        let signature = directory.join("statement.sig");
        let mut artifacts = Vec::new();
        for (name, contents) in [
            ("hfs", b"hfs fixture".as_slice()),
            ("hfsd", b"hfsd fixture".as_slice()),
            ("harnessfs-deb", b"deb fixture".as_slice()),
        ] {
            let path = directory.join(name);
            fs::write(&path, contents).unwrap();
            artifacts.push((name.to_owned(), path));
        }
        let status = Command::new("openssl").args(["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out"])
            .arg(&key).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
            .status().unwrap();
        assert!(status.success());
        assert!(attest(&root(), &artifacts[..1], &statement, &key, &signature, &public).is_err());
        attest(&root(), &artifacts, &statement, &key, &signature, &public).unwrap();
        let first_statement = fs::read(&statement).unwrap();
        let second = directory.join("second.sig");
        attest(&root(), &artifacts, &statement, &key, &second, &public).unwrap();
        assert_eq!(first_statement, fs::read(&statement).unwrap());
        assert_eq!(fs::read(&signature).unwrap(), fs::read(&second).unwrap());
        verify_attestation(&root(), &artifacts, &statement, &signature, &public).unwrap();
        fs::write(&artifacts[0].1, b"changed artifact").unwrap();
        assert!(verify_attestation(&root(), &artifacts, &statement, &signature, &public).is_err());
        fs::write(&artifacts[0].1, b"hfs fixture").unwrap();
        fs::write(&statement, b"tampered\n").unwrap();
        assert!(verify_signature(&statement, &signature, &public).is_err());
        fs::remove_dir_all(directory).unwrap();
    }
}
