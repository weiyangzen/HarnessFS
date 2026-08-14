pub mod hash;

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const PAYLOAD: [(&str, &str); 5] = [
    ("usr/bin/hfs", "generated"),
    ("usr/bin/hfsd", "generated"),
    ("lib/systemd/system/harnessfs.service", "packaging/debian/harnessfs.service"),
    ("usr/share/doc/harnessfs/community-package-inventory.v1.json", "packaging/community-package-inventory.v1.json"),
    ("usr/share/doc/harnessfs/sbom.spdx.json", "packaging/sbom.spdx.json"),
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Report {
    pub package_sha256: String,
    pub source_tree_sha256: String,
    pub dependency_lock_sha256: String,
    pub hfs_sha256: String,
    pub hfsd_sha256: String,
    pub control_sha256: String,
    pub md5sums_sha256: String,
    pub packaging_recipe_sha256: String,
    pub direct_source_sha256: Vec<(String, String)>,
}

impl Report {
    pub fn json(&self) -> String {
        let mappings = self.direct_source_sha256.iter().map(|(path, digest)| {
            let source = PAYLOAD.iter().find(|(installed, _)| path == &format!("/{installed}"))
                .map(|(_, source)| *source).unwrap_or("missing");
            format!("{{\"package_path\":\"{}\",\"source_path\":\"{}\",\"source_sha256\":\"{}\"}}", escape(path), source, digest)
        }).collect::<Vec<_>>().join(",");
        format!(
            "{{\"binary_inputs\":{{\"/usr/bin/hfs\":{{\"build_output_sha256\":\"{}\",\"dependency_lock_sha256\":\"{}\",\"source_tree_sha256\":\"{}\"}},\"/usr/bin/hfsd\":{{\"build_output_sha256\":\"{}\",\"dependency_lock_sha256\":\"{}\",\"source_tree_sha256\":\"{}\"}}}},\"dependency_lock_sha256\":\"{}\",\"direct_source_mappings\":[{}],\"generated_package_metadata\":{{\"DEBIAN/control\":{{\"generator\":\"cpack\",\"recipe_path\":\"packaging/CMakeLists.txt\",\"recipe_sha256\":\"{}\",\"sha256\":\"{}\"}},\"DEBIAN/md5sums\":{{\"generator\":\"dpkg-deb\",\"recipe_path\":\"packaging/CMakeLists.txt\",\"recipe_sha256\":\"{}\",\"sha256\":\"{}\"}}}},\"package_sha256\":\"{}\",\"schema_version\":1,\"source_tree_sha256\":\"{}\"}}\n",
            self.hfs_sha256, self.dependency_lock_sha256, self.source_tree_sha256,
            self.hfsd_sha256, self.dependency_lock_sha256, self.source_tree_sha256,
            self.dependency_lock_sha256, mappings,
            self.packaging_recipe_sha256, self.control_sha256,
            self.packaging_recipe_sha256, self.md5sums_sha256,
            self.package_sha256, self.source_tree_sha256,
        )
    }
}

pub fn verify(
    source: &Path,
    package: &Path,
    hfs_binary: &Path,
    hfsd_binary: &Path,
    scratch: &Path,
) -> Result<Report, String> {
    require_directory(source, "source root")?;
    require_file(package, "DEB")?;
    require_file(hfs_binary, "hfs build output")?;
    require_file(hfsd_binary, "hfsd build output")?;
    if scratch.exists() {
        return Err(format!("scratch path already exists: {}", scratch.display()));
    }
    for path in [
        "src/cli/main.cc",
        "src/daemon/core/main.cc",
        "tools/build/dependencies.v1.json",
        "packaging/CMakeLists.txt",
        "packaging/debian/harnessfs.service",
        "packaging/community-package-inventory.v1.json",
        "packaging/sbom.spdx.json",
    ] {
        require_file(&source.join(path), &format!("required public source '{path}'"))?;
    }

    let payload_root = scratch.join("payload");
    let control_root = scratch.join("control");
    fs::create_dir_all(&payload_root)
        .map_err(|error| format!("cannot create extraction root: {error}"))?;
    run_dpkg(&["--extract", os(package)?, os(&payload_root)?])?;
    run_dpkg(&["--control", os(package)?, os(&control_root)?])?;

    let actual = regular_files(&payload_root)?;
    let expected = PAYLOAD.iter().map(|(path, _)| path.to_string()).collect::<BTreeSet<_>>();
    if actual != expected {
        return Err(format!("package payload substitution: expected {expected:?}, got {actual:?}"));
    }

    compare(&payload_root.join("usr/bin/hfs"), hfs_binary, "packaged hfs")?;
    compare(&payload_root.join("usr/bin/hfsd"), hfsd_binary, "packaged hfsd")?;
    for (installed, source_path) in PAYLOAD.iter().skip(2) {
        compare(&payload_root.join(installed), &source.join(source_path), installed)?;
    }
    for binary in [payload_root.join("usr/bin/hfs"), payload_root.join("usr/bin/hfsd")] {
        let mode = fs::metadata(&binary).map_err(|error| format!("cannot inspect {}: {error}", binary.display()))?.mode();
        if mode & 0o111 == 0 {
            return Err(format!("packaged product is not executable: {}", binary.display()));
        }
        let data = fs::read(&binary).map_err(|error| format!("cannot read {}: {error}", binary.display()))?;
        if !data.starts_with(b"\x7fELF") {
            return Err(format!("packaged product is not ELF: {}", binary.display()));
        }
    }
    verify_control(&control_root, &payload_root, &expected)?;

    let direct_source_sha256 = PAYLOAD.iter().skip(2).map(|(installed, source_path)| {
        Ok((format!("/{installed}"), hash::file(&source.join(source_path))?))
    }).collect::<Result<Vec<_>, String>>()?;
    Ok(Report {
        package_sha256: hash::file(package)?,
        source_tree_sha256: hash::tree(source)?,
        dependency_lock_sha256: hash::file(&source.join("tools/build/dependencies.v1.json"))?,
        hfs_sha256: hash::file(hfs_binary)?,
        hfsd_sha256: hash::file(hfsd_binary)?,
        control_sha256: hash::file(&control_root.join("control"))?,
        md5sums_sha256: hash::file(&control_root.join("md5sums"))?,
        packaging_recipe_sha256: hash::file(&source.join("packaging/CMakeLists.txt"))?,
        direct_source_sha256,
    })
}

fn verify_control(root: &Path, payload_root: &Path, payload: &BTreeSet<String>) -> Result<(), String> {
    let files = regular_files(root)?;
    let expected = ["control".to_string(), "md5sums".to_string()].into_iter().collect();
    if files != expected {
        return Err(format!("unexpected DEB control files: {files:?}"));
    }
    let control = fs::read_to_string(root.join("control"))
        .map_err(|error| format!("cannot read DEB control: {error}"))?;
    for required in [
        "Package: harnessfs\n",
        "Version: 0.1.0\n",
        "Architecture: amd64\n",
        "Description: ",
    ] {
        if !control.contains(required) {
            return Err(format!("DEB control omits '{required}'"));
        }
    }
    let sums = fs::read_to_string(root.join("md5sums"))
        .map_err(|error| format!("cannot read DEB md5sums: {error}"))?;
    let mut paths = BTreeSet::new();
    for line in sums.lines() {
        let (digest, path) = line.split_once("  ").ok_or_else(|| "malformed DEB md5sums".to_string())?;
        if digest.len() != 32 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("malformed DEB payload checksum".into());
        }
        if !paths.insert(path.to_string()) {
            return Err(format!("duplicate DEB checksum path: {path}"));
        }
    }
    if &paths != payload {
        return Err(format!("DEB checksum inventory differs from payload: {paths:?}"));
    }
    let output = Command::new("/usr/bin/md5sum")
        .args(["--check", "--strict"])
        .arg(root.join("md5sums"))
        .current_dir(payload_root)
        .env_clear().env("LC_ALL", "C").env("PATH", "/usr/bin:/bin")
        .output().map_err(|error| format!("cannot execute md5sum: {error}"))?;
    if !output.status.success() {
        return Err(format!("DEB payload checksum mismatch: {}", String::from_utf8_lossy(&output.stderr)));
    }
    Ok(())
}

fn regular_files(root: &Path) -> Result<BTreeSet<String>, String> {
    fn visit(root: &Path, directory: &Path, output: &mut BTreeSet<String>) -> Result<(), String> {
        for entry in fs::read_dir(directory)
            .map_err(|error| format!("cannot enumerate {}: {error}", directory.display()))?
        {
            let entry = entry.map_err(|error| format!("cannot read directory entry: {error}"))?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)
                .map_err(|error| format!("cannot inspect {}: {error}", path.display()))?;
            if metadata.file_type().is_symlink() {
                return Err(format!("symlink in DEB: {}", path.display()));
            }
            if metadata.is_dir() {
                visit(root, &path, output)?;
            } else if metadata.is_file() {
                if metadata.nlink() != 1 {
                    return Err(format!("hard-linked file in DEB: {}", path.display()));
                }
                let relative = path.strip_prefix(root).unwrap().components().map(|part| {
                    part.as_os_str().to_str().ok_or_else(|| "non-UTF-8 package path".to_string())
                }).collect::<Result<Vec<_>, _>>()?.join("/");
                if !output.insert(relative.clone()) {
                    return Err(format!("duplicate package path: {relative}"));
                }
            } else {
                return Err(format!("special file in DEB: {}", path.display()));
            }
        }
        Ok(())
    }
    let mut output = BTreeSet::new();
    visit(root, root, &mut output)?;
    Ok(output)
}

fn run_dpkg(arguments: &[&str]) -> Result<(), String> {
    let output = Command::new("/usr/bin/dpkg-deb")
        .args(arguments)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin:/bin")
        .env("TZ", "UTC")
        .output()
        .map_err(|error| format!("cannot execute dpkg-deb: {error}"))?;
    if !output.status.success() {
        return Err(format!("dpkg-deb failed: {}", String::from_utf8_lossy(&output.stderr)));
    }
    Ok(())
}

fn os(path: &Path) -> Result<&str, String> {
    path.to_str().ok_or_else(|| format!("non-UTF-8 path: {}", path.display()))
}

fn compare(left: &Path, right: &Path, label: &str) -> Result<(), String> {
    let a = fs::read(left).map_err(|error| format!("cannot read {}: {error}", left.display()))?;
    let b = fs::read(right).map_err(|error| format!("cannot read {}: {error}", right.display()))?;
    if a != b {
        return Err(format!("{label} does not correspond to its proven input"));
    }
    Ok(())
}

fn require_file(path: &Path, label: &str) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("missing {label} at {}: {error}", path.display()))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.nlink() != 1 {
        return Err(format!("{label} is not a regular non-symlink file: {}", path.display()));
    }
    Ok(())
}

fn require_directory(path: &Path, label: &str) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("missing {label} at {}: {error}", path.display()))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(format!("{label} is not a real directory: {}", path.display()));
    }
    Ok(())
}

fn escape(input: &str) -> String {
    input.replace('\\', "\\\\").replace('"', "\\\"")
}

pub fn atomic_write(path: &Path, contents: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or_else(|| "output has no parent".to_string())?;
    fs::create_dir_all(parent).map_err(|error| format!("cannot create output directory: {error}"))?;
    let temporary = PathBuf::from(format!("{}.candidate", path.display()));
    if fs::symlink_metadata(path).is_ok() {
        return Err(format!("output already exists: {}", path.display()));
    }
    use std::fs::OpenOptions;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|error| format!("cannot create {}: {error}", temporary.display()))?;
    std::io::Write::write_all(&mut file, contents)
        .map_err(|error| format!("cannot write {}: {error}", temporary.display()))?;
    file.sync_all()
        .map_err(|error| format!("cannot fsync {}: {error}", temporary.display()))?;
    drop(file);
    fs::rename(&temporary, path)
        .map_err(|error| format!("cannot commit {}: {error}", path.display()))?;
    if let Ok(directory) = OpenOptions::new().read(true).open(parent) {
        let _ = directory.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn temporary(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("hfs-correspondence-{label}-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)))
    }

    fn write(path: &Path, data: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }

    fn fixture() -> (PathBuf, PathBuf, PathBuf, PathBuf) {
        let root = temporary("fixture");
        let source = root.join("source");
        let package_root = root.join("package");
        let hfs = root.join("hfs");
        let hfsd = root.join("hfsd");
        write(&source.join("src/cli/main.cc"), b"int main(){}\n");
        write(&source.join("src/daemon/core/main.cc"), b"int main(){}\n");
        write(&source.join("tools/build/dependencies.v1.json"), b"{\"schema_version\":1}\n");
        write(&source.join("packaging/CMakeLists.txt"), b"# public packaging\n");
        for (path, contents) in [
            ("packaging/debian/harnessfs.service", b"[Service]\n".as_slice()),
            ("packaging/community-package-inventory.v1.json", b"{}\n".as_slice()),
            ("packaging/sbom.spdx.json", b"{}\n".as_slice()),
        ] { write(&source.join(path), contents); }
        write(&hfs, b"\x7fELFhfs");
        write(&hfsd, b"\x7fELFhfsd");
        for (path, from) in [
            ("usr/bin/hfs", hfs.clone()),
            ("usr/bin/hfsd", hfsd.clone()),
            ("lib/systemd/system/harnessfs.service", source.join("packaging/debian/harnessfs.service")),
            ("usr/share/doc/harnessfs/community-package-inventory.v1.json", source.join("packaging/community-package-inventory.v1.json")),
            ("usr/share/doc/harnessfs/sbom.spdx.json", source.join("packaging/sbom.spdx.json")),
        ] { write(&package_root.join(path), &fs::read(from).unwrap()); }
        for binary in [package_root.join("usr/bin/hfs"), package_root.join("usr/bin/hfsd")] {
            fs::set_permissions(binary, fs::Permissions::from_mode(0o755)).unwrap();
        }
        write(&package_root.join("DEBIAN/control"), b"Package: harnessfs\nVersion: 0.1.0\nArchitecture: amd64\nMaintainer: test <test@example.invalid>\nDescription: fixture\n");
        refresh_sums(&package_root);
        let deb = root.join("harnessfs.deb");
        let output = Command::new("/usr/bin/dpkg-deb").args(["--build", "--root-owner-group"])
            .arg(&package_root).arg(&deb).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        (source, deb, hfs, hfsd)
    }

    #[test]
    fn correspondence_and_required_perturbations() {
        let (source, deb, hfs, hfsd) = fixture();
        let root = source.parent().unwrap();
        let report = verify(&source, &deb, &hfs, &hfsd, &root.join("extract-ok")).unwrap();
        assert_eq!(report.direct_source_sha256.len(), 3);

        fs::remove_file(source.join("packaging/debian/harnessfs.service")).unwrap();
        let missing = verify(&source, &deb, &hfs, &hfsd, &root.join("extract-missing"));
        assert!(missing.unwrap_err().contains("required public source"));
        write(&source.join("packaging/debian/harnessfs.service"), b"[Service]\n");

        let substitute = root.join("substitute");
        fs::create_dir_all(&substitute).unwrap();
        run_dpkg(&["--extract", os(&deb).unwrap(), os(&substitute).unwrap()]).unwrap();
        write(&substitute.join("usr/bin/hfs"), b"\x7fELFsubstitution");
        write(&substitute.join("DEBIAN/control"), b"Package: harnessfs\nVersion: 0.1.0\nArchitecture: amd64\nMaintainer: test <test@example.invalid>\nDescription: fixture\n");
        refresh_sums(&substitute);
        let bad_deb = root.join("substitution.deb");
        let output = Command::new("/usr/bin/dpkg-deb").args(["--build", "--root-owner-group"])
            .arg(&substitute).arg(&bad_deb).output().unwrap();
        assert!(output.status.success());
        let error = verify(&source, &bad_deb, &hfs, &hfsd, &root.join("extract-bad")).unwrap_err();
        assert!(error.contains("does not correspond"), "{error}");
        fs::remove_dir_all(root).unwrap();
    }

    fn refresh_sums(root: &Path) {
        let mut contents = String::new();
        for (path, _) in PAYLOAD {
            let output = Command::new("/usr/bin/md5sum").arg(root.join(path)).output().unwrap();
            assert!(output.status.success());
            let text = String::from_utf8(output.stdout).unwrap();
            contents.push_str(text.split_whitespace().next().unwrap());
            contents.push_str("  ");
            contents.push_str(path);
            contents.push('\n');
        }
        write(&root.join("DEBIAN/md5sums"), contents.as_bytes());
    }
}
