use hfs_community_correspondence::{atomic_write, hash, verify as verify_correspondence, Report};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output};

#[derive(Clone, Debug)]
pub struct Options {
    pub source: PathBuf,
    pub source_tag: String,
    pub source_sha256: String,
    pub dependency_lock_sha256: String,
    pub work_root: PathBuf,
    pub output_manifest: PathBuf,
    pub output_signature: PathBuf,
    pub output_public_key: PathBuf,
    pub signing_key: PathBuf,
}

#[derive(Debug)]
struct Build {
    id: &'static str,
    source: PathBuf,
    build: PathBuf,
    package: PathBuf,
    hfs: PathBuf,
    hfsd: PathBuf,
    normalizer: PathBuf,
    deb: PathBuf,
    correspondence: Report,
    normalized_hfs: String,
    normalized_hfsd: String,
}

pub fn source_digest(source: &Path) -> Result<String, String> {
    audit_source(source)?;
    hash::tree(source)
}

pub fn run(options: &Options) -> Result<String, String> {
    validate_options(options)?;
    audit_source(&options.source)?;
    verify_git_tag(&options.source, &options.source_tag)?;
    let actual_source = hash::tree(&options.source)?;
    require_digest("public source", &options.source_sha256, &actual_source)?;
    let dependency_lock = options.source.join("tools/build/dependencies.v1.json");
    validate_dependency_closure(&options.source, &dependency_lock)?;
    let actual_lock = hash::file(&dependency_lock)?;
    require_digest("dependency lock", &options.dependency_lock_sha256, &actual_lock)?;

    fs::create_dir(&options.work_root)
        .map_err(|error| format!("cannot create fresh work root {}: {error}", options.work_root.display()))?;
    let mut first = prepare_build("clean-a", &options.work_root, &options.source)?;
    let mut second = prepare_build("clean-b", &options.work_root, &options.source)?;
    execute_build(&mut first)?;
    execute_build(&mut second)?;
    finish_build(&mut first)?;
    finish_build(&mut second)?;
    compare_builds(&first, &second)?;

    let report_json = first.correspondence.json();
    let report_digest = hash::bytes(report_json.as_bytes());
    atomic_write(&options.work_root.join("correspondence.clean-a.json"), report_json.as_bytes())?;
    atomic_write(&options.work_root.join("correspondence.clean-b.json"), second.correspondence.json().as_bytes())?;
    let manifest = manifest(options, &first, &second, &actual_lock, &report_digest)?;
    sign_manifest(options, manifest.as_bytes())?;
    Ok(manifest)
}

pub fn verify_signature(manifest: &Path, signature: &Path, public_key: &Path) -> Result<(), String> {
    for (path, label) in [(manifest, "manifest"), (signature, "signature"), (public_key, "public key")] {
        require_regular(path, label)?;
    }
    checked(
        clean_command("/usr/bin/openssl", Path::new("/tmp"), Path::new("/tmp"))
            .args(["dgst", "-sha256", "-verify"])
            .arg(public_key)
            .args(["-signature"])
            .arg(signature)
            .arg(manifest),
        "manifest signature verification",
    )?;
    Ok(())
}

fn validate_options(options: &Options) -> Result<(), String> {
    if !options.source.is_absolute() {
        return Err("public source root must be absolute".into());
    }
    require_directory(&options.source, "public source root")?;
    if !options.signing_key.is_absolute() {
        return Err("signing key must be absolute".into());
    }
    require_regular(&options.signing_key, "signing key")?;
    if !options.work_root.is_absolute() {
        return Err("work root must be absolute".into());
    }
    if options.work_root.starts_with(&options.source)
        || options.source.starts_with(&options.work_root)
        || options.signing_key.starts_with(&options.source)
        || options.signing_key.starts_with(&options.work_root)
    {
        return Err("source, clean build root, and signing key must be disjoint".into());
    }
    if options.work_root.exists() {
        return Err(format!("work root must not exist: {}", options.work_root.display()));
    }
    for (path, label) in [
        (&options.output_manifest, "manifest output"),
        (&options.output_signature, "signature output"),
        (&options.output_public_key, "public-key output"),
    ] {
        if !path.is_absolute() || path.exists() {
            return Err(format!("{label} must be an absent absolute path: {}", path.display()));
        }
        if path.starts_with(&options.source) || path.starts_with(&options.work_root) {
            return Err(format!("{label} must be outside source and build roots"));
        }
    }
    let outputs = [&options.output_manifest, &options.output_signature, &options.output_public_key]
        .into_iter().collect::<BTreeSet<_>>();
    if outputs.len() != 3 {
        return Err("manifest, signature, and public-key outputs must be distinct".into());
    }
    if options.source_tag.is_empty()
        || options.source_tag.len() > 128
        || options.source_tag.starts_with('-')
        || options.source_tag.starts_with('/')
        || options.source_tag.contains("..")
        || !options.source_tag.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._+/-".contains(&byte))
    {
        return Err("source tag is not a bounded public ref".into());
    }
    for (label, digest) in [("source", &options.source_sha256), ("dependency", &options.dependency_lock_sha256)] {
        if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()) {
            return Err(format!("{label} digest must be lowercase SHA-256"));
        }
    }
    Ok(())
}

fn audit_source(root: &Path) -> Result<(), String> {
    require_directory(root, "public source root")?;
    fn visit(root: &Path, directory: &Path) -> Result<(), String> {
        let mut entries = fs::read_dir(directory)
            .map_err(|error| format!("cannot enumerate {}: {error}", directory.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("cannot read source entry: {error}"))?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            if directory == root && entry.file_name() == ".git" {
                continue;
            }
            let path = entry.path();
            let relative = path.strip_prefix(root).unwrap();
            let portable = relative_path(relative)?;
            let lower = portable.to_ascii_lowercase();
            let metadata = fs::symlink_metadata(&path)
                .map_err(|error| format!("cannot inspect source '{portable}': {error}"))?;
            if metadata.file_type().is_symlink() {
                return Err(format!("hidden input symlink in public source: {portable}"));
            }
            if metadata.nlink() != 1 && metadata.is_file() {
                return Err(format!("hidden hard-link input in public source: {portable}"));
            }
            if lower.split('/').any(|part| part == "enterprise")
                || lower == "docs/harnessfs_enterprise_blueprint.md"
            {
                return Err(format!("Enterprise source is forbidden: {portable}"));
            }
            let name = entry.file_name();
            let name = name.to_str().ok_or_else(|| format!("non-UTF-8 source path: {portable}"))?;
            if name.starts_with('.') && name != ".gitignore" {
                return Err(format!("hidden input is forbidden: {portable}"));
            }
            let credential_name = matches!(name.to_ascii_lowercase().as_str(),
                ".env" | ".netrc" | "credentials" | "credential" | "id_rsa" | "id_ed25519")
                || [".pem", ".key", ".p12", ".pfx"].iter().any(|suffix| lower.ends_with(suffix));
            if credential_name {
                return Err(format!("credential-shaped source path is forbidden: {portable}"));
            }
            if metadata.is_dir() {
                visit(root, &path)?;
            } else if metadata.is_file() {
                let data = fs::read(&path).map_err(|error| format!("cannot read source '{portable}': {error}"))?;
                if data.iter().any(|byte| *byte == 0) {
                    return Err(format!("unproven binary/proprietary blob in public source: {portable}"));
                }
                let markers = [
                    [b"-----BEGIN ".as_slice(), b"PRIVATE KEY-----".as_slice()].concat(),
                    [b"-----BEGIN RSA ".as_slice(), b"PRIVATE KEY-----".as_slice()].concat(),
                    vec![65, 75, 73, 65],
                ];
                for marker in markers {
                    if data.windows(marker.len()).any(|window| window == marker) {
                        return Err(format!("credential material in public source: {portable}"));
                    }
                }
            } else {
                return Err(format!("special hidden input in public source: {portable}"));
            }
        }
        Ok(())
    }
    visit(root, root)
}

fn validate_dependency_closure(root: &Path, lock: &Path) -> Result<(), String> {
    require_regular(lock, "dependency lock")?;
    let text = fs::read_to_string(lock).map_err(|error| format!("dependency lock is not UTF-8: {error}"))?;
    let compact: String = text.chars().filter(|character| !character.is_whitespace()).collect();
    for required in ["\"schema_version\":1", "\"network_during_profiles\":false", "\"cpp\":[]"] {
        if !compact.contains(required) {
            return Err(format!("dependency lock omits required policy {required}"));
        }
    }
    if !compact.starts_with('{') || !compact.ends_with('}') || compact.contains("git+ssh:") {
        return Err("dependency lock is malformed or names a private transport".into());
    }
    fn visit(directory: &Path) -> Result<(), String> {
        for entry in fs::read_dir(directory).map_err(|error| format!("cannot inspect dependency closure: {error}"))? {
            let path = entry.map_err(|error| format!("cannot inspect dependency entry: {error}"))?.path();
            let metadata = fs::symlink_metadata(&path).map_err(|error| format!("cannot inspect dependency path: {error}"))?;
            if metadata.is_dir() {
                if path.file_name().and_then(|name| name.to_str()) != Some(".git") { visit(&path)?; }
            } else if path.file_name().and_then(|name| name.to_str()) == Some("Cargo.toml") {
                let cargo_lock = path.parent().unwrap().join("Cargo.lock");
                require_regular(&cargo_lock, "item-local Cargo.lock")?;
                let content = fs::read_to_string(&cargo_lock)
                    .map_err(|error| format!("Cargo.lock is not UTF-8 at {}: {error}", cargo_lock.display()))?;
                if !content.contains("version = 3") && !content.contains("version = 4") {
                    return Err(format!("unsupported Cargo.lock at {}", cargo_lock.display()));
                }
                if content.contains("git+ssh:") || content.contains("token=") {
                    return Err(format!("private or credentialed Cargo source at {}", cargo_lock.display()));
                }
                for package in content.split("[[package]]").skip(1) {
                    if package.contains("source = ")
                        && (!package.contains("checksum = ")
                            || !(package.contains("source = \"registry+https://")
                                || package.contains("source = \"git+https://")))
                    {
                        return Err(format!("unpinned or non-public Cargo package at {}", cargo_lock.display()));
                    }
                }
            }
        }
        Ok(())
    }
    visit(root)
}

fn verify_git_tag(source: &Path, tag: &str) -> Result<(), String> {
    if !source.join(".git").exists() {
        return Ok(());
    }
    let tagged = git(source, &["rev-parse", "--verify", &format!("{tag}^{{commit}}")])?;
    let head = git(source, &["rev-parse", "--verify", "HEAD^{commit}"])?;
    if tagged.trim() != head.trim() {
        return Err(format!("source HEAD is not exact public tag {tag}"));
    }
    if !git(source, &["status", "--porcelain", "--untracked-files=all"])?.trim().is_empty() {
        return Err("public tagged source is not a clean checkout".into());
    }
    Ok(())
}

fn git(source: &Path, arguments: &[&str]) -> Result<String, String> {
    let output = checked(
        clean_command("/usr/bin/git", Path::new("/tmp"), Path::new("/tmp"))
            .arg("-C").arg(source).args(arguments),
        "public tag verification",
    )?;
    String::from_utf8(output.stdout).map_err(|_| "git produced non-UTF-8 output".into())
}

fn prepare_build(id: &'static str, work_root: &Path, source: &Path) -> Result<Build, String> {
    let root = work_root.join(id);
    let source_copy = root.join("source");
    copy_source(source, &source_copy)?;
    if hash::tree(source)? != hash::tree(&source_copy)? {
        return Err(format!("{id} source copy differs from the audited public source"));
    }
    make_read_only(&source_copy)?;
    let build = root.join("build");
    let package = root.join("package");
    fs::create_dir(&build).map_err(|error| format!("cannot create {id} build root: {error}"))?;
    fs::create_dir(&package).map_err(|error| format!("cannot create {id} package root: {error}"))?;
    Ok(Build {
        id,
        source: source_copy,
        build: build.clone(),
        package: package.clone(),
        hfs: build.join("hfs"),
        hfsd: build.join("hfsd"),
        normalizer: build.join("hfs-normalize"),
        deb: PathBuf::new(),
        correspondence: Report {
            package_sha256: String::new(), source_tree_sha256: String::new(), dependency_lock_sha256: String::new(),
            hfs_sha256: String::new(), hfsd_sha256: String::new(), direct_source_sha256: Vec::new(),
            control_sha256: String::new(), md5sums_sha256: String::new(), packaging_recipe_sha256: String::new(),
        },
        normalized_hfs: String::new(),
        normalized_hfsd: String::new(),
    })
}

fn execute_build(build: &mut Build) -> Result<(), String> {
    let root = build.build.parent().unwrap();
    let home = root.join("home");
    let tmp = root.join("tmp");
    fs::create_dir(&home).map_err(|error| format!("cannot create clean HOME: {error}"))?;
    fs::create_dir(&tmp).map_err(|error| format!("cannot create clean TMPDIR: {error}"))?;
    let prefix = build.source.display();
    checked(
        build_command("/usr/bin/cmake", &home, &tmp)
            .arg("-S").arg(build.source.join("tools/build"))
            .arg("-B").arg(&build.build)
            .args(["-DCMAKE_BUILD_TYPE=Release", "-DHFS_ENABLE_CPP=ON", "-DHFS_ENABLE_RUST=OFF", "-DHFS_BUILD_TESTING=OFF", "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"])
            .arg(format!("-DCMAKE_CXX_FLAGS=-ffile-prefix-map={prefix}=/usr/src/harnessfs -fdebug-prefix-map={prefix}=/usr/src/harnessfs -Wdate-time")),
        &format!("{} configure", build.id),
    )?;
    checked(
        build_command("/usr/bin/cmake", &home, &tmp)
            .arg("--build").arg(&build.build).args(["--target", "hfs_cpp_build"]),
        &format!("{} product build", build.id),
    )?;
    for (path, label) in [(&build.hfs, "hfs"), (&build.hfsd, "hfsd"), (&build.normalizer, "normalizer")] {
        require_regular(path, &format!("{} {label} output", build.id))?;
    }
    checked(
        build_command("/usr/bin/cmake", &home, &tmp)
            .arg("-S").arg(build.source.join("packaging"))
            .arg("-B").arg(&build.package)
            .arg(format!("-DHFS_CLI={}", build.hfs.display()))
            .arg(format!("-DHFS_DAEMON={}", build.hfsd.display()))
            .arg("-DHFS_PACKAGE_VERSION=0.1.0"),
        &format!("{} package configure", build.id),
    )?;
    checked(
        build_command("/usr/bin/cmake", &home, &tmp)
            .arg("--build").arg(&build.package).args(["--target", "package"]),
        &format!("{} package build", build.id),
    )?;
    let mut packages = fs::read_dir(&build.package)
        .map_err(|error| format!("cannot enumerate {} packages: {error}", build.id))?
        .filter_map(Result::ok).map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|value| value.to_str()) == Some("deb"))
        .collect::<Vec<_>>();
    packages.sort();
    if packages.len() != 1 {
        return Err(format!("{} produced {} DEBs, expected exactly one", build.id, packages.len()));
    }
    build.deb = packages.remove(0);
    Ok(())
}

fn finish_build(build: &mut Build) -> Result<(), String> {
    build.correspondence = verify_correspondence(
        &build.source, &build.deb, &build.hfs, &build.hfsd,
        &build.build.parent().unwrap().join("correspondence"),
    )?;
    let normalized = build.build.parent().unwrap().join("normalized");
    fs::create_dir(&normalized).map_err(|error| format!("cannot create normalization root: {error}"))?;
    let home = build.build.parent().unwrap().join("home");
    let tmp = build.build.parent().unwrap().join("tmp");
    let hfs = normalized.join("hfs");
    let hfsd = normalized.join("hfsd");
    checked(build_command(&build.normalizer, &home, &tmp).args(["normalize"]).arg(&build.hfs).arg(&hfs), "hfs normalization")?;
    checked(build_command(&build.normalizer, &home, &tmp).args(["normalize"]).arg(&build.hfsd).arg(&hfsd), "hfsd normalization")?;
    build.normalized_hfs = hash::file(&hfs)?;
    build.normalized_hfsd = hash::file(&hfsd)?;
    Ok(())
}

fn compare_builds(first: &Build, second: &Build) -> Result<(), String> {
    require_same("DEB", &first.correspondence.package_sha256, &second.correspondence.package_sha256)?;
    require_same("normalized hfs", &first.normalized_hfs, &second.normalized_hfs)?;
    require_same("normalized hfsd", &first.normalized_hfsd, &second.normalized_hfsd)?;
    require_same("normalizer", &hash::file(&first.normalizer)?, &hash::file(&second.normalizer)?)?;
    if first.correspondence != second.correspondence {
        return Err("independent package/source correspondence reports differ".into());
    }
    // Cross-normalize with the other clean environment so a substituted
    // normalizer cannot bless only its own outputs.
    for (normalizer, input, expected, label) in [
        (&first.normalizer, &second.hfs, &first.normalized_hfs, "cross hfs a"),
        (&second.normalizer, &first.hfs, &second.normalized_hfs, "cross hfs b"),
        (&first.normalizer, &second.hfsd, &first.normalized_hfsd, "cross hfsd a"),
        (&second.normalizer, &first.hfsd, &second.normalized_hfsd, "cross hfsd b"),
    ] {
        let output = first.build.parent().unwrap().join(format!("{label}.normalized"));
        checked(build_command(normalizer, &first.build.parent().unwrap().join("home"), &first.build.parent().unwrap().join("tmp"))
            .arg("normalize").arg(input).arg(&output), label)?;
        require_same(label, &hash::file(&output)?, expected)?;
    }
    Ok(())
}

fn manifest(options: &Options, first: &Build, second: &Build, dependency_lock: &str, report: &str) -> Result<String, String> {
    let tools = [
        ("c++", Path::new("/usr/bin/c++")),
        ("cmake", Path::new("/usr/bin/cmake")),
        ("cpack", Path::new("/usr/bin/cpack")),
        ("dpkg-deb", Path::new("/usr/bin/dpkg-deb")),
        ("hfs-normalize", first.normalizer.as_path()),
        ("make", Path::new("/usr/bin/make")),
        ("openssl", Path::new("/usr/bin/openssl")),
    ].into_iter().map(|(name, path)| Ok(format!("{{\"name\":\"{name}\",\"sha256\":\"{}\"}}", hash::file(path)?)))
        .collect::<Result<Vec<_>, String>>()?.join(",");
    let environment = |build: &Build| format!(
        "{{\"correspondence_sha256\":\"{}\",\"deb_sha256\":\"{}\",\"hfs_normalized_sha256\":\"{}\",\"hfs_raw_sha256\":\"{}\",\"hfsd_normalized_sha256\":\"{}\",\"hfsd_raw_sha256\":\"{}\",\"id\":\"{}\",\"source_tree_sha256\":\"{}\"}}",
        report, build.correspondence.package_sha256, build.normalized_hfs, build.correspondence.hfs_sha256,
        build.normalized_hfsd, build.correspondence.hfsd_sha256, build.id, build.correspondence.source_tree_sha256,
    );
    Ok(format!(
        "{{\"artifacts\":{{\"deb_sha256\":\"{}\",\"hfs_normalized_sha256\":\"{}\",\"hfsd_normalized_sha256\":\"{}\"}},\"build_environments\":[{},{}],\"build_policy\":{{\"credentials\":\"cleared\",\"environment\":{{\"CARGO_NET_OFFLINE\":\"true\",\"LC_ALL\":\"C\",\"SOURCE_DATE_EPOCH\":\"0\",\"TZ\":\"UTC\"}},\"network\":\"seccomp-deny-socket-v1\"}},\"dependency_lock_sha256\":\"{}\",\"schema_version\":1,\"signature\":{{\"algorithm\":\"openssl-dgst-sha256\",\"detached\":true}},\"source\":{{\"sha256\":\"{}\",\"tag\":\"{}\"}},\"toolchain\":[{}]}}\n",
        first.correspondence.package_sha256, first.normalized_hfs, first.normalized_hfsd,
        environment(first), environment(second), dependency_lock, options.source_sha256,
        json_escape(&options.source_tag), tools,
    ))
}

fn sign_manifest(options: &Options, manifest: &[u8]) -> Result<(), String> {
    let candidate = options.work_root.join("reproduction-manifest.candidate.json");
    let signature = options.work_root.join("reproduction-manifest.candidate.sig");
    let public_key = options.work_root.join("reproduction-manifest.candidate.pub");
    fs::write(&candidate, manifest).map_err(|error| format!("cannot write manifest candidate: {error}"))?;
    checked(clean_command("/usr/bin/openssl", &options.work_root, &options.work_root)
        .args(["pkey", "-in"]).arg(&options.signing_key).args(["-pubout", "-out"]).arg(&public_key), "public-key derivation")?;
    checked(clean_command("/usr/bin/openssl", &options.work_root, &options.work_root)
        .args(["dgst", "-sha256", "-sign"]).arg(&options.signing_key).args(["-out"]).arg(&signature).arg(&candidate), "manifest signing")?;
    verify_signature(&candidate, &signature, &public_key)?;
    for path in [&options.output_manifest, &options.output_signature, &options.output_public_key] {
        fs::create_dir_all(path.parent().unwrap()).map_err(|error| format!("cannot create output parent: {error}"))?;
    }
    atomic_write(&options.output_manifest, manifest)?;
    atomic_write(&options.output_signature, &fs::read(signature).map_err(|error| format!("cannot read signature: {error}"))?)?;
    atomic_write(&options.output_public_key, &fs::read(public_key).map_err(|error| format!("cannot read public key: {error}"))?)?;
    verify_signature(&options.output_manifest, &options.output_signature, &options.output_public_key)
}

fn copy_source(source: &Path, destination: &Path) -> Result<(), String> {
    fs::create_dir_all(destination).map_err(|error| format!("cannot create source copy: {error}"))?;
    for entry in fs::read_dir(source).map_err(|error| format!("cannot copy source: {error}"))? {
        let entry = entry.map_err(|error| format!("cannot read source entry: {error}"))?;
        if entry.file_name() == ".git" { continue; }
        let from = entry.path();
        let to = destination.join(entry.file_name());
        let metadata = fs::symlink_metadata(&from).map_err(|error| format!("cannot inspect source copy input: {error}"))?;
        if metadata.is_dir() {
            copy_source(&from, &to)?;
        } else if metadata.is_file() {
            fs::copy(&from, &to).map_err(|error| format!("cannot copy {}: {error}", from.display()))?;
            fs::set_permissions(&to, metadata.permissions()).map_err(|error| format!("cannot preserve source mode: {error}"))?;
        } else {
            return Err(format!("non-regular source input: {}", from.display()));
        }
    }
    Ok(())
}

fn make_read_only(path: &Path) -> Result<(), String> {
    let metadata = fs::metadata(path).map_err(|error| format!("cannot inspect copied source: {error}"))?;
    if metadata.is_dir() {
        for entry in fs::read_dir(path).map_err(|error| format!("cannot enumerate copied source: {error}"))? {
            make_read_only(&entry.map_err(|error| format!("cannot inspect copied entry: {error}"))?.path())?;
        }
        fs::set_permissions(path, fs::Permissions::from_mode(0o555))
            .map_err(|error| format!("cannot seal source directory: {error}"))?;
    } else {
        let executable = metadata.permissions().mode() & 0o111 != 0;
        fs::set_permissions(path, fs::Permissions::from_mode(if executable { 0o555 } else { 0o444 }))
            .map_err(|error| format!("cannot seal source file: {error}"))?;
    }
    Ok(())
}

fn build_command(program: impl AsRef<std::ffi::OsStr>, home: &Path, tmp: &Path) -> Command {
    let mut command = clean_command(program, home, tmp);
    deny_network(&mut command);
    command
}

fn clean_command(program: impl AsRef<std::ffi::OsStr>, home: &Path, tmp: &Path) -> Command {
    let mut command = Command::new(program);
    command.env_clear()
        .env("CARGO_NET_OFFLINE", "true")
        .env("HOME", home)
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin:/bin")
        .env("SOURCE_DATE_EPOCH", "0")
        .env("TMPDIR", tmp)
        .env("TZ", "UTC");
    command
}

fn deny_network(command: &mut Command) {
    unsafe {
        command.pre_exec(|| install_network_filter().map_err(std::io::Error::other));
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter { code: u16, jt: u8, jf: u8, k: u32 }
#[repr(C)]
struct SockFprog { len: u16, filter: *const SockFilter }

fn install_network_filter() -> Result<(), &'static str> {
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_RET_K: u16 = 0x06;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff0000;
    const SECCOMP_RET_ERRNO: u32 = 0x00050000;
    #[cfg(target_arch = "x86_64")]
    const NETWORK: [u32; 5] = [41, 42, 43, 53, 288];
    #[cfg(target_arch = "aarch64")]
    const NETWORK: [u32; 5] = [198, 203, 202, 199, 242];
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    compile_error!("reproduction network filter requires a reviewed syscall table");
    let mut filter = Vec::with_capacity(2 + NETWORK.len() * 2);
    filter.push(SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 0 });
    for syscall in NETWORK {
        filter.push(SockFilter { code: BPF_JMP_JEQ_K, jt: 0, jf: 1, k: syscall });
        filter.push(SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO | 13 });
    }
    filter.push(SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW });
    let program = SockFprog { len: filter.len() as u16, filter: filter.as_ptr() };
    unsafe {
        extern "C" { fn prctl(option: i32, ...) -> i32; }
        if prctl(38, 1, 0, 0, 0) != 0 { return Err("PR_SET_NO_NEW_PRIVS failed"); }
        if prctl(22, 2, &program) != 0 { return Err("PR_SET_SECCOMP failed"); }
    }
    Ok(())
}

fn checked(command: &mut Command, label: &str) -> Result<Output, String> {
    let output = command.output().map_err(|error| format!("cannot run {label}: {error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(format!("{label} failed with {}: {}{}", output.status, tail(&stdout), tail(&stderr)));
    }
    Ok(output)
}

fn tail(value: &str) -> &str {
    let start = value.char_indices().rev().nth(4000).map(|(index, _)| index).unwrap_or(0);
    &value[start..]
}

fn require_same(label: &str, first: &str, second: &str) -> Result<(), String> {
    if first != second { Err(format!("nondeterminism detected: {label} differs ({first} != {second})")) } else { Ok(()) }
}

fn require_digest(label: &str, expected: &str, actual: &str) -> Result<(), String> {
    if expected != actual { Err(format!("{label} digest mismatch: expected {expected}, got {actual}")) } else { Ok(()) }
}

fn require_regular(path: &Path, label: &str) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path).map_err(|error| format!("missing {label} {}: {error}", path.display()))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.nlink() != 1 {
        return Err(format!("{label} must be one regular independent file: {}", path.display()));
    }
    Ok(())
}

fn require_directory(path: &Path, label: &str) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path).map_err(|error| format!("missing {label} {}: {error}", path.display()))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(format!("{label} must be a real directory: {}", path.display()));
    }
    Ok(())
}

fn relative_path(path: &Path) -> Result<String, String> {
    let mut output = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(value) => output.push(value.to_str().ok_or_else(|| "non-UTF-8 source path".to_string())?),
            _ => return Err("source path is not normalized and relative".into()),
        }
    }
    Ok(output.join("/"))
}

fn json_escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn temporary(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("hfs-reproduce-{label}-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)))
    }

    fn write(path: &Path, data: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }

    fn fixture(root: &Path) -> PathBuf {
        let source = root.join("source");
        write(&source.join("src/cli/main.cc"), "int main(){return 0;}\n");
        write(&source.join("src/daemon/core/main.cc"), "int main(){return 0;}\n");
        write(&source.join("tools/release/reproduce/normalizer.cc"), r#"
#include <fstream>
#include <iterator>
#include <string>
int main(int n,char**v){if(n!=4||std::string(v[1])!="normalize")return 2;std::ifstream i(v[2],std::ios::binary);std::ofstream o(v[3],std::ios::binary);o<<i.rdbuf();return i&&o?0:2;}
"#);
        write(&source.join("tools/build/CMakeLists.txt"), r#"
cmake_minimum_required(VERSION 3.20)
project(Fixture LANGUAGES CXX)
get_filename_component(ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
add_executable(hfs "${ROOT}/src/cli/main.cc")
add_executable(hfsd "${ROOT}/src/daemon/core/main.cc")
add_executable(normalize "${ROOT}/tools/release/reproduce/normalizer.cc")
set_target_properties(normalize PROPERTIES OUTPUT_NAME hfs-normalize)
add_custom_target(hfs_cpp_build DEPENDS hfs hfsd normalize)
"#);
        write(&source.join("tools/build/dependencies.v1.json"), "{\"schema_version\":1,\"policy\":{\"network_during_profiles\":false},\"cpp\":[]}\n");
        write(&source.join("packaging/CMakeLists.txt"), r#"
cmake_minimum_required(VERSION 3.20)
project(FixturePackage VERSION 0.1.0 LANGUAGES NONE)
set(CMAKE_INSTALL_PREFIX "/" CACHE PATH "" FORCE)
install(PROGRAMS "${HFS_CLI}" "${HFS_DAEMON}" DESTINATION usr/bin)
install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/debian/harnessfs.service" DESTINATION lib/systemd/system)
install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/community-package-inventory.v1.json" "${CMAKE_CURRENT_SOURCE_DIR}/sbom.spdx.json" DESTINATION usr/share/doc/harnessfs)
set(CPACK_GENERATOR DEB)
set(CPACK_PACKAGE_NAME harnessfs)
set(CPACK_PACKAGE_CONTACT "fixture@example.invalid")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "fixture")
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
set(CPACK_SET_DESTDIR TRUE)
set(CPACK_PACKAGING_INSTALL_PREFIX "/")
include(CPack)
"#);
        write(&source.join("packaging/debian/harnessfs.service"), "[Service]\nExecStart=/usr/bin/hfsd\n");
        write(&source.join("packaging/community-package-inventory.v1.json"), "{\"schema_version\":1}\n");
        write(&source.join("packaging/sbom.spdx.json"), "{\"spdxVersion\":\"SPDX-2.3\"}\n");
        source
    }

    fn make_writable_for_cleanup(path: &Path) {
        if let Ok(metadata) = fs::metadata(path) {
            let mut permissions = metadata.permissions();
            permissions.set_mode(if metadata.is_dir() { 0o755 } else { 0o644 });
            fs::set_permissions(path, permissions).unwrap();
            if metadata.is_dir() {
                for entry in fs::read_dir(path).unwrap() {
                    make_writable_for_cleanup(&entry.unwrap().path());
                }
            }
        }
    }

    #[test]
    fn clean_reproduction_is_signed_and_perturbations_fail() {
        let root = temporary("integration");
        fs::create_dir(&root).unwrap();
        let source = fixture(&root);
        let source_sha256 = source_digest(&source).unwrap();
        let dependency_lock_sha256 = hash::file(&source.join("tools/build/dependencies.v1.json")).unwrap();
        let key = root.join("release.key");
        let output = Command::new("/usr/bin/openssl").args(["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out"])
            .arg(&key).output().unwrap();
        assert!(output.status.success());
        let options = Options {
            source: source.clone(), source_tag: "v0.1.0".into(), source_sha256,
            dependency_lock_sha256, work_root: root.join("work"),
            output_manifest: root.join("out/manifest.json"), output_signature: root.join("out/manifest.sig"),
            output_public_key: root.join("out/manifest.pub"), signing_key: key,
        };
        let manifest = run(&options).unwrap();
        assert!(manifest.contains("\"network\":\"seccomp-deny-socket-v1\""));
        assert!(!manifest.contains(root.to_str().unwrap()));
        verify_signature(&options.output_manifest, &options.output_signature, &options.output_public_key).unwrap();

        write(&source.join(".secret"), "hidden\n");
        let hidden = source_digest(&source).unwrap_err();
        assert!(hidden.contains("hidden input"), "{hidden}");
        assert!(require_same("fixture", "a", "b").unwrap_err().contains("nondeterminism"));
        make_writable_for_cleanup(&root);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn build_children_cannot_open_network_sockets() {
        let root = temporary("network");
        fs::create_dir_all(&root).unwrap();
        let output = build_command("/usr/bin/python3", &root, &root)
            .args(["-c", "import socket; socket.socket()"])
            .output().unwrap();
        assert!(!output.status.success(), "network syscall unexpectedly succeeded");
        fs::remove_dir_all(root).unwrap();
    }
}
