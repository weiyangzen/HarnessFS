use hfs_community_correspondence::{atomic_write, crypto, hash, verify as verify_correspondence, Report};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output};

pub const BPF_LD_W_ABS: u16 = 0x20;
pub const BPF_LD_W_LEN: u16 = 0x80;
pub const BPF_LD_IMM: u16 = 0x00;
pub const BPF_JMP_JA: u16 = 0x05;
pub const BPF_JMP_JEQ_K: u16 = 0x15;
pub const BPF_JMP_JGT_K: u16 = 0x25;
pub const BPF_JMP_JGE_K: u16 = 0x35;
pub const BPF_JMP_JSET_K: u16 = 0x45;
pub const BPF_RET_K: u16 = 0x06;
pub const BPF_RET_A: u16 = 0x16;

pub const SECCOMP_DATA_NR_OFFSET: u32 = 0;
pub const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;
pub const AUDIT_ARCH_I386: u32 = 0x4000_0003;
pub const AUDIT_ARCH_ARM: u32 = 0x4000_0028;
pub const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
pub const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_ERRNO_EPERM: u32 = 1;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
pub const MAX_SECCOMP_INSNS: usize = 64;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SockFilter { pub code: u16, pub jt: u8, pub jf: u8, pub k: u32 }

#[repr(C)]
pub struct SockFprog { pub len: u16, pub filter: *const SockFilter }

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SeccompData { pub nr: i32, pub arch: u32, pub instruction_pointer: u64, pub args: [u64; 6] }

impl SeccompData {
    pub const fn new(arch: u32, nr: u32) -> Self { Self { nr: nr as i32, arch, instruction_pointer: 0, args: [0; 6] } }

    fn read_u32_at(&self, byte_offset: u32) -> Result<u32, String> {
        if byte_offset % 4 != 0 || byte_offset > 60 {
            return Err(format!("invalid seccomp_data word offset {byte_offset}"));
        }
        Ok(match byte_offset {
            0 => self.nr as u32,
            4 => self.arch,
            8 => (self.instruction_pointer & 0xffff_ffff) as u32,
            12 => (self.instruction_pointer >> 32) as u32,
            off => {
                let (idx, hi) = (((off - 16) / 8) as usize, ((off - 16) % 8) == 4);
                if hi { (self.args[idx] >> 32) as u32 } else { (self.args[idx] & 0xffff_ffff) as u32 }
            }
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SeccompArch { X86_64, Aarch64 }

impl SeccompArch {
    pub const fn host() -> Self {
        #[cfg(target_arch = "x86_64")] { Self::X86_64 }
        #[cfg(target_arch = "aarch64")] { Self::Aarch64 }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        { compile_error!("reproduction seccomp policy requires x86_64 or aarch64"); }
    }

    pub const fn audit_arch(self) -> u32 {
        match self { Self::X86_64 => AUDIT_ARCH_X86_64, Self::Aarch64 => AUDIT_ARCH_AARCH64 }
    }

    pub const fn denied_syscalls(self) -> &'static [(&'static str, u32)] {
        match self {
            Self::X86_64 => &[
                ("socket", 41), ("connect", 42), ("accept", 43), ("sendto", 44), ("recvfrom", 45),
                ("sendmsg", 46), ("recvmsg", 47), ("bind", 49), ("listen", 50), ("socketpair", 53),
                ("ptrace", 101), ("mount", 165), ("accept4", 288), ("recvmmsg", 299),
                ("sendmmsg", 307), ("bpf", 321), ("io_uring_setup", 425),
                ("io_uring_enter", 426), ("io_uring_register", 427),
            ],
            Self::Aarch64 => &[
                ("mount", 40), ("ptrace", 117), ("socket", 198), ("socketpair", 199),
                ("bind", 200), ("listen", 201), ("accept", 202), ("connect", 203),
                ("sendto", 206), ("recvfrom", 207), ("sendmsg", 211), ("recvmsg", 212),
                ("accept4", 242), ("recvmmsg", 243), ("sendmmsg", 269), ("bpf", 280),
                ("io_uring_setup", 425), ("io_uring_enter", 426), ("io_uring_register", 427),
            ],
        }
    }

    pub const fn essential_allowed_syscalls(self) -> &'static [(&'static str, u32)] {
        match self {
            Self::X86_64 => &[
                ("read", 0), ("write", 1), ("close", 3), ("fstat", 5), ("mmap", 9), ("mprotect", 10),
                ("munmap", 11), ("brk", 12), ("rt_sigaction", 13), ("rt_sigprocmask", 14),
                ("dup2", 33), ("clone", 56), ("fork", 57), ("vfork", 58), ("execve", 59), ("exit", 60),
                ("wait4", 61), ("fcntl", 72), ("getcwd", 79), ("chdir", 80), ("futex", 202),
                ("exit_group", 231), ("openat", 257), ("mkdirat", 258), ("newfstatat", 262),
                ("unlinkat", 263), ("pipe2", 293), ("renameat2", 316), ("getrandom", 318), ("clone3", 435),
            ],
            Self::Aarch64 => &[
                ("getcwd", 17), ("dup3", 24), ("fcntl", 25), ("mkdirat", 34), ("unlinkat", 35),
                ("chdir", 49), ("openat", 56), ("close", 57), ("pipe2", 59), ("read", 63), ("write", 64),
                ("newfstatat", 79), ("fstat", 80), ("exit", 93), ("exit_group", 94), ("futex", 98),
                ("rt_sigaction", 134), ("rt_sigprocmask", 135), ("brk", 214), ("munmap", 215),
                ("clone", 220), ("execve", 221), ("mmap", 222), ("mprotect", 226), ("wait4", 260),
                ("renameat2", 276), ("getrandom", 278), ("clone3", 435),
            ],
        }
    }
}

pub fn validate_seccomp_policy(arch: SeccompArch) -> Result<(), String> {
    let (denied, allowed) = (arch.denied_syscalls(), arch.essential_allowed_syscalls());
    if denied.is_empty() || allowed.is_empty() { return Err("seccomp policy allowlist/denylist must not be empty".into()); }
    let mut prev: Option<u32> = None;
    for (name, nr) in denied {
        if *nr >= X32_SYSCALL_BIT { return Err(format!("denied syscall '{name}' ({nr}) overlaps X32_SYSCALL_BIT")); }
        if prev.is_some_and(|p| *nr <= p) { return Err(format!("denied syscalls must be strictly sorted/unique at '{name}'")); }
        prev = Some(*nr);
        for (allow_name, allow_nr) in allowed {
            if allow_nr == nr { return Err(format!("seccomp allowlist/denylist conflict between '{allow_name}' and '{name}' ({nr})")); }
        }
    }
    for (allow_name, allow_nr) in allowed {
        if *allow_nr >= X32_SYSCALL_BIT { return Err(format!("essential allowed syscall '{allow_name}' ({allow_nr}) exceeds native range")); }
    }
    Ok(())
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PrebuiltSeccompFilter { insns: [SockFilter; MAX_SECCOMP_INSNS], len: u16, arch: SeccompArch }

impl PrebuiltSeccompFilter {
    pub fn for_host() -> Result<Self, String> { Self::build(SeccompArch::host()) }

    pub fn build(arch: SeccompArch) -> Result<Self, String> {
        validate_seccomp_policy(arch)?;
        let (mut insns, mut idx) = ([SockFilter::default(); MAX_SECCOMP_INSNS], 0usize);
        let mut push = |code: u16, jt: u8, jf: u8, k: u32| -> Result<(), String> {
            if idx >= MAX_SECCOMP_INSNS { return Err("seccomp BPF buffer capacity exceeded".into()); }
            insns[idx] = SockFilter { code, jt, jf, k };
            idx += 1;
            Ok(())
        };
        push(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_ARCH_OFFSET)?;
        push(BPF_JMP_JEQ_K, 1, 0, arch.audit_arch())?;
        push(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS)?;
        push(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_NR_OFFSET)?;
        if arch == SeccompArch::X86_64 {
            push(BPF_JMP_JSET_K, 0, 1, X32_SYSCALL_BIT)?;
            push(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS)?;
        }
        push(BPF_JMP_JGE_K, 0, 1, X32_SYSCALL_BIT)?;
        push(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS)?;
        for (_, syscall_nr) in arch.denied_syscalls() {
            push(BPF_JMP_JEQ_K, 0, 1, *syscall_nr)?;
            push(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | SECCOMP_ERRNO_EPERM)?;
        }
        push(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW)?;
        Ok(Self { insns, len: idx as u16, arch })
    }

    pub fn instructions(&self) -> &[SockFilter] { &self.insns[..self.len as usize] }
    pub fn arch(&self) -> SeccompArch { self.arch }

    #[inline(never)]
    pub fn install_with<F: FnMut(i32, usize, usize) -> i32>(&self, mut prctl_call: F) -> Result<(), std::io::Error> {
        let prog = SockFprog { len: self.len, filter: self.insns.as_ptr() };
        if prctl_call(38, 1, 0) != 0 { return Err(std::io::Error::from_raw_os_error(1)); }
        if prctl_call(22, 2, (&prog as *const SockFprog) as usize) != 0 { return Err(std::io::Error::from_raw_os_error(1)); }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[inline(never)]
    pub fn install_os(&self) -> Result<(), std::io::Error> {
        extern "C" { fn prctl(option: i32, arg2: usize, arg3: usize, arg4: usize, arg5: usize) -> i32; }
        self.install_with(|opt, a2, a3| unsafe { prctl(opt, a2, a3, 0, 0) })
    }
}

pub fn simulate_seccomp_bpf(program: &[SockFilter], data: &SeccompData) -> Result<u32, String> {
    if program.is_empty() || program.len() > 4096 { return Err(format!("invalid BPF program length {}", program.len())); }
    assert_eq!(std::mem::size_of::<SeccompData>(), 64);
    let (mut acc, mut pc) = (0u32, 0usize);
    while pc < program.len() {
        let insn = program[pc];
        match insn.code {
            BPF_LD_W_ABS => { acc = data.read_u32_at(insn.k)?; pc += 1; }
            BPF_LD_W_LEN => { acc = std::mem::size_of::<SeccompData>() as u32; pc += 1; }
            BPF_LD_IMM => { acc = insn.k; pc += 1; }
            BPF_JMP_JA => {
                let target = pc.checked_add(1).and_then(|v| v.checked_add(insn.k as usize)).ok_or_else(|| "BPF_JA jump overflow".to_string())?;
                if target >= program.len() { return Err("BPF_JA jump out of bounds".into()); }
                pc = target;
            }
            BPF_JMP_JEQ_K | BPF_JMP_JGT_K | BPF_JMP_JGE_K | BPF_JMP_JSET_K => {
                let cond = match insn.code {
                    BPF_JMP_JEQ_K => acc == insn.k,
                    BPF_JMP_JGT_K => acc > insn.k,
                    BPF_JMP_JGE_K => acc >= insn.k,
                    BPF_JMP_JSET_K => (acc & insn.k) != 0,
                    _ => unreachable!(),
                };
                let target = pc + 1 + if cond { insn.jt as usize } else { insn.jf as usize };
                if target >= program.len() { return Err(format!("BPF conditional jump out of bounds at pc={pc}")); }
                pc = target;
            }
            BPF_RET_K => return Ok(insn.k),
            BPF_RET_A => return Ok(acc),
            other => return Err(format!("unsupported BPF opcode 0x{other:04x} at pc={pc}")),
        }
    }
    Err("BPF program fell off end without RET".into())
}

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
    let m = fs::read(manifest).map_err(|e| format!("cannot read manifest {}: {e}", manifest.display()))?;
    let s = fs::read(signature).map_err(|e| format!("cannot read signature {}: {e}", signature.display()))?;
    let p = fs::read(public_key).map_err(|e| format!("cannot read public key {}: {e}", public_key.display()))?;
    crypto::verify_detached(&p, &m, &s)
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
    for required in ["\"schema_version\":1", "\"network_during_profiles\":false", "\"cpp\":["] {
        if !compact.contains(required) {
            return Err(format!("dependency lock omits required policy {required}"));
        }
    }
    if !compact.starts_with('{') || !compact.ends_with('}') || compact.contains("git+ssh:") || compact.contains(".invalid") {
        return Err("dependency lock is malformed or names a private/invalid transport".into());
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
        build_command("/usr/bin/cmake", &home, &tmp)?
            .arg("-S").arg(build.source.join("tools/build"))
            .arg("-B").arg(&build.build)
            .args(["-DCMAKE_BUILD_TYPE=Release", "-DHFS_ENABLE_CPP=ON", "-DHFS_ENABLE_RUST=OFF", "-DHFS_BUILD_TESTING=OFF", "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON", "-DCMAKE_EXE_LINKER_FLAGS=-Wl,--build-id=none"])
            .arg(format!("-DCMAKE_CXX_FLAGS=-ffile-prefix-map={prefix}=/usr/src/harnessfs -fdebug-prefix-map={prefix}=/usr/src/harnessfs -Wdate-time")),
        &format!("{} configure", build.id),
    )?;
    checked(
        build_command("/usr/bin/cmake", &home, &tmp)?
            .arg("--build").arg(&build.build).args(["--target", "hfs_cpp_build"]),
        &format!("{} product build", build.id),
    )?;
    for (path, label) in [(&build.hfs, "hfs"), (&build.hfsd, "hfsd"), (&build.normalizer, "normalizer")] {
        require_regular(path, &format!("{} {label} output", build.id))?;
    }
    checked(
        build_command("/usr/bin/cmake", &home, &tmp)?
            .arg("-S").arg(build.source.join("packaging"))
            .arg("-B").arg(&build.package)
            .arg(format!("-DHFS_CLI={}", build.hfs.display()))
            .arg(format!("-DHFS_DAEMON={}", build.hfsd.display()))
            .arg("-DHFS_PACKAGE_VERSION=0.1.0"),
        &format!("{} package configure", build.id),
    )?;
    checked(
        build_command("/usr/bin/cmake", &home, &tmp)?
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
    checked(build_command(&build.normalizer, &home, &tmp)?.args(["normalize"]).arg(&build.hfs).arg(&hfs), "hfs normalization")?;
    checked(build_command(&build.normalizer, &home, &tmp)?.args(["normalize"]).arg(&build.hfsd).arg(&hfsd), "hfsd normalization")?;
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
    for (normalizer, input, expected, label) in [
        (&first.normalizer, &second.hfs, &first.normalized_hfs, "cross hfs a"),
        (&second.normalizer, &first.hfs, &second.normalized_hfs, "cross hfs b"),
        (&first.normalizer, &second.hfsd, &first.normalized_hfsd, "cross hfsd a"),
        (&second.normalizer, &first.hfsd, &second.normalized_hfsd, "cross hfsd b"),
    ] {
        let output = first.build.parent().unwrap().join(format!("{label}.normalized"));
        checked(build_command(normalizer, &first.build.parent().unwrap().join("home"), &first.build.parent().unwrap().join("tmp"))?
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
    ].into_iter().filter(|(_, path)| path.is_file()).map(|(name, path)| Ok(format!("{{\"name\":\"{name}\",\"sha256\":\"{}\"}}", hash::file(path)?)))
        .collect::<Result<Vec<_>, String>>()?.join(",");
    let environment = |build: &Build| format!(
        "{{\"correspondence_sha256\":\"{}\",\"deb_sha256\":\"{}\",\"hfs_normalized_sha256\":\"{}\",\"hfs_raw_sha256\":\"{}\",\"hfsd_normalized_sha256\":\"{}\",\"hfsd_raw_sha256\":\"{}\",\"id\":\"{}\",\"source_tree_sha256\":\"{}\"}}",
        report, build.correspondence.package_sha256, build.normalized_hfs, build.correspondence.hfs_sha256,
        build.normalized_hfsd, build.correspondence.hfsd_sha256, build.id, build.correspondence.source_tree_sha256,
    );
    Ok(format!(
        "{{\"artifacts\":{{\"deb_sha256\":\"{}\",\"hfs_normalized_sha256\":\"{}\",\"hfsd_normalized_sha256\":\"{}\"}},\"build_environments\":[{},{}],\"build_policy\":{{\"credentials\":\"cleared\",\"environment\":{{\"CARGO_NET_OFFLINE\":\"true\",\"LC_ALL\":\"C\",\"SOURCE_DATE_EPOCH\":\"0\",\"TZ\":\"UTC\"}},\"network\":\"seccomp-deny-socket-v2\"}},\"dependency_lock_sha256\":\"{}\",\"schema_version\":1,\"signature\":{{\"algorithm\":\"openssl-evp-sha256\",\"detached\":true}},\"source\":{{\"sha256\":\"{}\",\"tag\":\"{}\"}},\"toolchain\":[{}]}}\n",
        first.correspondence.package_sha256, first.normalized_hfs, first.normalized_hfsd,
        environment(first), environment(second), dependency_lock, options.source_sha256,
        json_escape(&options.source_tag), tools,
    ))
}

pub fn sign_manifest(options: &Options, manifest: &[u8]) -> Result<(), String> {
    require_regular(&options.signing_key, "signing key")?;
    let private_pem = fs::read(&options.signing_key).map_err(|error| format!("cannot read signing key: {error}"))?;
    let public_pem = crypto::derive_public_key_pem(&private_pem)?;
    let sig_bytes = crypto::sign_detached(&private_pem, manifest)?;
    crypto::verify_detached(&public_pem, manifest, &sig_bytes)?;
    for path in [&options.output_manifest, &options.output_signature, &options.output_public_key] {
        fs::create_dir_all(path.parent().unwrap()).map_err(|error| format!("cannot create output parent: {error}"))?;
    }
    atomic_write(&options.output_manifest, manifest)?;
    atomic_write(&options.output_signature, &sig_bytes)?;
    atomic_write(&options.output_public_key, &public_pem)?;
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

pub fn build_command(program: impl AsRef<std::ffi::OsStr>, home: &Path, tmp: &Path) -> Result<Command, String> {
    let mut command = clean_command(program, home, tmp);
    deny_network(&mut command)?;
    Ok(command)
}

fn clean_command(program: impl AsRef<std::ffi::OsStr>, home: &Path, tmp: &Path) -> Command {
    let mut command = Command::new(program);
    command.env_clear()
        .env("CARGO_NET_OFFLINE", "true")
        .env("HOME", home)
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin:/bin")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("SOURCE_DATE_EPOCH", "0")
        .env("TMPDIR", tmp)
        .env("TZ", "UTC");
    command
}

fn deny_network(command: &mut Command) -> Result<(), String> {
    let prebuilt = PrebuiltSeccompFilter::for_host()?;
    #[cfg(target_os = "linux")]
    unsafe { command.pre_exec(move || prebuilt.install_os()); }
    #[cfg(not(target_os = "linux"))]
    { let _ = (command, prebuilt); }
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
    use hfs_community_correspondence::create_csprng_staging_dir;

    fn temporary(label: &str) -> PathBuf {
        create_csprng_staging_dir(&std::env::temp_dir(), &format!("hfs-repro-{label}")).unwrap()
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
set(CPACK_PACKAGE_CONTACT "HarnessFS Security <security@harnessfs.org>")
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
    fn seccomp_bpf_audit_arch_x32_and_denylist_fail_closed_across_architectures() {
        for arch in [SeccompArch::X86_64, SeccompArch::Aarch64] {
            let filter = PrebuiltSeccompFilter::build(arch).unwrap();
            let prog = filter.instructions();
            for (name, nr) in arch.essential_allowed_syscalls() {
                assert_eq!(simulate_seccomp_bpf(prog, &SeccompData::new(arch.audit_arch(), *nr)).unwrap(), SECCOMP_RET_ALLOW, "{name} ({nr}) on {arch:?}");
            }
            let foreign_archs = match arch {
                SeccompArch::X86_64 => [AUDIT_ARCH_I386, AUDIT_ARCH_ARM, AUDIT_ARCH_AARCH64, 0],
                SeccompArch::Aarch64 => [AUDIT_ARCH_ARM, AUDIT_ARCH_I386, AUDIT_ARCH_X86_64, 0],
            };
            for foreign in foreign_archs {
                for nr in [0u32, 1, 41, 102, 198, 425] {
                    assert_eq!(simulate_seccomp_bpf(prog, &SeccompData::new(foreign, nr)).unwrap(), SECCOMP_RET_KILL_PROCESS);
                }
            }
            for smuggled_nr in [
                X32_SYSCALL_BIT, X32_SYSCALL_BIT | 1, X32_SYSCALL_BIT | 41, X32_SYSCALL_BIT | 46,
                X32_SYSCALL_BIT | 425, X32_SYSCALL_BIT | 518, X32_SYSCALL_BIT | 520, 0x8000_0000, 0xffff_ffff,
            ] {
                assert_eq!(simulate_seccomp_bpf(prog, &SeccompData::new(arch.audit_arch(), smuggled_nr)).unwrap(), SECCOMP_RET_KILL_PROCESS);
            }
            for req_name in [
                "io_uring_setup", "io_uring_enter", "io_uring_register", "sendmsg", "recvmsg",
                "sendmmsg", "recvmmsg", "socket", "connect", "accept", "accept4", "ptrace", "bpf", "mount",
            ] {
                let (_, nr) = arch.denied_syscalls().iter().find(|(n, _)| *n == req_name).unwrap();
                assert_eq!(simulate_seccomp_bpf(prog, &SeccompData::new(arch.audit_arch(), *nr)).unwrap(), SECCOMP_RET_ERRNO | SECCOMP_ERRNO_EPERM);
            }
        }
    }

    #[test]
    fn source_audit_dependency_closure_and_native_evp_manifest_signing() {
        let root = temporary("audit-and-sign");
        let source = fixture(&root);
        let source_sha256 = source_digest(&source).unwrap();
        let dep_lock = source.join("tools/build/dependencies.v1.json");
        validate_dependency_closure(&source, &dep_lock).unwrap();
        let dependency_lock_sha256 = hash::file(&dep_lock).unwrap();
        let key = root.join("release.key");
        fs::write(&key, crypto::generate_rsa2048_private_key_pem().unwrap()).unwrap();
        let options = Options {
            source: source.clone(), source_tag: "v0.1.0".into(), source_sha256: source_sha256.clone(),
            dependency_lock_sha256, work_root: root.join("work"),
            output_manifest: root.join("out/manifest.json"), output_signature: root.join("out/manifest.sig"),
            output_public_key: root.join("out/manifest.pub"), signing_key: key,
        };
        validate_options(&options).unwrap();
        if Path::new("/usr/bin/cmake").is_file() && Path::new("/usr/bin/dpkg-deb").is_file() {
            let manifest = run(&options).unwrap();
            assert!(manifest.contains("\"network\":\"seccomp-deny-socket-v2\"") && !manifest.contains(root.to_str().unwrap()));
        } else {
            sign_manifest(&options, format!("{{\"network\":\"seccomp-deny-socket-v2\",\"source_sha256\":\"{source_sha256}\"}}\n").as_bytes()).unwrap();
        }
        verify_signature(&options.output_manifest, &options.output_signature, &options.output_public_key).unwrap();
        let mut tampered = fs::read(&options.output_manifest).unwrap();
        tampered.push(b' ');
        let tampered_path = root.join("out/tampered.json");
        fs::write(&tampered_path, &tampered).unwrap();
        assert!(verify_signature(&tampered_path, &options.output_signature, &options.output_public_key).is_err());

        write(&source.join(".secret"), "hidden\n");
        let hidden = source_digest(&source).unwrap_err();
        assert!(hidden.contains("hidden input"), "{hidden}");
        assert!(require_same("fixture", "a", "b").unwrap_err().contains("nondeterminism"));
        make_writable_for_cleanup(&root);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn build_children_cannot_open_network_sockets() {
        let root = temporary("network");
        let output = build_command("/usr/bin/python3", &root, &root).unwrap()
            .args(["-c", "import socket; socket.socket()"])
            .output().unwrap();
        assert!(!output.status.success(), "network syscall unexpectedly succeeded");
        fs::remove_dir_all(root).unwrap();
    }
}
