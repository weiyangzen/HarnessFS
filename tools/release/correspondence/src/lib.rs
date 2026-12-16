pub mod crypto;
pub mod hash;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MAX_DEB_ARCHIVE_BYTES: usize = 512 * 1024 * 1024;
const MAX_TAR_STREAM_BYTES: usize = 256 * 1024 * 1024;

#[cfg(target_os = "macos")] const O_NOFOLLOW_FLAG: i32 = 0x0100;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))] const O_NOFOLLOW_FLAG: i32 = 0o400000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))] const O_NOFOLLOW_FLAG: i32 = 0o100000;

const KNOWN_SOURCE_MAPPINGS: [(&str, &str); 6] = [
    ("lib/systemd/system/harnessfs.service", "packaging/debian/harnessfs.service"),
    ("usr/lib/systemd/system/harnessfs.service", "packaging/debian/harnessfs.service"),
    ("usr/lib/systemd/system/harnessfs-mount@.service", "packaging/debian/harnessfs-mount@.service"),
    ("usr/lib/udev/rules.d/99-harnessfs-disks.rules", "packaging/udev/99-harnessfs-disks.rules"),
    ("usr/share/doc/harnessfs/community-package-inventory.v1.json", "packaging/community-package-inventory.v1.json"),
    ("usr/share/doc/harnessfs/sbom.spdx.json", "packaging/sbom.spdx.json"),
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TarMember { pub path: String, pub mode: u32, pub is_dir: bool, pub data: Vec<u8> }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InspectedDeb { pub control_members: Vec<TarMember>, pub data_members: Vec<TarMember> }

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
            let source = KNOWN_SOURCE_MAPPINGS.iter().find(|(installed, _)| path == &format!("/{installed}"))
                .map(|(_, source)| *source).unwrap_or("generated");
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

pub fn create_csprng_staging_dir(parent: &Path, prefix: &str) -> Result<PathBuf, String> {
    require_directory(parent, "staging parent")?;
    if prefix.is_empty() || prefix.contains('/') || prefix.contains('\0') || prefix.contains("..") {
        return Err("invalid staging directory prefix".into());
    }
    let mut rnd = [0u8; 16];
    crypto::csprng_bytes(&mut rnd)?;
    let candidate = parent.join(format!("{prefix}-{}", hash::hex(&rnd)));
    DirBuilder::new().mode(0o700).create(&candidate)
        .map_err(|error| format!("cannot allocate exclusive 0700 staging dir {}: {error}", candidate.display()))?;
    let meta = fs::symlink_metadata(&candidate)
        .map_err(|error| format!("cannot stat staging dir {}: {error}", candidate.display()))?;
    if !meta.is_dir() || meta.file_type().is_symlink() || (meta.permissions().mode() & 0o777) != 0o700 {
        let _ = fs::remove_dir(&candidate);
        return Err(format!("staging directory failed 0700 invariant: {}", candidate.display()));
    }
    Ok(candidate)
}

pub fn inspect_deb_archive(package: &Path) -> Result<InspectedDeb, String> {
    require_file(package, "DEB")?;
    let meta = fs::symlink_metadata(package).map_err(|error| format!("cannot inspect DEB {}: {error}", package.display()))?;
    if meta.len() > MAX_DEB_ARCHIVE_BYTES as u64 { return Err("DEB archive exceeds maximum permitted byte size".into()); }
    let bytes = fs::read(package).map_err(|error| format!("cannot read DEB {}: {error}", package.display()))?;
    inspect_deb_bytes(&bytes)
}

pub fn inspect_deb_bytes(archive: &[u8]) -> Result<InspectedDeb, String> {
    if archive.len() > MAX_DEB_ARCHIVE_BYTES { return Err("DEB archive exceeds maximum permitted byte size".into()); }
    if !archive.starts_with(b"!<arch>\n") { return Err("DEB archive lacks !<arch> magic".into()); }
    let (mut cursor, mut members) = (8usize, Vec::new());
    while cursor < archive.len() {
        if archive.len() - cursor < 60 { return Err("truncated ar member header in DEB".into()); }
        let header = &archive[cursor..cursor + 60];
        if &header[58..60] != b"`\n" { return Err("invalid ar header terminator in DEB".into()); }
        if header[..58].contains(&0) { return Err("embedded NUL byte in DEB ar header".into()); }
        let raw_name = std::str::from_utf8(&header[0..16]).map_err(|_| "non-UTF-8 ar member name in DEB".to_string())?.trim_end_matches(' ');
        let name = raw_name.strip_suffix('/').unwrap_or(raw_name);
        if name.is_empty() || name.starts_with('#') || name.contains('/') || name.contains('\\') || name.contains("..") {
            return Err(format!("unsafe or unsupported ar member name in DEB: {raw_name}"));
        }
        let mode_str = std::str::from_utf8(&header[40..48]).map_err(|_| "non-UTF-8 ar mode in DEB".to_string())?.trim();
        if !mode_str.is_empty() {
            let ar_mode = u32::from_str_radix(mode_str, 8).map_err(|_| format!("invalid ar octal mode in DEB: {mode_str}"))?;
            if (ar_mode & 0o6000) != 0 { return Err(format!("setuid/setgid bit on DEB ar member '{name}'")); }
        }
        let size_str = std::str::from_utf8(&header[48..58]).map_err(|_| "non-UTF-8 ar size in DEB".to_string())?.trim();
        let size: usize = size_str.parse().map_err(|_| format!("invalid ar member size in DEB: {size_str}"))?;
        cursor += 60;
        if size > archive.len() - cursor { return Err(format!("truncated ar member '{name}' in DEB")); }
        let payload = &archive[cursor..cursor + size];
        cursor += size;
        if size % 2 == 1 {
            if cursor >= archive.len() || archive[cursor] != b'\n' { return Err(format!("invalid odd-byte ar padding after '{name}'")); }
            cursor += 1;
        }
        members.push((name.to_string(), payload));
    }
    if members.len() != 3 { return Err(format!("DEB must contain exactly 3 ar members, found {}", members.len())); }
    if members[0].0 != "debian-binary" || members[0].1 != b"2.0\n" {
        return Err("DEB must start with debian-binary version 2.0".into());
    }
    let control_tar = decode_tar_member(&members[1].0, members[1].1, "control.tar")?;
    let data_tar = decode_tar_member(&members[2].0, members[2].1, "data.tar")?;
    Ok(InspectedDeb {
        control_members: inspect_tar_bytes(&control_tar, "control.tar")?,
        data_members: inspect_tar_bytes(&data_tar, "data.tar")?,
    })
}

fn decode_tar_member(name: &str, payload: &[u8], prefix: &str) -> Result<Vec<u8>, String> {
    if name == prefix {
        return if payload.len() > MAX_TAR_STREAM_BYTES { Err(format!("{name} exceeds maximum tar size")) } else { Ok(payload.to_vec()) };
    }
    if name == format!("{prefix}.gz") { return crypto::gunzip_bounded(payload, MAX_TAR_STREAM_BYTES); }
    if name == format!("{prefix}.xz") { return decompress_stream_tool("/usr/bin/xz", payload, name); }
    if name == format!("{prefix}.zst") { return decompress_stream_tool("/usr/bin/zstd", payload, name); }
    Err(format!("unsupported DEB archive member '{name}'"))
}

fn decompress_stream_tool(tool: &str, payload: &[u8], label: &str) -> Result<Vec<u8>, String> {
    let mut child = Command::new(tool).arg("-dc").env_clear().env("LC_ALL", "C")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().map_err(|error| format!("cannot spawn {tool} for {label}: {error}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(payload).map_err(|error| format!("cannot feed {label} to {tool}: {error}"))?;
    }
    let output = child.wait_with_output().map_err(|error| format!("cannot read {tool} output for {label}: {error}"))?;
    if !output.status.success() { return Err(format!("{tool} rejected {label}: {}", String::from_utf8_lossy(&output.stderr))); }
    if output.stdout.len() > MAX_TAR_STREAM_BYTES { return Err(format!("{label} decompressed stream exceeds size limit")); }
    Ok(output.stdout)
}

fn inspect_tar_bytes(tar: &[u8], archive_label: &str) -> Result<Vec<TarMember>, String> {
    if tar.is_empty() || tar.len() % 512 != 0 { return Err(format!("{archive_label} is not 512-byte block aligned")); }
    let (mut cursor, mut seen_paths, mut members) = (0usize, BTreeSet::new(), Vec::new());
    let (mut gnu_name, mut gnu_link, mut pax_path, mut pax_link) = (None, None, None, None);
    while cursor < tar.len() {
        let block = &tar[cursor..cursor + 512];
        cursor += 512;
        if block.iter().all(|byte| *byte == 0) {
            if tar[cursor..].iter().any(|byte| *byte != 0) { return Err(format!("non-zero trailing smuggling data after EOF in {archive_label}")); }
            break;
        }
        verify_tar_checksum(block, archive_label)?;
        let size = parse_tar_octal(&block[124..136], "size", archive_label)? as usize;
        if size > tar.len() - cursor { return Err(format!("truncated member payload in {archive_label}")); }
        let padded = size.checked_add(511).ok_or_else(|| "tar member size overflow".to_string())? & !511;
        if padded > tar.len() - cursor { return Err(format!("truncated member block padding in {archive_label}")); }
        let data = &tar[cursor..cursor + size];
        if tar[cursor + size..cursor + padded].iter().any(|b| *b != 0) { return Err(format!("non-zero tar slack bytes in {archive_label}")); }
        cursor += padded;

        let typeflag = block[156];
        if typeflag == b'L' { gnu_name = Some(parse_gnu_long_string(data, "GNU LongName", archive_label)?); continue; }
        if typeflag == b'K' { gnu_link = Some(parse_gnu_long_string(data, "GNU LongLink", archive_label)?); continue; }
        if typeflag == b'x' { let (p, l) = parse_pax_records(data, archive_label)?; pax_path = p; pax_link = l; continue; }
        if typeflag == b'g' { return Err(format!("global PAX extended header forbidden in {archive_label}")); }

        let header_name = parse_tar_cstr(&block[0..100], "name", archive_label)?;
        let prefix = if &block[257..262] == b"ustar" { parse_tar_cstr(&block[345..500], "prefix", archive_label)? } else { String::new() };
        let combined = if prefix.is_empty() { header_name } else { format!("{prefix}/{header_name}") };
        let _ = sanitize_tar_member_path(&combined, typeflag == b'5', archive_label)?;
        let effective_name = pax_path.take().or_else(|| gnu_name.take()).unwrap_or(combined);
        let raw_link = pax_link.take().or_else(|| gnu_link.take()).unwrap_or(parse_tar_cstr(&block[157..257], "linkname", archive_label)?);

        let mode = parse_tar_octal(&block[100..108], "mode", archive_label)? as u32;
        let uid = parse_tar_octal(&block[108..116], "uid", archive_label)?;
        let gid = parse_tar_octal(&block[116..124], "gid", archive_label)?;
        if (mode & 0o4000) != 0 { return Err(format!("setuid member forbidden in {archive_label}: {effective_name}")); }
        if (mode & 0o2000) != 0 { return Err(format!("setgid member forbidden in {archive_label}: {effective_name}")); }
        if (mode & 0o1002) != 0 { return Err(format!("sticky or world-writable member forbidden in {archive_label}: {effective_name}")); }
        if uid != 0 || gid != 0 { return Err(format!("non-root ownership ({uid}:{gid}) forbidden in {archive_label}: {effective_name}")); }

        match typeflag {
            b'2' => return Err(format!("symlink member forbidden in {archive_label}: {effective_name} -> {raw_link}")),
            b'1' => return Err(format!("hardlink member forbidden in {archive_label}: {effective_name} -> {raw_link}")),
            b'3' | b'4' => return Err(format!("device node member forbidden in {archive_label}: {effective_name}")),
            b'6' => return Err(format!("FIFO special member forbidden in {archive_label}: {effective_name}")),
            b'0' | 0 | b'5' => {}
            other => return Err(format!("unsupported tar member type 0x{other:02x} in {archive_label}: {effective_name}")),
        }
        if !raw_link.is_empty() { return Err(format!("unexpected linkname on non-link member in {archive_label}: {effective_name}")); }
        let is_dir = typeflag == b'5';
        if is_dir && size != 0 { return Err(format!("directory member carries payload bytes in {archive_label}")); }
        let clean_path = sanitize_tar_member_path(&effective_name, is_dir, archive_label)?;
        if !clean_path.is_empty() && !seen_paths.insert(clean_path.clone()) {
            return Err(format!("duplicate tar member path in {archive_label}: {clean_path}"));
        }
        members.push(TarMember { path: clean_path, mode: mode & 0o777, is_dir, data: data.to_vec() });
    }
    if gnu_name.is_some() || gnu_link.is_some() || pax_path.is_some() || pax_link.is_some() {
        return Err(format!("dangling extended header at EOF in {archive_label}"));
    }
    Ok(members)
}

fn verify_tar_checksum(block: &[u8], archive_label: &str) -> Result<(), String> {
    let expected = parse_tar_octal(&block[148..156], "chksum", archive_label)?;
    let sum: u64 = block.iter().enumerate().map(|(idx, b)| if (148..156).contains(&idx) { 32 } else { u64::from(*b) }).sum();
    if sum != expected { Err(format!("tar header checksum mismatch in {archive_label}: expected {expected}, got {sum}")) } else { Ok(()) }
}

fn parse_tar_cstr(field: &[u8], label: &str, archive_label: &str) -> Result<String, String> {
    let nul_pos = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    if field[nul_pos..].iter().any(|b| *b != 0) { return Err(format!("embedded NUL byte in {archive_label} {label}")); }
    let text = std::str::from_utf8(&field[..nul_pos]).map_err(|_| format!("non-UTF-8 {label} in {archive_label}"))?;
    if text.bytes().any(|b| b < 0x20 || b == 0x7f) { return Err(format!("control character in {archive_label} {label}")); }
    Ok(text.to_string())
}

fn parse_gnu_long_string(data: &[u8], label: &str, archive_label: &str) -> Result<String, String> {
    if data.is_empty() { return Err(format!("empty {label} in {archive_label}")); }
    let slice = data.strip_suffix(b"\0").unwrap_or(data);
    if slice.contains(&0) { return Err(format!("embedded NUL byte in {archive_label} {label}")); }
    let text = std::str::from_utf8(slice).map_err(|_| format!("non-UTF-8 {label} in {archive_label}"))?;
    if text.bytes().any(|b| b < 0x20 || b == 0x7f) { return Err(format!("control character in {archive_label} {label}")); }
    Ok(text.to_string())
}

fn parse_pax_records(data: &[u8], archive_label: &str) -> Result<(Option<String>, Option<String>), String> {
    let (mut cursor, mut path_override, mut link_override) = (0usize, None, None);
    while cursor < data.len() {
        let rest = &data[cursor..];
        let space = rest.iter().position(|b| *b == b' ').ok_or_else(|| format!("malformed PAX record in {archive_label}"))?;
        let rec_len: usize = std::str::from_utf8(&rest[..space]).map_err(|_| format!("non-UTF-8 PAX length in {archive_label}"))?
            .parse().map_err(|_| format!("invalid PAX length in {archive_label}"))?;
        if rec_len <= space + 2 || rec_len > rest.len() || rest[rec_len - 1] != b'\n' {
            return Err(format!("out-of-bounds PAX record in {archive_label}"));
        }
        let kv = &rest[space + 1..rec_len - 1];
        if kv.contains(&0) { return Err(format!("embedded NUL byte in PAX record in {archive_label}")); }
        let (key, value) = std::str::from_utf8(kv).map_err(|_| format!("non-UTF-8 PAX record in {archive_label}"))?
            .split_once('=').ok_or_else(|| format!("PAX record missing '=' in {archive_label}"))?;
        if key.starts_with("SCHILY.xattr") || key.contains("security.capability") {
            return Err(format!("forbidden PAX xattr/capability record '{key}' in {archive_label}"));
        }
        if key == "path" { path_override = Some(value.to_string()); }
        else if key == "linkpath" { link_override = Some(value.to_string()); }
        cursor += rec_len;
    }
    Ok((path_override, link_override))
}

fn parse_tar_octal(field: &[u8], label: &str, archive_label: &str) -> Result<u64, String> {
    let nul_or_end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    let trimmed = std::str::from_utf8(&field[..nul_or_end]).map_err(|_| format!("non-UTF-8 octal {label} in {archive_label}"))?.trim_matches(' ');
    if trimmed.is_empty() { Ok(0) } else { u64::from_str_radix(trimmed, 8).map_err(|_| format!("invalid octal {label} '{trimmed}' in {archive_label}")) }
}

fn sanitize_tar_member_path(raw: &str, is_dir: bool, archive_label: &str) -> Result<String, String> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') { return Err(format!("invalid or NUL/backslash path in {archive_label}: {raw:?}")); }
    if raw.starts_with('/') { return Err(format!("absolute path forbidden in {archive_label}: {raw}")); }
    if raw == "." || raw == "./" {
        return if is_dir { Ok(String::new()) } else { Err(format!("root '.' member is not a directory in {archive_label}")) };
    }
    let stripped = raw.strip_prefix("./").unwrap_or(raw);
    let stripped = if is_dir { stripped.strip_suffix('/').unwrap_or(stripped) } else {
        if stripped.ends_with('/') { return Err(format!("non-directory tar member ends with '/' in {archive_label}: {raw}")); }
        stripped
    };
    if stripped.is_empty() || stripped.starts_with('/') { return Err(format!("malformed member path in {archive_label}: {raw}")); }
    for seg in stripped.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." { return Err(format!("path traversal or unnormalized segment in {archive_label}: {raw}")); }
    }
    Ok(stripped.to_string())
}

fn extract_inspected_members(root: &Path, members: &[TarMember]) -> Result<(), String> {
    for member in members {
        if member.path.is_empty() { continue; }
        let target = root.join(&member.path);
        if member.is_dir {
            fs::create_dir_all(&target).map_err(|e| format!("cannot create staging dir {}: {e}", target.display()))?;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).map_err(|e| format!("cannot chmod {}: {e}", target.display()))?;
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("cannot create parent {}: {e}", parent.display()))?;
            }
            let file_mode = if (member.mode & 0o111) != 0 { 0o700 } else { 0o600 };
            let mut file = OpenOptions::new().write(true).create_new(true).mode(file_mode).custom_flags(O_NOFOLLOW_FLAG)
                .open(&target).map_err(|e| format!("cannot exclusively extract {}: {e}", target.display()))?;
            file.write_all(&member.data).map_err(|e| format!("cannot write {}: {e}", target.display()))?;
        }
    }
    Ok(())
}

pub fn build_deterministic_deb(control_files: &[(&str, u32, &[u8])], data_files: &[(&str, u32, &[u8])]) -> Result<Vec<u8>, String> {
    let control_tar = crypto::gzip_deterministic(&build_ustar(control_files, true)?)?;
    let data_tar = crypto::gzip_deterministic(&build_ustar(data_files, false)?)?;
    let mut deb = Vec::from(&b"!<arch>\n"[..]);
    append_ar_member(&mut deb, "debian-binary", b"2.0\n");
    append_ar_member(&mut deb, "control.tar.gz", &control_tar);
    append_ar_member(&mut deb, "data.tar.gz", &data_tar);
    Ok(deb)
}

fn append_ar_member(out: &mut Vec<u8>, name: &str, payload: &[u8]) {
    let header = format!("{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", name, "0", "0", "0", "100644", payload.len());
    assert_eq!(header.len(), 60);
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(payload);
    if payload.len() % 2 == 1 { out.push(b'\n'); }
}

fn build_ustar(files: &[(&str, u32, &[u8])], dot_prefix: bool) -> Result<Vec<u8>, String> {
    let (mut out, mut dirs) = (Vec::new(), BTreeSet::new());
    if dot_prefix { append_ustar_entry(&mut out, "./", 0o755, b'5', &[])?; }
    for (path, _, _) in files {
        let mut prefix = String::new();
        let parts: Vec<&str> = path.split('/').collect();
        for dir in &parts[..parts.len().saturating_sub(1)] {
            if !prefix.is_empty() { prefix.push('/'); }
            prefix.push_str(dir);
            if dirs.insert(prefix.clone()) {
                let name = if dot_prefix { format!("./{prefix}/") } else { format!("{prefix}/") };
                append_ustar_entry(&mut out, &name, 0o755, b'5', &[])?;
            }
        }
    }
    for (path, mode, contents) in files {
        let name = if dot_prefix { format!("./{path}") } else { (*path).to_string() };
        append_ustar_entry(&mut out, &name, *mode, b'0', contents)?;
    }
    out.resize(out.len() + 1024, 0);
    Ok(out)
}

fn append_ustar_entry(out: &mut Vec<u8>, name: &str, mode: u32, typeflag: u8, data: &[u8]) -> Result<(), String> {
    if name.len() > 100 { return Err(format!("ustar fixture path exceeds 100 bytes: {name}")); }
    let mut block = [0u8; 512];
    block[..name.len()].copy_from_slice(name.as_bytes());
    write_octal(&mut block[100..108], u64::from(mode), 7);
    write_octal(&mut block[108..116], 0, 7);
    write_octal(&mut block[116..124], 0, 7);
    write_octal(&mut block[124..136], data.len() as u64, 11);
    write_octal(&mut block[136..148], 0, 11);
    block[148..156].fill(b' ');
    block[156] = typeflag;
    block[257..263].copy_from_slice(b"ustar\0");
    block[263..265].copy_from_slice(b"00");
    block[265..269].copy_from_slice(b"root");
    block[297..301].copy_from_slice(b"root");
    let checksum: u64 = block.iter().map(|b| u64::from(*b)).sum();
    block[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
    out.extend_from_slice(&block);
    out.extend_from_slice(data);
    if data.len() % 512 != 0 { out.resize(out.len() + (512 - (data.len() % 512)), 0); }
    Ok(())
}

fn write_octal(slot: &mut [u8], val: u64, digits: usize) {
    let text = format!("{val:0digits$o}\0");
    slot[..text.len()].copy_from_slice(text.as_bytes());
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
    if fs::symlink_metadata(scratch).is_ok() {
        return Err(format!("scratch path already exists: {}", scratch.display()));
    }
    for path in [
        "src/cli/main.cc",
        "src/daemon/core/main.cc",
        "tools/build/dependencies.v1.json",
        "packaging/CMakeLists.txt",
        "packaging/debian/harnessfs.service",
        "packaging/community-package-inventory.v1.json",
    ] {
        require_file(&source.join(path), &format!("required public source '{path}'"))?;
    }

    let inspected = inspect_deb_archive(package)?;
    let scratch_parent = scratch.parent().ok_or_else(|| "scratch path must have a parent directory".to_string())?;
    fs::create_dir_all(scratch_parent).map_err(|error| format!("cannot create scratch parent: {error}"))?;
    DirBuilder::new().mode(0o700).create(scratch)
        .map_err(|error| format!("cannot create 0700 scratch root {}: {error}", scratch.display()))?;
    let stage_root = create_csprng_staging_dir(scratch, "stage")?;
    let payload_root = create_csprng_staging_dir(&stage_root, "payload")?;
    let control_root = create_csprng_staging_dir(&stage_root, "control")?;

    if Path::new("/usr/bin/dpkg-deb").is_file() {
        run_dpkg(&["--extract", os(package)?, os(&payload_root)?])?;
        run_dpkg(&["--control", os(package)?, os(&control_root)?])?;
        verify_extracted_matches_preinspected(&payload_root, &inspected.data_members)?;
        verify_extracted_matches_preinspected(&control_root, &inspected.control_members)?;
    } else {
        extract_inspected_members(&payload_root, &inspected.data_members)?;
        extract_inspected_members(&control_root, &inspected.control_members)?;
    }

    let actual = regular_files(&payload_root)?;
    let expected_spec = expected_payload_spec(source, &actual)?;
    let expected_paths: BTreeSet<String> = expected_spec.keys().cloned().collect();
    if actual != expected_paths {
        return Err(format!("package payload substitution: expected {expected_paths:?}, got {actual:?}"));
    }

    compare(&payload_root.join("usr/bin/hfs"), hfs_binary, "packaged hfs")?;
    compare(&payload_root.join("usr/bin/hfsd"), hfsd_binary, "packaged hfsd")?;
    let mut direct_source_sha256 = Vec::new();
    for (installed, source_rel_opt) in &expected_spec {
        if installed == "usr/bin/hfs" || installed == "usr/bin/hfsd" { continue; }
        if let Some(source_rel) = source_rel_opt {
            let src_file = source.join(source_rel);
            require_file(&src_file, &format!("required public source '{source_rel}'"))?;
            compare(&payload_root.join(installed), &src_file, installed)?;
            direct_source_sha256.push((format!("/{installed}"), hash::file(&src_file)?));
        } else {
            let generated = fs::read_to_string(payload_root.join(installed))
                .map_err(|e| format!("cannot read generated SBOM {installed}: {e}"))?;
            if generated.trim().is_empty() || generated.to_ascii_uppercase().contains("NOASSERTION") {
                return Err(format!("generated package SBOM {installed} is empty or contains NOASSERTION"));
            }
        }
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
    verify_control(&control_root, &payload_root, &expected_paths)?;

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

fn expected_payload_spec(source: &Path, actual: &BTreeSet<String>) -> Result<BTreeMap<String, Option<String>>, String> {
    let mut spec = BTreeMap::new();
    spec.insert("usr/bin/hfs".into(), None);
    spec.insert("usr/bin/hfsd".into(), None);
    spec.insert("usr/share/doc/harnessfs/community-package-inventory.v1.json".into(), Some("packaging/community-package-inventory.v1.json".into()));
    if actual.contains("usr/share/doc/harnessfs/sbom.cdx.json") {
        spec.insert("usr/lib/systemd/system/harnessfs.service".into(), Some("packaging/debian/harnessfs.service".into()));
        spec.insert("usr/lib/systemd/system/harnessfs-mount@.service".into(), Some("packaging/debian/harnessfs-mount@.service".into()));
        spec.insert("usr/lib/udev/rules.d/99-harnessfs-disks.rules".into(), Some("packaging/udev/99-harnessfs-disks.rules".into()));
        spec.insert("usr/share/doc/harnessfs/sbom.spdx.json".into(), None);
        spec.insert("usr/share/doc/harnessfs/sbom.cdx.json".into(), None);
    } else {
        let unit = if source.join("packaging/debian/harnessfs-mount@.service").is_file() && actual.contains("usr/lib/systemd/system/harnessfs.service") {
            "usr/lib/systemd/system/harnessfs.service"
        } else { "lib/systemd/system/harnessfs.service" };
        spec.insert(unit.into(), Some("packaging/debian/harnessfs.service".into()));
        spec.insert("usr/share/doc/harnessfs/sbom.spdx.json".into(), Some("packaging/sbom.spdx.json".into()));
    }
    Ok(spec)
}

fn verify_extracted_matches_preinspected(root: &Path, members: &[TarMember]) -> Result<(), String> {
    let extracted = regular_files(root)?;
    let expected: BTreeSet<String> = members.iter().filter(|m| !m.is_dir && !m.path.is_empty()).map(|m| m.path.clone()).collect();
    if extracted != expected { return Err("dpkg-deb extraction diverged from pre-inspected tar inventory".into()); }
    for m in members.iter().filter(|m| !m.is_dir && !m.path.is_empty()) {
        if fs::read(root.join(&m.path)).map_err(|e| format!("cannot read extracted {}: {e}", m.path))? != m.data {
            return Err(format!("dpkg-deb extracted bytes diverged for {}", m.path));
        }
    }
    Ok(())
}

fn verify_control(root: &Path, payload_root: &Path, payload: &BTreeSet<String>) -> Result<(), String> {
    let files = regular_files(root)?;
    for req in ["control", "md5sums"] {
        if !files.contains(req) { return Err(format!("DEB control archive missing '{req}': {files:?}")); }
    }
    let allowed: BTreeSet<String> = ["control", "md5sums", "postinst", "prerm", "postrm"].into_iter().map(str::to_string).collect();
    if !files.is_subset(&allowed) { return Err(format!("unexpected DEB control files: {files:?}")); }
    let control = fs::read_to_string(root.join("control"))
        .map_err(|error| format!("cannot read DEB control: {error}"))?;
    for required in ["Package: harnessfs\n", "Version: 0.1.0\n", "Description: "] {
        if !control.contains(required) {
            return Err(format!("DEB control omits '{required}'"));
        }
    }
    if !control.contains("Architecture: amd64\n") && !control.contains("Architecture: arm64\n") {
        return Err("DEB control omits supported Architecture (amd64/arm64)".into());
    }
    let sums = fs::read_to_string(root.join("md5sums"))
        .map_err(|error| format!("cannot read DEB md5sums: {error}"))?;
    let mut paths = BTreeSet::new();
    for line in sums.lines() {
        let (digest, path) = line.split_once("  ").ok_or_else(|| "malformed DEB md5sums".to_string())?;
        if digest.len() != 32 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("malformed DEB payload checksum".into());
        }
        let clean = path.strip_prefix("./").unwrap_or(path);
        if !paths.insert(clean.to_string()) {
            return Err(format!("duplicate DEB checksum path: {clean}"));
        }
        let data = fs::read(payload_root.join(clean)).map_err(|error| format!("cannot read DEB payload '{clean}': {error}"))?;
        let actual_md5 = hash::md5_hex(&data)?;
        if !actual_md5.eq_ignore_ascii_case(digest) {
            return Err(format!("DEB payload checksum mismatch for '{clean}': expected {digest}, got {actual_md5}"));
        }
    }
    if &paths != payload {
        return Err(format!("DEB checksum inventory differs from payload: {paths:?}"));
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
    if fs::symlink_metadata(path).is_ok() {
        return Err(format!("output already exists: {}", path.display()));
    }
    let mut rnd = [0u8; 16];
    crypto::csprng_bytes(&mut rnd)?;
    let fname = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| "invalid UTF-8 output filename".to_string())?;
    let temporary = parent.join(format!(".{fname}.{}.tmp", hash::hex(&rnd)));
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(O_NOFOLLOW_FLAG)
        .open(&temporary).map_err(|error| format!("cannot create {}: {error}", temporary.display()))?;
    file.write_all(contents).map_err(|error| format!("cannot write {}: {error}", temporary.display()))?;
    file.sync_all().map_err(|error| format!("cannot fsync {}: {error}", temporary.display()))?;
    drop(file);
    fs::rename(&temporary, path).map_err(|error| {
        let _ = fs::remove_file(&temporary);
        format!("cannot commit {}: {error}", path.display())
    })?;
    if let Ok(directory) = OpenOptions::new().read(true).open(parent) {
        let _ = directory.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_test_root(label: &str) -> PathBuf {
        create_csprng_staging_dir(&std::env::temp_dir(), &format!("hfs-corr-{label}")).unwrap()
    }

    fn write_bytes(path: &Path, data: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }

    fn craft_raw_deb(entry_name: &str, mode: u32, typeflag: u8, linkname: &str, payload: &[u8]) -> Vec<u8> {
        let (mut data_tar, mut block) = (Vec::new(), [0u8; 512]);
        block[..entry_name.len()].copy_from_slice(entry_name.as_bytes());
        write_octal(&mut block[100..108], u64::from(mode), 7);
        write_octal(&mut block[108..116], 0, 7);
        write_octal(&mut block[116..124], 0, 7);
        write_octal(&mut block[124..136], payload.len() as u64, 11);
        write_octal(&mut block[136..148], 0, 11);
        block[148..156].fill(b' ');
        block[156] = typeflag;
        block[157..157 + linkname.len()].copy_from_slice(linkname.as_bytes());
        block[257..263].copy_from_slice(b"ustar\0");
        block[263..265].copy_from_slice(b"00");
        let checksum: u64 = block.iter().map(|b| u64::from(*b)).sum();
        block[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
        data_tar.extend_from_slice(&block);
        data_tar.extend_from_slice(payload);
        if payload.len() % 512 != 0 { data_tar.resize(data_tar.len() + (512 - (payload.len() % 512)), 0); }
        data_tar.resize(data_tar.len() + 1024, 0);
        let control = b"Package: harnessfs\nVersion: 0.1.0\nArchitecture: amd64\nMaintainer: HarnessFS Security <security@harnessfs.org>\nDescription: fixture\n";
        let control_tar = crypto::gzip_deterministic(&build_ustar(&[("control", 0o644, control), ("md5sums", 0o644, b"")], true).unwrap()).unwrap();
        let data_gz = crypto::gzip_deterministic(&data_tar).unwrap();
        let mut deb = Vec::from(&b"!<arch>\n"[..]);
        append_ar_member(&mut deb, "debian-binary", b"2.0\n");
        append_ar_member(&mut deb, "control.tar.gz", &control_tar);
        append_ar_member(&mut deb, "data.tar.gz", &data_gz);
        deb
    }

    fn fixture_deb(root: &Path, hfs_bytes: &[u8]) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
        let (source, hfs, hfsd) = (root.join("source"), root.join("hfs"), root.join("hfsd"));
        write_bytes(&source.join("src/cli/main.cc"), b"int main(){}\n");
        write_bytes(&source.join("src/daemon/core/main.cc"), b"int main(){}\n");
        write_bytes(&source.join("tools/build/dependencies.v1.json"), b"{\"schema_version\":1}\n");
        write_bytes(&source.join("packaging/CMakeLists.txt"), b"# public packaging\n");
        write_bytes(&source.join("packaging/debian/harnessfs.service"), b"[Service]\n");
        write_bytes(&source.join("packaging/community-package-inventory.v1.json"), b"{\"schema_version\":1}\n");
        write_bytes(&source.join("packaging/sbom.spdx.json"), b"{\"spdxVersion\":\"SPDX-2.3\"}\n");
        write_bytes(&hfs, b"\x7fELFhfs");
        write_bytes(&hfsd, b"\x7fELFhfsd");
        let (svc, inv, sbom, hfsd_raw) = (
            fs::read(source.join("packaging/debian/harnessfs.service")).unwrap(),
            fs::read(source.join("packaging/community-package-inventory.v1.json")).unwrap(),
            fs::read(source.join("packaging/sbom.spdx.json")).unwrap(),
            fs::read(&hfsd).unwrap(),
        );
        let data_entries: [(&str, u32, &[u8]); 5] = [
            ("usr/bin/hfs", 0o755, hfs_bytes),
            ("usr/bin/hfsd", 0o755, &hfsd_raw),
            ("lib/systemd/system/harnessfs.service", 0o644, &svc),
            ("usr/share/doc/harnessfs/community-package-inventory.v1.json", 0o644, &inv),
            ("usr/share/doc/harnessfs/sbom.spdx.json", 0o644, &sbom),
        ];
        let mut md5sums = String::new();
        for (p, _, b) in data_entries { md5sums.push_str(&format!("{}  {p}\n", hash::md5_hex(b).unwrap())); }
        let control = b"Package: harnessfs\nVersion: 0.1.0\nArchitecture: amd64\nMaintainer: HarnessFS Security <security@harnessfs.org>\nDescription: fixture\n";
        let deb_bytes = build_deterministic_deb(&[("control", 0o644, control), ("md5sums", 0o644, md5sums.as_bytes())], &data_entries).unwrap();
        let deb = root.join("harnessfs.deb");
        write_bytes(&deb, &deb_bytes);
        (source, deb, hfs, hfsd)
    }

    #[test]
    fn correspondence_and_required_perturbations() {
        let root = temp_test_root("positive");
        assert_eq!(fs::symlink_metadata(&root).unwrap().permissions().mode() & 0o777, 0o700);
        let (source, deb, hfs, hfsd) = fixture_deb(&root, b"\x7fELFhfs");
        let report = verify(&source, &deb, &hfs, &hfsd, &root.join("extract-ok")).unwrap();
        assert_eq!(report.direct_source_sha256.len(), 3);
        fs::remove_file(source.join("packaging/debian/harnessfs.service")).unwrap();
        assert!(verify(&source, &deb, &hfs, &hfsd, &root.join("extract-missing")).unwrap_err().contains("required public source"));
        write_bytes(&source.join("packaging/debian/harnessfs.service"), b"[Service]\n");
        let (_, bad_deb, _, _) = fixture_deb(&root.join("sub"), b"\x7fELFsubstitution");
        assert!(verify(&source, &bad_deb, &hfs, &hfsd, &root.join("extract-bad")).unwrap_err().contains("does not correspond"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn malicious_deb_archives_rejected_pre_extraction() {
        let root = temp_test_root("malicious");
        let (source, _, hfs, hfsd) = fixture_deb(&root, b"\x7fELFhfs");
        let cases: [(&str, Vec<u8>, &str); 8] = [
            ("dotdot_traversal", craft_raw_deb("usr/../../etc/cron.d/pwn", 0o644, b'0', "", b"x"), "traversal"),
            ("absolute_path", craft_raw_deb("/etc/passwd", 0o644, b'0', "", b"x"), "absolute path"),
            ("symlink_escape", craft_raw_deb("usr/bin/hfs", 0o755, b'2', "../../etc/shadow", b""), "symlink"),
            ("hardlink_escape", craft_raw_deb("usr/bin/hfs", 0o755, b'1', "/etc/shadow", b""), "hardlink"),
            ("suid_binary", craft_raw_deb("usr/bin/hfs", 0o4755, b'0', "", b"\x7fELFhfs"), "setuid"),
            ("sgid_binary", craft_raw_deb("usr/bin/hfs", 0o2755, b'0', "", b"\x7fELFhfs"), "setgid"),
            ("char_device_node", craft_raw_deb("dev/mem", 0o600, b'3', "", b""), "device node"),
            ("embedded_nul_smuggling", craft_raw_deb("usr/bin/hfs\0../../pwn", 0o755, b'0', "", b"x"), "embedded NUL"),
        ];
        for (label, deb_bytes, expected_err) in cases {
            let bad_path = root.join(format!("{label}.deb"));
            write_bytes(&bad_path, &deb_bytes);
            let scratch = root.join(format!("scratch-{label}"));
            let err = verify(&source, &bad_path, &hfs, &hfsd, &scratch).expect_err(label);
            assert!(err.contains(expected_err), "{label}: {err}");
            assert!(!scratch.exists(), "{label} touched {}", scratch.display());
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn native_evp_signing_and_verification_roundtrip_and_tamper_rejection() {
        for priv_pem in [crypto::generate_rsa2048_private_key_pem().unwrap(), crypto::generate_ed25519_private_key_pem().unwrap()] {
            let pub_pem = crypto::derive_public_key_pem(&priv_pem).unwrap();
            let msg = b"harnessfs-release-manifest-v2";
            let sig1 = crypto::sign_detached(&priv_pem, msg).unwrap();
            assert_eq!(sig1, crypto::sign_detached(&priv_pem, msg).unwrap());
            crypto::verify_detached(&pub_pem, msg, &sig1).unwrap();
            assert!(crypto::verify_detached(&pub_pem, b"tampered", &sig1).is_err());
            let mut bad_sig = sig1;
            bad_sig[0] ^= 0xff;
            assert!(crypto::verify_detached(&pub_pem, msg, &bad_sig).is_err());
        }
    }
}
