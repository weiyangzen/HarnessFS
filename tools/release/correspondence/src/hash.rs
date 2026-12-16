use crate::crypto::{md5_bytes, EvpSha256};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub fn bytes(input: &[u8]) -> String {
    let mut hash = EvpSha256::new();
    hash.update(input);
    hex(&hash.finish())
}

pub fn md5_hex(input: &[u8]) -> Result<String, String> {
    Ok(hex(&md5_bytes(input)?))
}

pub fn file(path: &Path) -> Result<String, String> {
    let data = fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    Ok(bytes(&data))
}

pub fn tree(root: &Path) -> Result<String, String> {
    let mut entries = Vec::new();
    collect(root, root, &mut entries)?;
    entries.sort();
    let mut hash = EvpSha256::new();
    hash.update(b"harnessfs-source-tree-v1\0");
    for (relative, directory) in entries {
        let display = portable(&relative)?;
        hash.update(&(display.len() as u64).to_be_bytes());
        hash.update(display.as_bytes());
        hash.update(if directory { b"D" } else { b"F" });
        if directory {
            continue;
        }
        let data = fs::read(root.join(&relative))
            .map_err(|error| format!("cannot read source '{display}': {error}"))?;
        let executable = fs::metadata(root.join(&relative))
            .map_err(|error| format!("cannot inspect source mode '{display}': {error}"))?
            .permissions()
            .mode()
            & 0o111
            != 0;
        hash.update(&[u8::from(executable)]);
        hash.update(&(data.len() as u64).to_be_bytes());
        hash.update(&data);
    }
    Ok(hex(&hash.finish()))
}

fn collect(root: &Path, directory: &Path, output: &mut Vec<(PathBuf, bool)>) -> Result<(), String> {
    let mut entries = fs::read_dir(directory)
        .map_err(|error| format!("cannot read {}: {error}", directory.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("cannot enumerate {}: {error}", directory.display()))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        if directory == root && entry.file_name() == ".git" {
            continue;
        }
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| format!("cannot inspect {}: {error}", path.display()))?;
        if metadata.file_type().is_symlink() {
            return Err(format!("symlink in correspondence scope: {}", path.display()));
        }
        if metadata.is_dir() {
            output.push((path.strip_prefix(root).unwrap().to_path_buf(), true));
            collect(root, &path, output)?;
        } else if metadata.is_file() {
            output.push((path.strip_prefix(root).unwrap().to_path_buf(), false));
        } else {
            return Err(format!("special file in correspondence scope: {}", path.display()));
        }
    }
    Ok(())
}

fn portable(path: &Path) -> Result<String, String> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            std::path::Component::Normal(value) => parts.push(
                value
                    .to_str()
                    .ok_or_else(|| "non-UTF-8 source path".to_string())?
                    .to_string(),
            ),
            _ => return Err("non-relative source path".into()),
        }
    }
    Ok(parts.join("/"))
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 15) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        assert_eq!(
            bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(md5_hex(b"abc").unwrap(), "900150983cd24fb0d6963f7d28e17f72");
    }
}
