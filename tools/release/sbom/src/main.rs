use hfs_community_release::{attest, generate, load_policy, scan_source, verify, verify_attestation};
use std::env;
use std::path::PathBuf;

fn usage() -> &'static str {
    "usage:\n  hfs-community-release generate --source-root PATH\n  hfs-community-release verify --source-root PATH\n  hfs-community-release scan --source-root PATH\n  hfs-community-release attest --source-root PATH --artifact NAME=PATH... --statement PATH --private-key PATH --signature PATH --public-key PATH\n  hfs-community-release verify-attestation --source-root PATH --artifact NAME=PATH... --statement PATH --signature PATH --public-key PATH"
}

fn take_value(arguments: &mut Vec<String>, option: &str) -> Result<String, String> {
    let index = arguments.iter().position(|value| value == option)
        .ok_or_else(|| format!("{option} is required"))?;
    if index + 1 >= arguments.len() { return Err(format!("{option} requires a value")); }
    arguments.remove(index);
    Ok(arguments.remove(index))
}

fn optional_value(arguments: &mut Vec<String>, option: &str) -> Result<Option<String>, String> {
    if arguments.iter().any(|value| value == option) {
        take_value(arguments, option).map(Some)
    } else {
        Ok(None)
    }
}

fn finish(arguments: &[String]) -> Result<(), String> {
    if arguments.is_empty() { Ok(()) } else { Err(format!("unexpected arguments: {}", arguments.join(" "))) }
}

fn run() -> Result<(), String> {
    let mut arguments: Vec<String> = env::args().skip(1).collect();
    if arguments.is_empty() { return Err(usage().into()); }
    let command = arguments.remove(0);
    match command.as_str() {
        "generate" | "verify" | "scan" => {
            let root = PathBuf::from(take_value(&mut arguments, "--source-root")?);
            finish(&arguments)?;
            match command.as_str() {
                "generate" => generate(&root),
                "verify" => verify(&root).map(|_| ()),
                _ => {
                    let policy = load_policy(&root)?;
                    let scan = scan_source(&root, &policy)?;
                    println!("files={} tree_sha256={} license={}", scan.files.len(), scan.tree_sha256, policy.license);
                    Ok(())
                }
            }
        }
        "attest" => {
            let root = PathBuf::from(take_value(&mut arguments, "--source-root")?);
            let statement = PathBuf::from(take_value(&mut arguments, "--statement")?);
            let private_key = PathBuf::from(take_value(&mut arguments, "--private-key")?);
            let signature = PathBuf::from(take_value(&mut arguments, "--signature")?);
            let public_key = PathBuf::from(take_value(&mut arguments, "--public-key")?);
            let mut artifacts = Vec::new();
            while let Some(value) = optional_value(&mut arguments, "--artifact")? {
                let (name, path) = value.split_once('=').ok_or_else(|| "--artifact must be NAME=PATH".to_string())?;
                if name.is_empty() || path.is_empty() { return Err("--artifact must be NAME=PATH".into()); }
                artifacts.push((name.to_owned(), PathBuf::from(path)));
            }
            finish(&arguments)?;
            attest(&root, &artifacts, &statement, &private_key, &signature, &public_key)
        }
        "verify-attestation" => {
            let root = PathBuf::from(take_value(&mut arguments, "--source-root")?);
            let statement = PathBuf::from(take_value(&mut arguments, "--statement")?);
            let signature = PathBuf::from(take_value(&mut arguments, "--signature")?);
            let public_key = PathBuf::from(take_value(&mut arguments, "--public-key")?);
            let mut artifacts = Vec::new();
            while let Some(value) = optional_value(&mut arguments, "--artifact")? {
                let (name, path) = value.split_once('=').ok_or_else(|| "--artifact must be NAME=PATH".to_string())?;
                if name.is_empty() || path.is_empty() { return Err("--artifact must be NAME=PATH".into()); }
                artifacts.push((name.to_owned(), PathBuf::from(path)));
            }
            finish(&arguments)?;
            verify_attestation(&root, &artifacts, &statement, &signature, &public_key)
        }
        "-h" | "--help" | "help" => { println!("{}", usage()); Ok(()) }
        _ => Err(format!("unknown command '{command}'\n{}", usage())),
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("hfs-community-release: {error}");
        std::process::exit(2);
    }
}
