use hfs_community_correspondence::{atomic_write, verify};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn main() {
    if let Err(error) = run() {
        eprintln!("hfs-correspondence: {error}");
        std::process::exit(2);
    }
}

fn run() -> Result<(), String> {
    let mut arguments = std::env::args().skip(1);
    if arguments.next().as_deref() != Some("verify") {
        return Err("usage: hfs-correspondence verify --source ROOT --package DEB --hfs FILE --hfsd FILE --scratch DIR --output REPORT".into());
    }
    let mut options = BTreeMap::new();
    while let Some(name) = arguments.next() {
        if !name.starts_with("--") || options.insert(name.clone(), arguments.next().ok_or_else(|| format!("missing value for {name}"))?).is_some() {
            return Err(format!("invalid or duplicate option: {name}"));
        }
    }
    let get = |name: &str| options.get(name).map(PathBuf::from).ok_or_else(|| format!("missing {name}"));
    let source = get("--source")?;
    let package = get("--package")?;
    let hfs = get("--hfs")?;
    let hfsd = get("--hfsd")?;
    let scratch = get("--scratch")?;
    let output = get("--output")?;
    if options.len() != 6 {
        return Err("unknown correspondence option".into());
    }
    let report = verify(&source, &package, &hfs, &hfsd, &scratch)?;
    atomic_write(&output, report.json().as_bytes())?;
    println!("package/source correspondence accepted: {}", report.package_sha256);
    Ok(())
}
