use hfs_community_reproduce::{run, source_digest, verify_signature, Options};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn main() {
    if let Err(error) = command() {
        eprintln!("hfs-reproduce: {error}");
        std::process::exit(2);
    }
}

fn command() -> Result<(), String> {
    let mut arguments = std::env::args().skip(1);
    match arguments.next().as_deref() {
        Some("source-digest") => {
            let source = arguments.next().ok_or_else(|| "source-digest requires ROOT".to_string())?;
            if arguments.next().is_some() { return Err("source-digest accepts exactly one ROOT".into()); }
            println!("{}", source_digest(&PathBuf::from(source))?);
            Ok(())
        }
        Some("verify-signature") => {
            let values = arguments.collect::<Vec<_>>();
            if values.len() != 3 { return Err("verify-signature requires MANIFEST SIGNATURE PUBLIC_KEY".into()); }
            verify_signature(&values[0].as_ref(), &values[1].as_ref(), &values[2].as_ref())
        }
        Some("build") => {
            let mut options = BTreeMap::new();
            while let Some(name) = arguments.next() {
                if !name.starts_with("--") || options.insert(name.clone(), arguments.next().ok_or_else(|| format!("missing value for {name}"))?).is_some() {
                    return Err(format!("invalid or duplicate option: {name}"));
                }
            }
            let mut take = |name: &str| options.remove(name).map(PathBuf::from).ok_or_else(|| format!("missing {name}"));
            let source = take("--source")?;
            let source_tag = take("--source-tag")?.into_os_string().into_string().map_err(|_| "source tag is not UTF-8")?;
            let source_sha256 = take("--source-sha256")?.into_os_string().into_string().map_err(|_| "source digest is not UTF-8")?;
            let dependency_lock_sha256 = take("--dependency-lock-sha256")?.into_os_string().into_string().map_err(|_| "dependency digest is not UTF-8")?;
            let values = Options {
                source, source_tag, source_sha256, dependency_lock_sha256,
                work_root: take("--work-root")?, output_manifest: take("--output-manifest")?,
                output_signature: take("--output-signature")?, output_public_key: take("--output-public-key")?,
                signing_key: take("--signing-key")?,
            };
            if !options.is_empty() { return Err(format!("unknown options: {:?}", options.keys())); }
            let manifest = run(&values)?;
            println!("reproduction accepted and signed: {} bytes", manifest.len());
            Ok(())
        }
        _ => Err("usage: hfs-reproduce (source-digest ROOT|build OPTIONS|verify-signature MANIFEST SIGNATURE PUBLIC_KEY)".into()),
    }
}
