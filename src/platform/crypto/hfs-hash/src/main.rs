#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::process;

use hfs_hash::{
    blake3_256, blake3_derive_key, blake3_keyed, crc32c, hex_decode, hex_encode, hkdf_sha256,
    hmac_sha256, sha256,
};

fn emit_all(data: &[u8]) {
    let c = crc32c(data);
    let b = blake3_256(data);
    let s = sha256(data);
    println!(
        "crc32c={:08x} blake3={} sha256={}",
        c,
        hex_encode(&b),
        hex_encode(&s)
    );
}

fn run_parity_stdin() -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    for (lineno, line_res) in stdin.lock().lines().enumerate() {
        let line = line_res.map_err(|e| format!("stdin read error: {}", e))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        match parts.as_slice() {
            ["HASH", data_hex] => {
                let data = hex_decode(if *data_hex == "-" { "" } else { data_hex })
                    .map_err(|e| format!("line {}: {}", lineno + 1, e))?;
                writeln!(
                    out,
                    "crc32c={:08x} blake3={} sha256={}",
                    crc32c(&data),
                    hex_encode(&blake3_256(&data)),
                    hex_encode(&sha256(&data))
                )
                .map_err(|e| e.to_string())?;
            }
            ["BLAKE3_KEYED", key_hex, data_hex] => {
                let key = hex_decode(key_hex).map_err(|e| format!("line {}: {}", lineno + 1, e))?;
                if key.len() != 32 {
                    return Err(format!("line {}: key must be 32 bytes", lineno + 1));
                }
                let mut key_arr = [0u8; 32];
                key_arr.copy_from_slice(&key);
                let data = hex_decode(if *data_hex == "-" { "" } else { data_hex })
                    .map_err(|e| format!("line {}: {}", lineno + 1, e))?;
                writeln!(out, "{}", hex_encode(&blake3_keyed(&key_arr, &data)))
                    .map_err(|e| e.to_string())?;
            }
            ["BLAKE3_DERIVE", ctx_hex, mat_hex] => {
                let ctx_bytes = hex_decode(if *ctx_hex == "-" { "" } else { ctx_hex })
                    .map_err(|e| format!("line {}: {}", lineno + 1, e))?;
                let ctx = String::from_utf8(ctx_bytes)
                    .map_err(|e| format!("line {}: utf8 error: {}", lineno + 1, e))?;
                let mat = hex_decode(if *mat_hex == "-" { "" } else { mat_hex })
                    .map_err(|e| format!("line {}: {}", lineno + 1, e))?;
                writeln!(out, "{}", hex_encode(&blake3_derive_key(&ctx, &mat)))
                    .map_err(|e| e.to_string())?;
            }
            ["HMAC", key_hex, data_hex] => {
                let key = hex_decode(if *key_hex == "-" { "" } else { key_hex })
                    .map_err(|e| format!("line {}: {}", lineno + 1, e))?;
                let data = hex_decode(if *data_hex == "-" { "" } else { data_hex })
                    .map_err(|e| format!("line {}: {}", lineno + 1, e))?;
                writeln!(out, "{}", hex_encode(&hmac_sha256(&key, &data)))
                    .map_err(|e| e.to_string())?;
            }
            ["HKDF", salt_hex, ikm_hex, info_hex, len_str] => {
                let salt = hex_decode(if *salt_hex == "-" { "" } else { salt_hex })
                    .map_err(|e| format!("line {}: {}", lineno + 1, e))?;
                let ikm = hex_decode(if *ikm_hex == "-" { "" } else { ikm_hex })
                    .map_err(|e| format!("line {}: {}", lineno + 1, e))?;
                let info = hex_decode(if *info_hex == "-" { "" } else { info_hex })
                    .map_err(|e| format!("line {}: {}", lineno + 1, e))?;
                let len: usize = len_str
                    .parse()
                    .map_err(|_| format!("line {}: invalid hkdf length", lineno + 1))?;
                let okm = hkdf_sha256(&salt, &ikm, &info, len)
                    .map_err(|e| format!("line {}: {}", lineno + 1, e))?;
                writeln!(out, "{}", hex_encode(&okm)).map_err(|e| e.to_string())?;
            }
            _ => return Err(format!("line {}: unrecognized parity command", lineno + 1)),
        }
    }
    out.flush().map_err(|e| e.to_string())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() == 2 && args[1] == "--parity-stdin" {
        if let Err(err) = run_parity_stdin() {
            eprintln!("hfs-hash error: {}", err);
            process::exit(1);
        }
        return;
    }
    if args.len() == 3 && args[1] == "--raw-file" {
        match fs::read(&args[2]) {
            Ok(data) => emit_all(&data),
            Err(err) => {
                eprintln!("hfs-hash error reading {}: {}", args[2], err);
                process::exit(1);
            }
        }
        return;
    }
    if args.len() == 2 && args[1] == "--raw-stdin" {
        let mut data = Vec::new();
        if let Err(err) = io::stdin().read_to_end(&mut data) {
            eprintln!("hfs-hash stdin error: {}", err);
            process::exit(1);
        }
        emit_all(&data);
        return;
    }
    eprintln!("Usage: hfs-hash (--parity-stdin | --raw-file <path> | --raw-stdin)");
    process::exit(2);
}
