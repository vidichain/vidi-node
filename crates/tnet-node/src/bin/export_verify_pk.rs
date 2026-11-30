//! vidid-export-verify-pk — derive a miner's ML-DSA-87 PUBLIC key from its
//! key file and emit the exact `--verify-map` registration line.
//!
//! Why: committee verification needs each miner's public key registered with
//! its verify endpoint (`--verify-map addr=pk=host:port`). The key file holds
//! the 4896-byte secret key; the public key is derived with the EXISTING
//! tnet-core key library (`keys::addr_of_sk`) — no cryptography lives here.
//!
//! Key discipline: stdout carries only the miner address string, the pk
//! fingerprint (sha256[:16]) and the pk length. The full pk is written to the
//! `--out` file; printing the full registration line to a terminal requires
//! the explicit `--print-line` flag (never paste a key face into a chat).
//!
//! Usage:
//!   vidid-export-verify-pk --key <miner.key> --endpoint <host:port> \
//!       --out <verify-map-line.txt> [--expect-addr <hex33>]
//!
//!   vidid-export-verify-pk --key <miner.key> --endpoint <host:port> --print-line
//!
//! Exit codes: 0 = line written and self-checked; 2 = bad input, unreadable
//! key, permission violation, or self-check failure (fail-closed).

use sha2::{Digest, Sha256};

fn usage() -> ! {
    eprintln!(
        "usage: vidid-export-verify-pk --key <path> --endpoint <host:port> --out <path> [--expect-addr <hex33>]\n       vidid-export-verify-pk --key <path> --endpoint <host:port> --print-line"
    );
    std::process::exit(2)
}

fn main() {
    let mut key: Option<std::path::PathBuf> = None;
    let mut endpoint: Option<String> = None;
    let mut out: Option<std::path::PathBuf> = None;
    let mut expect_addr: Option<String> = None;
    let mut print_line = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--key" => key = Some(std::path::PathBuf::from(args.next().unwrap_or_default())),
            "--endpoint" => endpoint = Some(args.next().unwrap_or_default()),
            "--out" => out = Some(std::path::PathBuf::from(args.next().unwrap_or_default())),
            "--expect-addr" => expect_addr = Some(args.next().unwrap_or_default()),
            "--print-line" => print_line = true,
            "-h" | "--help" => usage(),
            other => {
                eprintln!("unknown argument: {other}");
                usage();
            }
        }
    }
    let key = key.unwrap_or_else(|| usage());
    let endpoint = endpoint.unwrap_or_else(|| usage());
    if endpoint.trim().is_empty() || !endpoint.contains(':') {
        eprintln!("FATAL: --endpoint must be host:port");
        std::process::exit(2);
    }
    if out.is_none() && !print_line {
        eprintln!(
            "FATAL: refusing to print the full public key to a terminal by default; use --out <path> (recommended) or --print-line"
        );
        std::process::exit(2);
    }

    if let Err(e) = tnet_core::keys::sk_permissions_ok(&key) {
        eprintln!("FATAL: key permissions: {e}");
        std::process::exit(2);
    }
    let sk = match tnet_core::keys::sk_load(&key) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("FATAL: read key {}: {e}", key.display());
            std::process::exit(2);
        }
    };
    // The public key derivation is tnet-core's existing library face — this
    // tool never carries its own cryptography.
    let (addr, pk) = match tnet_core::keys::addr_of_sk(&sk) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("FATAL: derive public key: {e}");
            std::process::exit(2);
        }
    };
    if pk.len() != tnet_core::keys::PK_LEN {
        eprintln!(
            "FATAL: derived pk is {} bytes, want ML-DSA-87 {}",
            pk.len(),
            tnet_core::keys::PK_LEN
        );
        std::process::exit(2);
    }
    // --verify-map takes the miner address as 33 hex bytes and the pk as hex.
    let addr33 = tnet_core::v03::addr_bytes_of_pk(&pk);
    let addr_hex = tnet_core::tx::hex(&addr33);
    if let Some(want) = expect_addr {
        let want = want.trim().to_ascii_lowercase();
        if want != addr_hex {
            eprintln!(
                "FATAL: key derives address {addr_hex} but --expect-addr said {want}"
            );
            std::process::exit(2);
        }
    }
    let pk_hex = tnet_core::tx::hex(&pk);
    let fp: String = Sha256::digest(&pk)
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect();
    let line = format!("{addr_hex}={pk_hex}={endpoint}");
    // Self-check: the emitted addr must BE the address derived from the
    // emitted pk (the node repeats this check at --verify-map parse time;
    // this is the earliest possible point to catch a paste error).
    let addr32: Option<[u8; 33]> = match tnet_core::tx::hex_to_bytes(&addr_hex) {
        Ok(b) => b.try_into().ok(),
        Err(e) => {
            eprintln!("FATAL: self-check: emitted addr hex does not decode: {e}");
            std::process::exit(2);
        }
    };
    if addr32 != Some(tnet_core::v03::addr_bytes_of_pk(&pk)) {
        eprintln!("FATAL: self-check failed: emitted addr != addr_of_pk(pk)");
        std::process::exit(2);
    }

    println!(
        "M8PK addr={addr} pk_sha256_16={fp} pk_len={} endpoint={endpoint}",
        pk.len()
    );
    match out {
        Some(path) => {
            if let Err(e) = std::fs::write(&path, format!("{line}\n")) {
                eprintln!("FATAL: write {}: {e}", path.display());
                std::process::exit(2);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
            println!(
                "WROTE verify-map line to {} — register with --verify-map \"$(cat {})\"",
                path.display(),
                path.display()
            );
        }
        None => println!("VERIFY_MAP_LINE={line}"),
    }
    println!("SELF-CHECK OK: emitted addr derives from the emitted pk");
}
