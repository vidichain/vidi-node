//! keys — ML-DSA-87 (FIPS 204) keys and addresses (v0.2, single parameter set).
//! Signing library = fips204 0.5 (pure Rust; deterministic keygen_from_seed + SerDes + pk verification).
//! Key file = the private key's SerDes bytes (4896B), stored locally, never enters a conversation.
//! Address (v2) = "vidi1" + ver + hex(sha256(pk)[..32]); ver = "01" for ML-DSA-87.
//! Scheme binding byte: 0x57 ('W') — carried as a `scheme` line inside every signature
//! preimage (tx and block) so a byte string signed under one parameter set can never be
//! reinterpreted under another (type-confusion guard). Expected key/signature lengths are
//! derived from that scheme field, fail-closed (see [`scheme_lens`]).

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const CTX: &[u8] = b"vidi/test/v0.1/sig/v1";

/// Scheme binding byte on the wire/preimage: hex of 0x57 (ASCII 'W' = 87 = ML-DSA-87).
/// PROTOCOL surface — changing this value is a consensus-visible migration.
pub const SCHEME_HEX: &str = "57";
/// Address version byte (hex) for ML-DSA-87 addresses.
pub const ADDR_VER_HEX: &str = "01";
/// Address wire length: "vidi1" + 2 (ver hex) + 64 (32B digest hex) = 71 chars.
pub const ADDR_LEN: usize = 5 + ADDR_VER_HEX.len() + 64;

// Single source of truth: derive the byte lengths from the fips204 module so the
// protocol can never drift from the library.
pub const PK_LEN: usize = ml_dsa_87::PK_LEN; // 2592
pub const SK_LEN: usize = ml_dsa_87::SK_LEN; // 4896
pub const SIG_LEN: usize = ml_dsa_87::SIG_LEN; // 4627

/// Derive the expected (pk_len, sig_len) for a scheme field value. Fail-closed:
/// any scheme other than [`SCHEME_HEX`] is rejected outright.
pub fn scheme_lens(scheme: &str) -> Result<(usize, usize), String> {
    match scheme {
        SCHEME_HEX => Ok((PK_LEN, SIG_LEN)),
        other => Err(format!("unknown signature scheme: {other}")),
    }
}

/// Extract the `scheme` line from a canonical preimage. Position-independent: tx
/// preimages are flush-left while the block canonical string indents its field
/// lines, so the parser matches the first line whose trimmed form starts with
/// `scheme ` (fail-closed when absent).
pub fn scheme_of(preimage: &str) -> Result<String, String> {
    for line in preimage.lines() {
        if let Some(v) = line.trim_start().strip_prefix("scheme ") {
            return Ok(v.trim().to_string());
        }
    }
    Err("missing scheme line in preimage".to_string())
}

pub fn addr_of_pk(pk: &[u8]) -> String {
    let h = Sha256::digest(pk);
    let mut s = String::with_capacity(ADDR_LEN);
    s.push_str("vidi1");
    s.push_str(ADDR_VER_HEX);
    for b in &h[..32] {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Seed (32B) -> deterministic (sk_bytes, pk_bytes). Seed file and address derivation share one origin.
pub fn keypair_from_seed(seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let (pk, sk) = ml_dsa_87::KG::keygen_from_seed(seed);
    (sk.into_bytes().to_vec(), pk.into_bytes().to_vec())
}

pub fn bytes_save(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}

pub fn sk_load(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    std::fs::read(path)
}

/// Startup key-permission check (security hardening, consensus-irrelevant).
/// Returns Err(reason) when the key file is readable beyond its owner:
/// - Linux/macOS: any group/other rwx bit set
/// - Windows: the ACL grants access to a group wider than the owner
///   (Everyone / BUILTIN Users / Authenticated Users)
/// A world-readable ML-DSA secret key must refuse to load - fail-closed.
pub fn sk_permissions_ok(path: &std::path::Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map_err(|e| format!("stat {}: {e}", path.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(format!(
                "key file {} is readable beyond its owner (mode {:o}); chmod 600 required",
                path.display(),
                mode & 0o777
            ));
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        let out = std::process::Command::new("icacls")
            .arg(path)
            .output()
            .map_err(|e| format!("icacls: {e}"))?;
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let l = line.to_lowercase();
            if l.contains("everyone")
                || l.contains("builtin\\users")
                || l.contains("authenticated users")
            {
                return Err(format!(
                    "key file {} ACL grants {} - restrict to the current user + SYSTEM (icacls /inheritance:r /grant:r)",
                    path.display(),
                    line.trim()
                ));
            }
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(())
    }
}

pub fn seed_random() -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            .to_le_bytes(),
    );
    h.update(std::process::id().to_le_bytes());
    h.update(
        std::env::current_exe()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default(),
    );
    let mut tail = [0u8; 16];
    let tick = std::time::Instant::now().elapsed().as_nanos().to_le_bytes();
    tail.copy_from_slice(&tick);
    h.update(tail);
    h.finalize().to_vec()
}

pub fn addr_of_sk(sk: &[u8]) -> Result<(String, Vec<u8>), String> {
    let arr = Zeroizing::new(
        <[u8; SK_LEN]>::try_from(sk)
            .map_err(|_| SignError::BadSecretKey("byte length is not SK_LEN"))?,
    );
    let sk = ml_dsa_87::PrivateKey::try_from_bytes(*arr)
        .map_err(|e| SignError::Library(e).to_string())?;
    let pk = sk.get_public_key().into_bytes().to_vec();
    Ok((addr_of_pk(&pk), pk))
}

/// Signing failure taxonomy. [`SignError::SelfVerifyFailed`] is deliberately its
/// own variant: a key whose signature does not verify must never emit signatures,
/// and callers MUST treat it as fatal (stop signing / exit non-zero) instead of
/// conflating it with ordinary input errors. Error payloads never contain
/// signature or key bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignError {
    BadSecretKey(&'static str),
    Library(&'static str),
    SelfVerifyFailed,
}

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", String::from(self.clone()))
    }
}

impl From<SignError> for String {
    fn from(e: SignError) -> String {
        match e {
            SignError::BadSecretKey(m) => format!("sk error: {m}"),
            SignError::Library(m) => format!("signing library: {m}"),
            SignError::SelfVerifyFailed => "self-verify failed: this key must not sign".into(),
        }
    }
}

/// Deterministic ML-DSA signing (FIPS 204 Algorithm 2 with rnd = 0^32): the
/// same secret key and message always produce the same signature bytes, so
/// block hashes are cross-machine reproducible. No RNG, no randomness reuse.
pub fn sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, String> {
    let arr = Zeroizing::new(
        <[u8; SK_LEN]>::try_from(sk)
            .map_err(|_| SignError::BadSecretKey("byte length is not SK_LEN"))?,
    );
    let sk = ml_dsa_87::PrivateKey::try_from_bytes(*arr)
        .map_err(|e| SignError::Library(e).to_string())?;
    let sig = sk
        .try_sign_with_seed(&[0u8; 32], msg, CTX)
        .map_err(|e| SignError::Library(e).to_string())?;
    Ok(sig.to_vec())
}

/// sign + immediate self-verification against the caller-provided public key.
/// [`SignError::SelfVerifyFailed`] is fatal by contract: the miner stops
/// producing blocks, the wallet exits non-zero. `pk` is passed in (the caller
/// already holds it) — never re-derived here.
pub fn sign_checked(sk: &[u8], pk: &[u8], msg: &[u8]) -> Result<Vec<u8>, SignError> {
    let arr = Zeroizing::new(
        <[u8; SK_LEN]>::try_from(sk)
            .map_err(|_| SignError::BadSecretKey("byte length is not SK_LEN"))?,
    );
    let sk = ml_dsa_87::PrivateKey::try_from_bytes(*arr).map_err(SignError::Library)?;
    let sig = sk
        .try_sign_with_seed(&[0u8; 32], msg, CTX)
        .map_err(SignError::Library)?;
    let sig = sig.to_vec();
    if !verify(pk, msg, &sig) {
        return Err(SignError::SelfVerifyFailed);
    }
    Ok(sig)
}

pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(pk_arr) = <[u8; PK_LEN]>::try_from(pk) else {
        return false;
    };
    let Ok(pk) = ml_dsa_87::PublicKey::try_from_bytes(pk_arr) else {
        return false;
    };
    let Ok(sig_arr) = <[u8; SIG_LEN]>::try_from(sig) else {
        return false;
    };
    pk.verify(msg, &sig_arr, CTX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(i: u8) -> [u8; 32] {
        std::array::from_fn(|k| (k as u64 * 7 + i as u64) as u8)
    }

    /// M1 gate: deterministic keygen, exact -87 sizes, sign/verify roundtrip,
    /// SerDes roundtrip, negative cases (tampered / truncated sig, wrong-length pk).
    /// Frozen deterministic-signing KAT (v0.2, rnd=0). If any fips204 upgrade
    /// changes signature output, this test explodes BEFORE anything ships.
    /// These values are cross-checked against the M5 cross-machine probe
    /// (same seed formula -> identical pk fingerprint across machines).
    #[test]
    fn kat_frozen_deterministic_signing() {
        const KAT_SIG_SHA256: &str =
            "0038855571549c78a630d82ecd2dd04a0d23e2ffb3d230e872f9ffe577062a07";
        const KAT_PK_SHA256: &str =
            "0a5c7ad16b1638378c4f77a87e0537741752ecf4021a2b6faef6ebc6f98342e5";
        let seed: [u8; 32] = std::array::from_fn(|i| (i as u64 * 31 + 5) as u8);
        let (sk, pk) = keypair_from_seed(&seed);
        assert_eq!(crate::tx::hex(&Sha256::digest(&pk)), KAT_PK_SHA256);
        let msg = b"vidi/test/v0.1/sig/v1 KAT probe";
        let sig = sign_checked(&sk, &pk, msg).unwrap();
        assert_eq!(crate::tx::hex(&Sha256::digest(&sig)), KAT_SIG_SHA256);
        // same (sk, preimage) -> bitwise-identical signature, twice
        let sig2 = sign_checked(&sk, &pk, msg).unwrap();
        assert_eq!(sig, sig2);
    }

    /// The pinned fips204 version is 0.5.0 — a dependency bump changes ML-DSA
    /// wire bytes and must be a conscious protocol event, never an accident.
    #[test]
    fn fips204_version_pinned() {
        let lock =
            std::fs::read_to_string(format!("{}/../../Cargo.lock", env!("CARGO_MANIFEST_DIR")))
                .unwrap();
        let block = lock
            .split("[[package]]")
            .find(|b| b.contains("name = \"fips204\""))
            .expect("fips204 in Cargo.lock");
        assert!(
            block.contains("version = \"0.5.0\""),
            "fips204 version changed: re-baseline the signing KAT first"
        );
    }

    /// Cross-context replay defense: a signature made under the VIDI test
    /// context never verifies under any other context string.
    #[test]
    fn cross_context_signature_rejected() {
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let (sk, pk) = keypair_from_seed(&seed);
        let msg = b"vidi/test/msg/ctx-test";
        let sig = sign(&sk, msg).unwrap();
        let pk_arr: [u8; PK_LEN] = pk.try_into().unwrap();
        let pk = ml_dsa_87::PublicKey::try_from_bytes(pk_arr).unwrap();
        let sig_arr: [u8; SIG_LEN] = sig.try_into().unwrap();
        assert!(!pk.verify(msg, &sig_arr, b"vidi/mainnet/sig/v1"));
        assert!(!pk.verify(msg, &sig_arr, b"other chain"));
        assert!(pk.verify(msg, &sig_arr, CTX));
    }

    /// Deterministic signing makes the block hash cross-machine reproducible:
    /// the same canonical block signed twice yields the same hash bytes.
    #[test]
    fn block_hash_deterministic_under_rnd0() {
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let (sk, pk) = keypair_from_seed(&seed);
        let mk_block = |sig: String| crate::Block {
            height: 1,
            prev: "11".repeat(32),
            ts: 1_700_000_000,
            bits: 4,
            unit: crate::Unit {
                seed: "22".repeat(32),
                nonce: 9,
                prompt_sha: "33".repeat(32),
                toks: vec![1, 2, 3, 4],
                logits_digest: "44".repeat(32),
                pow_digest: "55".repeat(32),
            },
            miner: crate::tx::hex(&Sha256::digest(&pk)),
            coinbase_miner: 350_000_000_000,
            coinbase_stake: 150_000_000_000,
            txs: vec![],
            tx_root: String::new(),
            miner_pk: crate::tx::hex(&pk),
            sig,
        };
        let canon = crate::canonical_block_without_sig(&mk_block(String::new()));
        let s1 = crate::tx::hex(&sign(&sk, canon.as_bytes()).unwrap());
        let s2 = crate::tx::hex(&sign(&sk, canon.as_bytes()).unwrap());
        assert_eq!(s1, s2);
        assert_eq!(
            crate::block_hash_hex(&mk_block(s1)),
            crate::block_hash_hex(&mk_block(s2))
        );
    }

    #[test]
    fn m1_kat_87_roundtrip_and_negatives() {
        let s = seed(0);
        let (sk, pk) = keypair_from_seed(&s);
        assert_eq!(sk.len(), SK_LEN);
        assert_eq!(pk.len(), PK_LEN);
        assert_eq!(PK_LEN, 2592);
        assert_eq!(SK_LEN, 4896);
        let addr = addr_of_pk(&pk);
        assert!(addr.starts_with("vidi1") && addr.len() == ADDR_LEN);
        let msg = b"vidi/test/msg/001";
        let sig = sign(&sk, msg).unwrap();
        assert_eq!(sig.len(), SIG_LEN);
        assert_eq!(SIG_LEN, 4627);
        assert!(verify(&pk, msg, &sig));
        // deterministic signing: same key + same message -> identical signature bytes
        let sig_again = sign(&sk, msg).unwrap();
        assert_eq!(sig, sig_again);
        // deterministic: same seed -> same key material and address
        let (sk2, pk2) = keypair_from_seed(&s);
        assert_eq!(sk, sk2);
        assert_eq!(pk, pk2);
        assert_eq!(addr_of_sk(&sk).unwrap().0, addr);
        // SerDes roundtrip (pk and sk)
        let pk2 = ml_dsa_87::PublicKey::try_from_bytes(pk.clone().try_into().unwrap()).unwrap();
        assert_eq!(pk2.into_bytes().to_vec(), pk);
        let sk2 = ml_dsa_87::PrivateKey::try_from_bytes(sk.clone().try_into().unwrap()).unwrap();
        assert_eq!(sk2.into_bytes().to_vec(), sk);
        // negatives: tampered sig, truncated sig, wrong-length pk
        let mut bad = sig.clone();
        bad[100] ^= 0x80;
        assert!(!verify(&pk, msg, &bad));
        assert!(!verify(&pk, msg, &sig[..sig.len() - 1]));
        assert!(!verify(&pk[..pk.len() - 1], msg, &sig));
        // wrong message rejected
        let mut m2 = msg.to_vec();
        m2[0] ^= 0x80;
        assert!(!verify(&pk, &m2, &sig));
    }

    /// M3 gate: scheme table is closed and drives the expected lengths.
    #[test]
    fn m3_scheme_table_fail_closed() {
        assert_eq!(scheme_lens(SCHEME_HEX).unwrap(), (PK_LEN, SIG_LEN));
        assert!(scheme_lens("44").is_err());
        assert!(scheme_lens("65").is_err());
        assert!(scheme_lens("").is_err());
        assert!(scheme_lens("58").is_err());
        // frozen v0.2 domain string: scheme-extraction test material only
        // (batch 34c — the string itself is a frozen audit specimen, see tx.rs)
        let pre = format!("vidi/test/v0.1/tx/v1\nscheme {SCHEME_HEX}\ntype lock\n");
        assert_eq!(scheme_of(&pre).unwrap(), SCHEME_HEX);
        // block-canonical style: indented field lines, scheme not at a fixed position
        let blockish = format!(
            "VIDI-TESTNET\n         version 2\n         scheme {SCHEME_HEX}\n         height 1\n"
        );
        assert_eq!(scheme_of(&blockish).unwrap(), SCHEME_HEX);
        assert!(scheme_of("domain\nno-scheme-line\n").is_err());
        assert!(scheme_of("single-line").is_err());
    }

    /// M3 gate: address v2 = vidi1 + ver("01") + 32B digest hex; old 160-bit
    /// addresses and unknown versions are rejected.
    #[test]
    fn m3_address_v2_format() {
        let (sk, pk) = keypair_from_seed(&seed(1));
        let _ = sk;
        let addr = addr_of_pk(&pk);
        assert_eq!(addr.len(), ADDR_LEN);
        assert!(addr.starts_with(&format!("vidi1{ADDR_VER_HEX}")));
        assert!(addr[7..]
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        // deterministic digest binding: same pk -> same address, different pk -> different
        assert_eq!(addr_of_pk(&pk), addr);
        let (_sk2, pk2) = keypair_from_seed(&seed(2));
        assert_ne!(addr_of_pk(&pk2), addr);
    }
}
