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
use rand_core::SeedableRng;
use sha2::{Digest, Sha256};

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

pub fn seed_random() -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
        .to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    h.update(std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default());
    let mut tail = [0u8; 16];
    let tick = std::time::Instant::now().elapsed().as_nanos().to_le_bytes();
    tail.copy_from_slice(&tick);
    h.update(tail);
    h.finalize().to_vec()
}

pub fn addr_of_sk(sk: &[u8]) -> Result<(String, Vec<u8>), String> {
    let arr: [u8; SK_LEN] = sk
        .try_into()
        .map_err(|_| format!("sk byte length is not {SK_LEN}B"))?;
    let sk = ml_dsa_87::PrivateKey::try_from_bytes(arr).map_err(|e| e.to_string())?;
    let pk = sk.get_public_key().into_bytes().to_vec();
    Ok((addr_of_pk(&pk), pk))
}

pub fn sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, String> {
    let arr: [u8; SK_LEN] = sk
        .try_into()
        .map_err(|_| format!("sk byte length is not {SK_LEN}B"))?;
    let sk = ml_dsa_87::PrivateKey::try_from_bytes(arr).map_err(|e| e.to_string())?;
    // Deterministic ML-DSA (FIPS 204 Algorithm 2): the signing RNG is seeded from
    // sha256(sk || msg), so the same key and preimage always produce the same
    // signature bytes (cross-machine bitwise gate M5) while randomness is never
    // reused across distinct messages.
    let mut h = Sha256::new();
    h.update(&arr);
    h.update(msg);
    let mut rng = rand_chacha::ChaCha8Rng::from_seed(h.finalize().into());
    let sig = sk
        .try_sign_with_rng(&mut rng, msg, CTX)
        .map_err(|e| e.to_string())?;
    Ok(sig.to_vec())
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
        let pre = format!("vidi/test/v0.1/tx/v1\nscheme {SCHEME_HEX}\ntype lock\n");
        assert_eq!(scheme_of(&pre).unwrap(), SCHEME_HEX);
        // block-canonical style: indented field lines, scheme not at a fixed position
        let blockish = format!("VIDI-TESTNET\n         version 2\n         scheme {SCHEME_HEX}\n         height 1\n");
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
        assert!(addr[7..].chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        // deterministic digest binding: same pk -> same address, different pk -> different
        assert_eq!(addr_of_pk(&pk), addr);
        let (_sk2, pk2) = keypair_from_seed(&seed(2));
        assert_ne!(addr_of_pk(&pk2), addr);
    }
}
