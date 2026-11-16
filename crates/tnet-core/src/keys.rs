//! keys — ML-DSA-65 (FIPS 204) keys and addresses (v0.1).
//! Signing library = fips204 0.5 (pure Rust; deterministic keygen_from_seed + SerDes + pk verification).
//! Key file = the private key's SerDes bytes (4032B), stored locally, never enters a conversation.
//! Address = "vidi1" + hex(sha256(pk)[..20]).

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use sha2::{Digest, Sha256};

pub const CTX: &[u8] = b"vidi/test/v0.1/sig/v1";
pub const PK_LEN: usize = 1952;
pub const SK_LEN: usize = 4032;
pub const SIG_LEN: usize = 3309;

pub fn addr_of_pk(pk: &[u8]) -> String {
    let h = Sha256::digest(pk);
    let mut s = String::with_capacity(45);
    s.push_str("vidi1");
    for b in &h[..20] {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Seed (32B) -> deterministic (sk_bytes, pk_bytes). Seed file and address derivation share one origin.
pub fn keypair_from_seed(seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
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
    let arr: [u8; SK_LEN] = sk.try_into().map_err(|_| "sk byte length is not 4032B")?;
    let sk = ml_dsa_65::PrivateKey::try_from_bytes(arr).map_err(|e| e.to_string())?;
    let pk = sk.get_public_key().into_bytes().to_vec();
    Ok((addr_of_pk(&pk), pk))
}

pub fn sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, String> {
    let arr: [u8; SK_LEN] = sk.try_into().map_err(|_| "sk byte length is not 4032B")?;
    let sk = ml_dsa_65::PrivateKey::try_from_bytes(arr).map_err(|e| e.to_string())?;
    let sig = sk.try_sign(msg, CTX).map_err(|e| e.to_string())?;
    Ok(sig.to_vec())
}

pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(pk_arr) = <[u8; PK_LEN]>::try_from(pk) else {
        return false;
    };
    let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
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

    #[test]
    fn keygen_sign_verify_roundtrip() {
        let seed: [u8; 32] = std::array::from_fn(|i| (i as u64 * 7) as u8);
        let (sk, pk) = keypair_from_seed(&seed);
        assert_eq!(sk.len(), SK_LEN);
        assert_eq!(pk.len(), PK_LEN);
        let addr = addr_of_pk(&pk);
        assert!(addr.starts_with("vidi1") && addr.len() == 45);
        let msg = b"vidi/test/msg/001";
        let sig = sign(&sk, msg).unwrap();
        assert_eq!(sig.len(), SIG_LEN);
        assert!(verify(&pk, msg, &sig));
        let mut bad = msg.to_vec();
        bad[0] ^= 0x80;
        assert!(!verify(&pk, &bad, &sig));
        // deterministic: same seed -> same address
        let (sk2, pk2) = keypair_from_seed(&seed);
        assert_eq!(sk, sk2);
        assert_eq!(pk, pk2);
        assert_eq!(addr_of_sk(&sk).unwrap().0, addr);
    }
}
