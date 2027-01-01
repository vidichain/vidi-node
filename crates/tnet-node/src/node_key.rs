// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.

//! Node hello-auth identity (I-57 gossip inbound auth): the ML-DSA-87
//! keypair a node signs its gossip HELLO extension with.
//!
//! Persisted as an envelope-form key file (`node-hello-key.bin`, the
//! KEYFILE_MAGIC + sha256 envelope) in the node data dir, generated on
//! first boot through the OS CSPRNG — the same keygen discipline as the
//! wallet/miner keys (`keys.rs` mandates `getrandom::fill`; the clock-
//! derived "seed" helper was removed there as a trap). The wallet's
//! TWO-STEP birth write is reproduced here: the file is created exclusive
//! and EMPTY, hardenED (Windows: icacls /inheritance:r; Unix: 0600 from
//! bytes_create_exclusive) and PROVEN owner-private through the SAME
//! `sk_permissions_ok` gate every later load runs — all before any key
//! byte touches disk. The envelope load re-verifies the integrity digest,
//! so a corrupted key file fails typed instead of re-deriving into a
//! DIFFERENT identity.
//!
//! The seed and the raw secret key ride Zeroizing buffers for their whole
//! in-memory life (wallet keygen discipline, main.rs:246-253).
//!
//! There is no registry: the key is self-signed self-asserted identity.
//! Anti-sybil rides the peer_score key dimension (an authenticated peer
//! scores under its key id, not its IP) plus the connection caps — see
//! the I-57 design doc §7-6.

use std::path::Path;
use tnet_core::keys;
use zeroize::{Zeroize, Zeroizing};

/// The node identity key file, relative to the data dir (same dir that
/// holds tls-cert.der / tls-key.der).
pub const NODE_KEY_FILE: &str = "node-hello-key.bin";

/// A loaded node identity: raw secret key bytes (SK_LEN) inside a Zeroizing
/// buffer (zeroized on drop, every exit path) and the derived public key
/// (PK_LEN). Every hello signature is produced fresh through [`keys::sign`].
pub struct NodeIdentity {
    pub sk: Zeroizing<Vec<u8>>,
    pub pk: Vec<u8>,
}

/// Load the node identity from `data_dir`, generating the keypair on first
/// boot. An existing-but-unreadable, permission-wide or corrupted file
/// fails typed (boot exit) — a damaged or exposed key must never silently
/// rotate the node's identity.
pub fn load_or_generate(data_dir: &Path) -> Result<NodeIdentity, String> {
    let path = data_dir.join(NODE_KEY_FILE);
    if path.exists() {
        // the SAME permission gate the birth path proves against — an
        // operator-fixed-wide ACL must refuse at every boot, not only once
        keys::sk_permissions_ok(&path).map_err(|e| {
            format!(
                "node key {}: {e} — the identity key must be owner-private; \
                 fix the file's permissions (or remove it to mint a fresh identity)",
                path.display()
            )
        })?;
        let sk = keys::sk_load(&path).map_err(|e| {
            format!(
                "node key {}: {e} (restore from backup or remove the file \
                 to mint a fresh identity)",
                path.display()
            )
        })?;
        let (_addr, pk) = keys::addr_of_sk(&sk)
            .map_err(|e| format!("node key {}: {e}", path.display()))?;
        return Ok(NodeIdentity {
            sk: Zeroizing::new(sk),
            pk,
        });
    }
    // first boot: OS CSPRNG seed, deterministic keypair derivation, then
    // the wallet two-step birth write — exclusive create hardened FIRST,
    // envelope bytes SECOND, so no wide-ACL window ever sees key material.
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| format!("node key: os rng: {e}"))?;
    let (sk, pk) = keys::keypair_from_seed(&seed);
    seed.zeroize(); // the seed is spent the moment the keypair exists
    let sk = Zeroizing::new(sk);
    keys::bytes_create_exclusive(&path)
        .map_err(|e| format!("node key: create {}: {e}", path.display()))?;
    // Harden FIRST, prove with the load-time gate SECOND — on the EMPTY
    // file, before the key exists (the wallet main.rs:270-297 shape). A
    // failed birth gate removes the file HONESTLY: a claimed removal that
    // itself failed is said so, because a wide-ACL empty file that survives
    // would become the trap on the next boot.
    if let Err(e) = birth_harden_and_check(&path, harden_key_acl, |p| {
        keys::sk_permissions_ok(p).map_err(|err| err.to_string())
    }) {
        let removal = match std::fs::remove_file(&path) {
            Ok(()) => "the (still empty) key file was removed".to_string(),
            Err(re) => format!(
                "AND the removal itself failed ({re}) — the EMPTY key file still \
                 sits at {} and MUST be deleted manually before re-running",
                path.display()
            ),
        };
        return Err(format!(
            "node key: fresh key failed its birth permission gate: {e}; {removal} — \
             fix the ACL tooling/environment and retry (or place the data dir where \
             only this user can write it)"
        ));
    }
    keys::bytes_write_existing(&path, &sk)
        .map_err(|e| format!("node key: write {}: {e}", path.display()))?;
    Ok(NodeIdentity { sk, pk })
}

/// Windows birth hardening: strip inherited ACEs, grant the current user
/// full control only. Mirrors vidi-wallet main.rs:200-220.
#[cfg(windows)]
fn harden_key_acl(path: &Path) -> Result<(), String> {
    let user = match std::env::var("USERNAME") {
        Ok(u) if !u.trim().is_empty() => u,
        _ => {
            return Err(
                "USERNAME env is unset/empty; cannot harden the fresh key ACL".to_string(),
            )
        }
    };
    let st = std::process::Command::new("icacls")
        .arg(path)
        .arg("/inheritance:r")
        .arg("/grant:r")
        .arg(format!("{user}:F"))
        .status()
        .map_err(|e| format!("failed to spawn icacls: {e}"))?;
    if !st.success() {
        return Err(format!("icacls key hardening failed (exit {:?})", st.code()));
    }
    Ok(())
}

/// Unix birth hardening: bytes_create_exclusive already wrote 0600; the
/// self-check below proves it. Mirrors vidi-wallet main.rs:222-226.
#[cfg(unix)]
fn harden_key_acl(_path: &Path) -> Result<(), String> {
    Ok(())
}

/// Harden FIRST, then prove the result through the SAME permission gate
/// every later load runs (wallet main.rs:231-238 shape). A fresh key that
/// is not owner-private is not a usable key.
fn birth_harden_and_check<F, G>(path: &Path, harden: F, check: G) -> Result<(), String>
where
    F: FnOnce(&Path) -> Result<(), String>,
    G: FnOnce(&Path) -> Result<(), String>,
{
    harden(path)?;
    check(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rig_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "vidi-node-key-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).expect("rig temp dir");
        d
    }

    /// First boot mints an identity; the reload reads the SAME identity
    /// (envelope integrity digest holds); the file carries the keyfile
    /// envelope magic, not bare bytes, and the load-time permission gate
    /// passes on the birth-hardened file.
    #[test]
    fn generate_then_reload_returns_the_same_identity() {
        let dir = rig_dir("gen");
        let p = dir.join(NODE_KEY_FILE);
        let a = load_or_generate(&dir).expect("first boot");
        assert_eq!(a.sk.len(), keys::SK_LEN);
        assert_eq!(a.pk.len(), keys::PK_LEN);
        // the birth gate actually ran: the minted file is owner-private
        keys::sk_permissions_ok(&p)
            .expect("the birth-hardened key file must pass the load-time gate");
        let b = load_or_generate(&dir).expect("reload");
        assert_eq!(a.sk, b.sk, "reload must read the persisted identity");
        assert_eq!(a.pk, b.pk);
        let raw = std::fs::read(&p).expect("read key file");
        assert!(raw.starts_with(keys::KEYFILE_MAGIC), "envelope form, not bare bytes");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A corrupted key file fails typed at load — it must never re-derive
    /// into a different identity, and it must never be regenerated over.
    #[test]
    fn corrupted_key_file_fails_typed_and_is_never_overwritten() {
        let dir = rig_dir("corrupt");
        let p = dir.join(NODE_KEY_FILE);
        std::fs::write(&p, b"garbage that is not a key").expect("write garbage");
        // NodeIdentity is deliberately not Debug (secret-key hygiene), so
        // the failure face is matched, never expect_err'd
        let err = match load_or_generate(&dir) {
            Err(e) => e,
            Ok(_) => panic!("a corrupt key file must refuse to load"),
        };
        assert!(err.contains("node key"), "typed failure: {err}");
        assert_eq!(
            std::fs::read(&p).expect("file still there"),
            b"garbage that is not a key",
            "load must never overwrite the existing file"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The minted identity actually signs and verifies through the shared
    /// signing stack (keys::sign / keys::verify, ML-DSA-87).
    #[test]
    fn minted_identity_signs_and_verifies() {
        let dir = rig_dir("sign");
        let id = load_or_generate(&dir).expect("mint");
        let msg = b"vidi hello-auth self-test";
        let sig = keys::sign(&id.sk, msg).expect("sign");
        assert!(keys::verify(&id.pk, msg, &sig), "own signature verifies");
        std::fs::remove_dir_all(&dir).ok();
    }
}
