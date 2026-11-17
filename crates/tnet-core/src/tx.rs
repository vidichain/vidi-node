//! tx — on-chain transactions. v0.1: staking (lock / unlock). v0.2 adds transfers (send).
//! Nonce-based replay protection, ML-DSA-87 signatures (single parameter set).
//! Canonical signing preimage (KV-LF, line-based). The `scheme` line binds every
//! signature to its parameter set (0x57 = ML-DSA-87; see keys::scheme_lens):
//!   vidi/test/v0.1/tx/v1
//!   scheme 57
//!   type lock|unlock
//!   from <pk_hex>
//!   amount <u64>
//!   nonce <u64>
//! send inserts one to line after from (send only):
//!   vidi/test/v0.1/tx/v1
//!   scheme 57
//!   type send
//!   from <pk_hex>
//!   to <vidi1 address>
//!   amount <u64>
//!   nonce <u64>
//! tx_id = sha256(canonical_with_sig).
//!
//! NOTE (v0.2 migration): the scheme line changes the preimage byte layout relative to
//! v0.1; replaying the archived v0.1 ledger with v0.2 code is not supported (chain
//! resets at the v0.2 deployment window).

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Tx {
    #[serde(rename = "type")]
    pub kind: TxKind,
    #[serde(with = "crate::wire::hex_or_b64")]
    pub from: String, // internal hex signer public key (2592B); base64 on the wire (see wire)
    /// Send: recipient address (vidi1...). Always empty for lock/unlock; serde default
    /// keeps legacy v0.1 JSON (no to field) parseable — replaying old ledgers is unaffected.
    #[serde(default)]
    pub to: String,
    pub amount: u64,
    pub nonce: u64,
    #[serde(with = "crate::wire::hex_or_b64")]
    pub sig: String, // internal hex signature (4627B); base64 on the wire (see wire)
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TxKind {
    Lock,
    Unlock,
    /// v0.2: balance transfer (from's liquid balance -> the to address).
    Send,
}

/// Address v2: "vidi1" + ver("01") + 64 lowercase hex chars (sha256(pk) truncated to
/// 32B) = 71 chars. Fail-closed: reject any format mismatch, unknown version or
/// non-lowercase hex (legacy v0.1 45-char addresses no longer validate).
pub fn addr_valid(a: &str) -> Result<(), String> {
    let head = a.chars().take(12).collect::<String>();
    let want = crate::keys::ADDR_LEN;
    if !(a.len() == want && a.starts_with("vidi1")) {
        return Err(format!(
            "bad address format (vidi1 + ver + 64 hex, {want} chars): {head}…"
        ));
    }
    let ver = &a[5..7];
    if ver != crate::keys::ADDR_VER_HEX {
        return Err(format!("unknown address version: {ver}"));
    }
    if !a[7..]
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return Err(format!("address contains non-lowercase hex chars: {head}…"));
    }
    Ok(())
}

pub fn addr_of_tx(from_pk_hex: &str) -> Result<String, String> {
    let pk = hex_to_bytes(from_pk_hex)?;
    let want = crate::keys::PK_LEN;
    if pk.len() != want {
        return Err(format!("from public key length is not {want}B"));
    }
    Ok(crate::keys::addr_of_pk(&pk))
}

pub fn canonical_preimage(tx: &Tx) -> String {
    // send adds a to line; every preimage carries the scheme binding line.
    let to_line = match tx.kind {
        TxKind::Send => format!("to {}\n", tx.to),
        _ => String::new(),
    };
    format!(
        "vidi/test/v0.1/tx/v1\nscheme {}\ntype {}\nfrom {}\n{}amount {}\nnonce {}\n",
        crate::keys::SCHEME_HEX,
        match tx.kind {
            TxKind::Lock => "lock",
            TxKind::Unlock => "unlock",
            TxKind::Send => "send",
        },
        tx.from,
        to_line,
        tx.amount,
        tx.nonce
    )
}

pub fn tx_id(tx: &Tx) -> String {
    let mut h = Sha256::new();
    h.update(canonical_preimage(tx).as_bytes());
    h.update(hex_to_bytes(&tx.sig).unwrap_or_default());
    hex(&h.finalize())
}

pub fn verify_tx_sig(tx: &Tx) -> Result<(), String> {
    let pk = hex_to_bytes(&tx.from)?;
    let sig = hex_to_bytes(&tx.sig)?;
    // P1.3: expected pk/sig lengths are derived from the scheme field carried in the
    // preimage — fail-closed on any unknown scheme before touching the crypto layer.
    let scheme = crate::keys::scheme_of(&canonical_preimage(tx))?;
    let (want_pk, want_sig) = crate::keys::scheme_lens(&scheme)?;
    if pk.len() != want_pk {
        return Err(format!(
            "from pk length {} != scheme-derived {want_pk}B",
            pk.len()
        ));
    }
    if sig.len() != want_sig {
        return Err(format!(
            "sig length {} != scheme-derived {want_sig}B",
            sig.len()
        ));
    }
    crate::keys::verify(&pk, canonical_preimage(tx).as_bytes(), &sig)
        .then_some(())
        .ok_or_else(|| "tx signature verification failed".to_string())
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn hex_to_bytes(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("odd hex length".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tx_sig_roundtrip() {
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let (sk, pk) = crate::keys::keypair_from_seed(&seed);
        let addr = crate::keys::addr_of_pk(&pk);
        assert!(addr.starts_with("vidi1") && addr.len() == crate::keys::ADDR_LEN);
        let mut tx = Tx {
            kind: TxKind::Lock,
            from: hex(&pk),
            to: String::new(),
            amount: 123,
            nonce: 0,
            sig: String::new(),
        };
        tx.sig = hex(&crate::keys::sign(&sk, canonical_preimage(&tx).as_bytes()).unwrap());
        assert_eq!(addr_of_tx(&tx.from).unwrap(), addr);
        assert!(verify_tx_sig(&tx).is_ok());
        tx.amount += 1;
        assert!(verify_tx_sig(&tx).is_err());
    }

    /// Preimage KAT: exact byte layout including the scheme binding line (v0.2).
    #[test]
    fn preimage_kat_with_scheme() {
        let tx = Tx {
            kind: TxKind::Lock,
            from: "ab".repeat(1296),
            to: String::new(),
            amount: 42,
            nonce: 7,
            sig: String::new(),
        };
        assert_eq!(
            canonical_preimage(&tx),
            "vidi/test/v0.1/tx/v1\nscheme 57\ntype lock\nfrom ab…\namount 42\nnonce 7\n"
                .replace("ab…", &"ab".repeat(1296))
        );
        let tx = Tx {
            kind: TxKind::Unlock,
            ..tx
        };
        assert!(
            canonical_preimage(&tx).starts_with("vidi/test/v0.1/tx/v1\nscheme 57\ntype unlock\n")
        );
        assert!(!canonical_preimage(&tx).contains("to "));
    }

    #[test]
    fn send_roundtrip_and_to_line() {
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let (sk, pk) = crate::keys::keypair_from_seed(&seed);
        let to = crate::keys::addr_of_pk(&pk);
        let mut tx = Tx {
            kind: TxKind::Send,
            from: hex(&pk),
            to: to.clone(),
            amount: 1,
            nonce: 0,
            sig: String::new(),
        };
        tx.sig = hex(&crate::keys::sign(&sk, canonical_preimage(&tx).as_bytes()).unwrap());
        assert!(verify_tx_sig(&tx).is_ok());
        let pre = canonical_preimage(&tx);
        assert!(pre.contains(&format!("to {to}\n")));
        // the signature covers to: changing the recipient -> verification fails
        tx.to = format!("vidi1{}{}", crate::keys::ADDR_VER_HEX, "0".repeat(64));
        assert!(verify_tx_sig(&tx).is_err());
    }

    /// M3 gate: a signature made over a preimage with a different scheme byte never
    /// verifies — the binding line is signed material (type-confusion guard).
    #[test]
    fn scheme_byte_is_signed() {
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let (sk, pk) = crate::keys::keypair_from_seed(&seed);
        let mut tx = Tx {
            kind: TxKind::Lock,
            from: hex(&pk),
            to: String::new(),
            amount: 1,
            nonce: 0,
            sig: String::new(),
        };
        // attacker-flavored preimage: scheme line flipped 57 -> 58
        let evil_pre = canonical_preimage(&tx).replace("scheme 57", "scheme 58");
        assert_ne!(evil_pre, canonical_preimage(&tx));
        tx.sig = hex(&crate::keys::sign(&sk, evil_pre.as_bytes()).unwrap());
        assert!(verify_tx_sig(&tx).is_err());
        // the honest preimage verifies
        tx.sig = hex(&crate::keys::sign(&sk, canonical_preimage(&tx).as_bytes()).unwrap());
        assert!(verify_tx_sig(&tx).is_ok());
    }

    #[test]
    fn addr_validation() {
        // v2 happy path: vidi1 + 01 + 64 lowercase hex
        assert!(addr_valid(&format!(
            "vidi1{}{}",
            crate::keys::ADDR_VER_HEX,
            "ab".repeat(32)
        ))
        .is_ok());
        // legacy v0.1 45-char address rejected
        assert!(addr_valid(&format!("vidi1{}", "ab".repeat(20))).is_err());
        // unknown version byte rejected
        assert!(addr_valid(&format!("vidi1{}{}", "02", "ab".repeat(32))).is_err());
        // uppercase rejected
        assert!(addr_valid(&format!(
            "vidi1{}{}",
            crate::keys::ADDR_VER_HEX,
            "AB".repeat(32)
        ))
        .is_err());
        assert!(addr_valid("vidi1short").is_err());
        assert!(addr_valid("").is_err());
    }
}
