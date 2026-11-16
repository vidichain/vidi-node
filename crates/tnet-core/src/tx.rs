//! tx — on-chain transactions. v0.1: staking (lock / unlock). v0.2 adds transfers (send).
//! Nonce-based replay protection, ML-DSA-65 signatures.
//! Canonical signing preimage (KV-LF, line-based) — the lock/unlock byte sequence is
//! frozen unchanged since v0.1:
//!   vidi/test/v0.1/tx/v1
//!   type lock|unlock
//!   from <pk_hex>
//!   amount <u64>
//!   nonce <u64>
//! send inserts one to line after from (send only):
//!   vidi/test/v0.1/tx/v1
//!   type send
//!   from <pk_hex>
//!   to <vidi1 address>
//!   amount <u64>
//!   nonce <u64>
//! tx_id = sha256(canonical_with_sig).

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
    pub from: String, // internal hex signer public key (1952B); base64 on the wire (see wire)
    /// Send: recipient address (vidi1...). Always empty for lock/unlock; serde default
    /// keeps legacy v0.1 JSON (no to field) parseable — replaying old ledgers is unaffected.
    #[serde(default)]
    pub to: String,
    pub amount: u64,
    pub nonce: u64,
    #[serde(with = "crate::wire::hex_or_b64")]
    pub sig: String, // internal hex signature (3309B); base64 on the wire (see wire)
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TxKind {
    Lock,
    Unlock,
    /// v0.2: balance transfer (from's liquid balance -> the to address).
    Send,
}

/// vidi1 + 40 lowercase hex chars (sha256(pk) truncated to 20B). Fail-closed: reject
/// any format mismatch.
pub fn addr_valid(a: &str) -> Result<(), String> {
    let head = a.chars().take(12).collect::<String>();
    if !(a.len() == 45 && a.starts_with("vidi1")) {
        return Err(format!("bad address format (vidi1 + 40 hex, 45 chars): {head}…"));
    }
    if !a[5..].chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) {
        return Err(format!("address contains non-lowercase hex chars: {head}…"));
    }
    Ok(())
}

pub fn addr_of_tx(from_pk_hex: &str) -> Result<String, String> {
    let pk = hex_to_bytes(from_pk_hex)?;
    if pk.len() != 1952 {
        return Err("from public key length is not 1952B".into());
    }
    Ok(crate::keys::addr_of_pk(&pk))
}

pub fn canonical_preimage(tx: &Tx) -> String {
    // lock/unlock: byte-frozen since v0.1 (old ledger signatures stay replayable); send adds a to line.
    let to_line = match tx.kind {
        TxKind::Send => format!("to {}\n", tx.to),
        _ => String::new(),
    };
    format!(
        "vidi/test/v0.1/tx/v1\ntype {}\nfrom {}\n{}amount {}\nnonce {}\n",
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
        assert!(addr.starts_with("vidi1") && addr.len() == 45);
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

    /// v0.1 compatibility KAT: the lock/unlock preimage byte sequence is frozen (old
    /// ledger signatures stay replayable).
    #[test]
    fn lock_unlock_preimage_frozen() {
        let tx = Tx {
            kind: TxKind::Lock,
            from: "ab".repeat(976),
            to: String::new(),
            amount: 42,
            nonce: 7,
            sig: String::new(),
        };
        assert_eq!(
            canonical_preimage(&tx),
            "vidi/test/v0.1/tx/v1\ntype lock\nfrom ab…\namount 42\nnonce 7\n"
                .replace("ab…", &"ab".repeat(976))
        );
        let tx = Tx { kind: TxKind::Unlock, ..tx };
        assert!(canonical_preimage(&tx).starts_with("vidi/test/v0.1/tx/v1\ntype unlock\n"));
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
        tx.to = "vidi1".to_string() + &"0".repeat(40);
        assert!(verify_tx_sig(&tx).is_err());
    }

    #[test]
    fn addr_validation() {
        assert!(addr_valid(&format!("vidi1{}", "ab".repeat(20))).is_ok());
        assert!(addr_valid(&format!("vidi1{}", "AB".repeat(20))).is_err()); // uppercase rejected
        assert!(addr_valid("vidi1short").is_err());
        assert!(addr_valid("").is_err());
    }
}
