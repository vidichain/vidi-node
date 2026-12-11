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
//!
//! FROZEN AUDIT SPECIMEN (batch 34c, 2026-11-20): the v0.2 NODE face
//! (`vidid-test`) was retired; this library face stays ONLY as bit-exact
//! replay material for the paused v0.2 chain — vidi-index / vidi-sdk /
//! wire.rs sign and verify against the `vidi/test/v0.1/tx/v1` domain string
//! byte-exactly. The string must never change and is NOT part of the v0.3
//! network identity (batch 34d's NETWORK constant does not derive it).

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
    // C7 hardening: the byte-length + prefix gate above does NOT imply char
    // boundaries — a 71-BYTE multibyte string passes it and the byte slices
    // below panicked (a remote panic on the faucet /drip and vault propose
    // faces, found by the C6 audit). ASCII precheck before any slicing:
    // multibyte input is a typed Err, never a panic. Canonical addresses
    // are pure ASCII, so acceptance is unchanged.
    if !a.is_ascii() {
        return Err(format!("address must be ASCII (vidi1 + ver + 64 hex): {head}…"));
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

/// NC-7: the checked twin of [`tx_id`]. The v0.2 face is FROZEN — `tx_id`
/// keeps hashing a malformed sig hex as empty bytes (its shape is part of
/// the historical audit surface) — but every ACCEPTANCE/VERIFY path uses
/// this function: a tx whose sig is not hex is a typed refusal, never a
/// silently different id feeding a tx_root comparison.
pub fn tx_id_checked(tx: &Tx) -> Result<String, String> {
    let sig = hex_to_bytes(&tx.sig).map_err(|e| format!("tx sig hex: {e}"))?;
    let mut h = Sha256::new();
    h.update(canonical_preimage(tx).as_bytes());
    h.update(sig);
    Ok(hex(&h.finalize()))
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
    crate::keys::verify_v02(&pk, canonical_preimage(tx).as_bytes(), &sig)
        .then_some(())
        .ok_or_else(|| "tx signature verification failed".to_string())
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Input ceiling for `hex_to_bytes`: 1 MiB, matched to the node's RPC line
/// cap — far above every legitimate face (the largest known is an
/// ML-DSA-87 signature at ~9.3 KiB of hex), and it bounds the output
/// allocation of a pathological input instead of echoing the caller's
/// carelessness. A caller needing more must justify it against this bound.
const HEX_MAX_INPUT: usize = 1_048_576;

pub fn hex_to_bytes(s: &str) -> Result<Vec<u8>, String> {
    // C7 hardening (C6 audit): the byte-indexed slicing below panicked on
    // even-BYTE multibyte input (e.g. "\u{4E2D}\u{4E2D}" — byte index 2 is not a char
    // boundary), a remote panic reachable from unauthenticated faces (vault
    // approve, wallet args, payroll roster, invoice acta fields). ASCII
    // precheck before any indexing; per-digit validation over bytes (no
    // str slicing at all). Odd length and invalid digits keep their typed
    // Errs; acceptance of valid hex — uppercase or lowercase, exactly as
    // `from_str_radix(_, 16)` behaved — is unchanged; "" still maps to an
    // empty vec.
    if !s.is_ascii() {
        return Err("hex must be ASCII".into());
    }
    if s.len() > HEX_MAX_INPUT {
        return Err(format!(
            "hex input {}B exceeds the {HEX_MAX_INPUT}B cap",
            s.len()
        ));
    }
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    fn half(b: u8) -> Result<u8, String> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(format!("invalid hex digit {:?}", b as char)),
        }
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().as_chunks::<2>().0 {
        out.push(half(pair[0])? << 4 | half(pair[1])?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addr_valid_rejects_multibyte_with_typed_err_never_panics() {
        // the C6 remote shape: exactly ADDR_LEN bytes, vidi1 prefix, the
        // rest multibyte — used to panic at the &a[5..7] byte slice
        let a = format!("vidi1{}", "中".repeat(22));
        assert_eq!(a.len(), crate::keys::ADDR_LEN, "the trigger must pass the byte-length gate");
        assert!(addr_valid(&a).is_err(), "multibyte address must be a typed Err");
        // wrong-length multibyte keeps the format Err (unchanged behavior)
        assert!(addr_valid("vidi1中").is_err());
        assert!(addr_valid(&format!("vidi1{}", "中".repeat(23))).is_err());
        // multibyte hiding later in the string, right length via mixed bytes
        let mixed = format!("vidi1{}x", "中".repeat(21)); // 5 + 63 + 1 = 69B — wrong length
        assert!(addr_valid(&mixed).is_err());
    }

    #[test]
    fn addr_valid_still_accepts_canonical_and_keeps_hex_rules() {
        let ok = format!("vidi1{}{}", crate::keys::ADDR_VER_HEX, "0".repeat(64));
        assert_eq!(ok.len(), crate::keys::ADDR_LEN);
        assert!(addr_valid(&ok).is_ok(), "canonical address must stay accepted");
        assert!(addr_valid(&format!("vidi1{}{}", crate::keys::ADDR_VER_HEX, "g".repeat(64))).is_err());
        assert!(addr_valid(&format!("vidi1{}{}", crate::keys::ADDR_VER_HEX, "A".repeat(64))).is_err());
        assert!(addr_valid(&format!("vidi199{}", "0".repeat(64))).is_err(), "wrong ver");
    }

    #[test]
    fn hex_to_bytes_never_panics_and_keeps_acceptance() {
        assert!(hex_to_bytes("中中").is_err(), "even-BYTE multibyte: the old panic shape");
        assert!(hex_to_bytes("中").is_err(), "multibyte, odd bytes");
        assert!(hex_to_bytes("abc").is_err(), "odd length keeps its Err");
        assert!(hex_to_bytes("zz").is_err(), "invalid digit keeps its Err");
        assert_eq!(hex_to_bytes("de").unwrap(), vec![0xde]);
        assert_eq!(hex_to_bytes("DE").unwrap(), vec![0xde], "uppercase acceptance unchanged");
        assert_eq!(hex_to_bytes("").unwrap(), Vec::<u8>::new(), "empty acceptance unchanged");
        assert_eq!(hex_to_bytes("00ff10").unwrap(), vec![0x00, 0xff, 0x10]);
    }

    #[test]
    fn hex_to_bytes_caps_pathological_input() {
        let big = "ab".repeat(600_000); // 1.2 MB, over the 1 MiB input cap
        let err = hex_to_bytes(&big);
        assert!(err.is_err());
        // just under the cap still decodes
        let ok = "ab".repeat(500_000); // 1.0 MB <= cap
        assert_eq!(hex_to_bytes(&ok).unwrap().len(), 500_000);
    }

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
        tx.sig = hex(&crate::keys::sign_v02(&sk, canonical_preimage(&tx).as_bytes()).unwrap());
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
        tx.sig = hex(&crate::keys::sign_v02(&sk, canonical_preimage(&tx).as_bytes()).unwrap());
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
        tx.sig = hex(&crate::keys::sign_v02(&sk, canonical_preimage(&tx).as_bytes()).unwrap());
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

    /// NC-7: the frozen `tx_id` keeps its shape, but the checked twin used
    /// by acceptance refuses a malformed sig hex typed instead of hashing
    /// empty bytes. For a well-formed sig the two agree byte for byte.
    #[test]
    fn tx_id_checked_refuses_malformed_sig_hex() {
        let seed = [7u8; 32];
        let (sk, pk) = crate::keys::keypair_from_seed(&seed);
        let mut tx = Tx {
            kind: TxKind::Send,
            from: hex(&pk),
            to: hex(&[0u8; 33]),
            amount: 1,
            nonce: 0,
            sig: String::new(),
        };
        tx.sig = hex(&crate::keys::sign_v02(&sk, canonical_preimage(&tx).as_bytes()).unwrap());
        assert_eq!(tx_id_checked(&tx).unwrap(), tx_id(&tx), "valid ids agree");
        for bad in ["zz".to_string(), "abc".to_string(), "0g".repeat(10)] {
            let mut b = tx.clone();
            b.sig = bad.into();
            let err = tx_id_checked(&b).expect_err("malformed sig hex must refuse");
            assert!(err.contains("tx sig hex"), "{err}");
            // the frozen face itself is unchanged (empty-sig hash)
            assert_eq!(tx_id(&b), {
                let mut h = Sha256::new();
                h.update(canonical_preimage(&b).as_bytes());
                hex(&h.finalize())
            });
        }
        println!("==== 单18 REPORT [nc-7-tx-id] checked twin typed, frozen face intact ====");
    }
}
