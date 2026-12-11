//! wire — transport encoding layer (v0.2.1). The internal representation is always
//! lowercase hex; on the JSON wire format, the ML-DSA-sized fields (Tx.from/sig,
//! Block.miner_pk/sig) travel as base64:
//! a 4627B signature = 9254 hex chars -> 6172 base64 chars (-33% line width);
//! a 2592B public key = 5184 -> 3456. 64-char hash fields (seed/prev/tx_root/...)
//! do not use this layer.
//!
//! FROZEN AUDIT SURFACE: the v0.2 dev node was retired (2026-11-20); this
//! encoding layer stays for frozen-chain tooling (vidi-index / vidi-sdk
//! v0.2 builders) — byte format never changes (bit-exact replay).
//!
//! Fully decoupled from the consensus byte surface — hashing and signing all consume
//! the internal hex form:
//! - block hash = sha256(canonical KV-LF) (lib.rs)
//! - tx_id = sha256(canonical_with_sig) (tx.rs)
//! - signatures = canonical_preimage bytes (tx.rs, scheme-bound; see keys::scheme_lens)
//!   so changing the wire encoding changes no hash, signature, or chain continuity.
//!
//! Dual-read migration: deserialization accepts hex (legacy ledgers, old nodes) or
//! base64 (new wire format), always normalized to hex internally. Discriminator:
//! even length and all [0-9a-f] -> hex, otherwise base64 (the probability that a
//! random 4627B signature happens to be pure hex is about (16/64)^6172 — statistically zero).
//! base64 = RFC 4648 standard alphabet + padding, hand-rolled in this module with
//! zero dependencies.

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    for chunk in b.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[(n >> 18 & 63) as usize] as char);
        out.push(TBL[(n >> 12 & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TBL[(n >> 6 & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TBL[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    let (body, pad) = match s.find('=') {
        Some(i) => (&s[..i], &s[i..]),
        None => (s, ""),
    };
    if !pad.is_empty()
        && (pad.len() > 2 || !pad.chars().all(|c| c == '=') || (body.len() + pad.len()) % 4 != 0)
    {
        return Err("invalid base64 padding".into());
    }
    if body.len() % 4 == 1 {
        return Err("invalid base64 length (remainder 1 mod 4)".into());
    }
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity(body.len() / 4 * 3);
    for c in body.chars() {
        let v = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32 + 26,
            '0'..='9' => c as u32 - '0' as u32 + 52,
            '+' => 62,
            '/' => 63,
            _ => return Err(format!("invalid base64 char: {c}")),
        };
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    // fail-closed: the trailing leftover bits of a canonical encoding must be 0
    if bits > 0 && (acc & ((1u32 << bits) - 1)) != 0 {
        return Err("nonzero trailing leftover base64 bits".into());
    }
    Ok(out)
}

fn is_lower_hex(s: &str) -> bool {
    s.len().is_multiple_of(2) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Wire text -> internal hex (dual-read migration entry point).
pub fn wire_from_text(s: &str) -> Result<String, String> {
    if is_lower_hex(s) {
        return Ok(s.to_string());
    }
    Ok(crate::tx::hex(&b64_decode(s)?))
}

/// serde field attribute: serialize = base64; deserialize = hex|base64 dual-read,
/// normalized to hex.
/// Internal values must always be valid hex (invariant; violations fail closed with a
/// serialization-time error).
pub mod hex_or_b64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &str, s: S) -> Result<S::Ok, S::Error> {
        let bytes = crate::tx::hex_to_bytes(v).map_err(serde::ser::Error::custom)?;
        s.serialize_str(&super::b64_encode(&bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
        let s = String::deserialize(d)?;
        super::wire_from_text(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64_rfc4648_vectors() {
        let cases: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ];
        for (input, want) in cases {
            assert_eq!(&b64_encode(input), want);
            assert_eq!(b64_decode(want).unwrap(), *input);
        }
    }

    #[test]
    fn b64_roundtrip_ml_dsa_sizes() {
        for n in [1usize, 2, 3, 2592, 4627] {
            let v: Vec<u8> = (0..n).map(|i: usize| (i * 7 + 13) as u8).collect();
            let enc = b64_encode(&v);
            assert_eq!(enc.len(), n.div_ceil(3) * 4);
            assert_eq!(b64_decode(&enc).unwrap(), v);
        }
    }

    #[test]
    fn b64_fail_closed() {
        assert!(b64_decode("ab!c").is_err()); // invalid char
        assert!(b64_decode("Z=Z=").is_err()); // padding not at the end
        assert!(b64_decode("Zm9vYg=").is_err()); // invalid padding length
        assert!(b64_decode("Zg=b").is_err()); // body after padding
        assert!(b64_decode("abcde").is_err()); // remainder 1 mod 4 (invalid length)
        assert!(b64_decode("Zg9").is_err()); // nonzero trailing leftover bits (g=32: 011001 already consumed, leftover 001 nonzero)
    }

    #[test]
    fn wire_from_text_dual_read() {
        // legacy hex passes through as-is
        assert_eq!(wire_from_text("aabb").unwrap(), "aabb");
        // base64 -> hex
        assert_eq!(wire_from_text("q80=").unwrap(), crate::tx::hex(b"\xab\xcd"));
        // empty string (unsigned field) works on both paths
        assert_eq!(wire_from_text("").unwrap(), "");
        // garbage fails closed
        assert!(wire_from_text("no!").is_err());
    }

    /// Bidirectional KAT for the new wire format (base64) and the legacy format (hex):
    /// serde roundtrip + hash preservation.
    #[test]
    fn tx_serde_b64_wire_and_legacy_hex() {
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let (sk, pk) = crate::keys::keypair_from_seed(&seed);
        let mut tx = crate::tx::Tx {
            kind: crate::tx::TxKind::Lock,
            from: crate::tx::hex(&pk),
            to: String::new(),
            amount: 5,
            nonce: 1,
            sig: String::new(),
        };
        tx.sig = crate::tx::hex(
            &crate::keys::sign_v02(&sk, crate::tx::canonical_preimage(&tx).as_bytes()).unwrap(),
        );
        // new wire format: pk hex never hits the wire, base64 does; lossless roundtrip
        let j = serde_json::to_string(&tx).unwrap();
        assert!(!j.contains(&tx.from));
        assert!(j.contains(&b64_encode(&pk)));
        let back: crate::tx::Tx = serde_json::from_str(&j).unwrap();
        assert_eq!(back, tx);
        // legacy format (old nodes/old ledgers): hex accepted as-is, equal after normalization
        let j_hex = format!(
            r#"{{"type":"lock","from":"{}","amount":5,"nonce":1,"sig":"{}"}}"#,
            tx.from, tx.sig
        );
        let back2: crate::tx::Tx = serde_json::from_str(&j_hex).unwrap();
        assert_eq!(back2, tx);
        // preimage unaffected by the wire encoding (signature stays replayable)
        assert_eq!(
            crate::tx::canonical_preimage(&back),
            crate::tx::canonical_preimage(&tx)
        );
    }

    #[test]
    fn block_serde_preserves_hash_and_dual_read() {
        let blk = crate::Block {
            height: 3,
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
            miner: "66".repeat(32),
            coinbase_miner: 350,
            coinbase_stake: 150,
            txs: vec![],
            tx_root: String::new(),
            miner_pk: "ab".repeat(1296),
            sig: "cd".repeat(2313), // wire layer is size-agnostic; near-real sizes for realism
        };
        let h = crate::block_hash(&blk);
        // new wire format: miner_pk/sig travel as base64
        let j = serde_json::to_string(&blk).unwrap();
        assert!(!j.contains(&blk.miner_pk));
        assert!(j.contains(&b64_encode(
            &crate::tx::hex_to_bytes(&blk.miner_pk).unwrap()
        )));
        let back: crate::Block = serde_json::from_str(&j).unwrap();
        assert_eq!(back, blk);
        assert_eq!(crate::block_hash(&back), h); // encoding never touches the consensus byte surface
                                                 // legacy format (hex ledger rows written by old nodes) accepted as-is; missing miner_pk/sig also accepted
        let legacy = serde_json::json!({
            "height": blk.height, "prev": blk.prev, "ts": blk.ts, "bits": blk.bits,
            "unit": {"seed": blk.unit.seed, "nonce": blk.unit.nonce,
                     "prompt_sha": blk.unit.prompt_sha, "toks": blk.unit.toks,
                     "logits_digest": blk.unit.logits_digest, "pow_digest": blk.unit.pow_digest},
            "miner": blk.miner, "coinbase_miner": blk.coinbase_miner,
            "coinbase_stake": blk.coinbase_stake,
            "miner_pk": blk.miner_pk, "sig": blk.sig
        });
        let b2: crate::Block = serde_json::from_value(legacy).unwrap();
        assert_eq!(b2, blk);
        assert_eq!(crate::block_hash(&b2), h);
    }
}
