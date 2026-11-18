// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! D1 state snapshot sync (module-first, 2026-11-18).
//!
//! A snapshot is the full v0.3 consensus state at a CHECKPOINT height
//! (height > 0, height % [`STATE_ROOT_EVERY`] == 0), wrapped in a
//! self-describing envelope whose integrity checksum and canonical encoding
//! are verified fail-closed on load. The anchor that makes a snapshot usable
//! is the checkpoint header's `state_root`: a replica that has accepted a
//! header chain can load a snapshot at the latest checkpoint and replay only
//! the block tail from there, instead of replaying the whole ledger.
//!
//! Trust boundary (honest, echoes D2): the envelope is anchored ONLY by the
//! checkpoint header's state_root. Whoever controls the headers a replica
//! accepts can present a false root, and the snapshot then faithfully
//! reproduces that false state. Snapshots buy sync efficiency and DoS
//! resistance, not additional trust beyond the header chain — v0.3 has no
//! external checkpoint anchoring. Non-checkpoint heights carry no state_root
//! at all, so they are never snapshot points (fail-closed here); they are
//! reachable only by replaying the block tail onto the nearest earlier
//! checkpoint.
//!
//! Envelope layout (all integers little-endian):
//!
//! ```text
//! offset  0   magic   "VSNAP1"           6B
//! offset  6   height  u64                8B
//! offset 14   root    state_root         32B
//! offset 46   plen    payload length     8B
//! offset 54   payload canonical JSON      plen B
//! end-32      sha256(everything above)   32B
//! ```
//!
//! The payload is a canonical JSON rendering of every [`StateV03`] field.
//! Determinism: BTreeMap fields serialize in key order, Vec fields in stored
//! order, so two encodes of the same state are byte-identical. Decode
//! re-encodes what it parsed and requires byte equality with the payload —
//! non-canonical variants (extra keys, wrong key order) are rejected even
//! when their checksum was rebuilt. `state_root_v03` of the decoded state
//! must equal the envelope root; the caller pins the envelope root to the
//! header value via `expected_root`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tnet_core::state_v03::{state_root_v03, StateV03};
use tnet_core::v03::{SealedRange, STATE_ROOT_EVERY};

/// Envelope magic — domain tag + format version in one constant.
pub const SNAPSHOT_MAGIC: [u8; 6] = *b"VSNAP1";

// ---------------- canonical state wire format ----------------

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode_fixed(s: &str, want: usize, what: &str) -> Result<Vec<u8>, String> {
    if s.len() != want * 2 {
        return Err(format!("{what}: hex length {} != {}", s.len(), want * 2));
    }
    let raw = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| format!("{what}: {e}")))
        .collect::<Result<Vec<u8>, String>>()?;
    Ok(raw)
}

fn addr_of_hex(s: &str) -> Result<[u8; 33], String> {
    let b = hex_decode_fixed(s, 33, "address")?;
    let mut a = [0u8; 33];
    a.copy_from_slice(&b);
    Ok(a)
}

fn root_of_hex(s: &str) -> Result<[u8; 32], String> {
    let b = hex_decode_fixed(s, 32, "root")?;
    let mut r = [0u8; 32];
    r.copy_from_slice(&b);
    Ok(r)
}

/// Every [`StateV03`] field, byte slices as strict-length hex. Field order
/// and shape are part of the format: `deny_unknown_fields` plus the
/// canonical re-encode check pin the payload to exactly this rendering.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateWire {
    balances: Vec<(String, u64)>,
    locked: Vec<(String, u64)>,
    /// stored order preserved (state_root sorts a copy internally)
    unlocking: Vec<(String, u64, u64)>,
    pool: u64,
    burned: u64,
    nonces: Vec<(String, u64)>,
    /// entries keep their (credited_height, amount) order per address
    escrow: Vec<(String, Vec<(u64, u64)>)>,
    escrow_claimed: u64,
    escrow_burned: u64,
    coinbase_miner_total: u64,
    coinbase_stake_total: u64,
    pubkeys: Vec<(String, String)>,
    sealed_ranges: Vec<(String, Vec<SealedRangeWire>)>,
    slashed: Vec<(String, (u64, u64))>,
    slashed_double_seal: Vec<(String, (u64, u64))>,
    fee_pool: u64,
    fee_burned_total: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedRangeWire {
    first: u64,
    last: u64,
    root: String,
    count: u32,
    sig: String,
    /// inline pk iff the original seal carried one (carries_pk)
    pk: Option<String>,
}

fn state_to_wire(st: &StateV03) -> StateWire {
    StateWire {
        balances: st.balances.iter().map(|(a, v)| (hex_encode(a), *v)).collect(),
        locked: st.locked.iter().map(|(a, v)| (hex_encode(a), *v)).collect(),
        unlocking: st
            .unlocking
            .iter()
            .map(|(a, v, m)| (hex_encode(a), *v, *m))
            .collect(),
        pool: st.pool,
        burned: st.burned,
        nonces: st.nonces.iter().map(|(a, v)| (hex_encode(a), *v)).collect(),
        escrow: st
            .escrow
            .iter()
            .map(|(a, es)| (hex_encode(a), es.clone()))
            .collect(),
        escrow_claimed: st.escrow_claimed,
        escrow_burned: st.escrow_burned,
        coinbase_miner_total: st.coinbase_miner_total,
        coinbase_stake_total: st.coinbase_stake_total,
        pubkeys: st
            .pubkeys
            .iter()
            .map(|(a, pk)| (hex_encode(a), hex_encode(pk)))
            .collect(),
        sealed_ranges: st
            .sealed_ranges
            .iter()
            .map(|(a, rs)| {
                (
                    hex_encode(a),
                    rs.iter()
                        .map(|r| SealedRangeWire {
                            first: r.first,
                            last: r.last,
                            root: hex_encode(&r.block_root),
                            count: r.count,
                            sig: hex_encode(&r.sig),
                            pk: r.pk.as_deref().map(hex_encode),
                        })
                        .collect(),
                )
            })
            .collect(),
        slashed: st.slashed.iter().map(|(a, v)| (hex_encode(a), *v)).collect(),
        slashed_double_seal: st
            .slashed_double_seal
            .iter()
            .map(|(a, v)| (hex_encode(a), *v))
            .collect(),
        fee_pool: st.fee_pool,
        fee_burned_total: st.fee_burned_total,
    }
}

fn wire_to_state(w: StateWire) -> Result<StateV03, String> {
    fn map33(
        pairs: Vec<(String, u64)>,
        what: &str,
    ) -> Result<std::collections::BTreeMap<[u8; 33], u64>, String> {
        pairs
            .into_iter()
            .map(|(a, v)| Ok((addr_of_hex(&a)?, v)))
            .collect::<Result<std::collections::BTreeMap<[u8; 33], u64>, String>>()
            .map_err(|e: String| format!("{what}: {e}"))
    }
    let mut st = StateV03::default();
    st.balances = map33(w.balances, "balances")?;
    st.locked = map33(w.locked, "locked")?;
    st.nonces = map33(w.nonces, "nonces")?;
    for (a, v, m) in w.unlocking {
        st.unlocking.push((addr_of_hex(&a)?, v, m));
    }
    st.pool = w.pool;
    st.burned = w.burned;
    for (a, entries) in w.escrow {
        st.escrow.insert(addr_of_hex(&a)?, entries);
    }
    st.escrow_claimed = w.escrow_claimed;
    st.escrow_burned = w.escrow_burned;
    st.coinbase_miner_total = w.coinbase_miner_total;
    st.coinbase_stake_total = w.coinbase_stake_total;
    for (a, pk_hex) in w.pubkeys {
        let pk = hex_decode_fixed(&pk_hex, 2592, "pubkey (ML-DSA-87)")?;
        st.pubkeys.insert(addr_of_hex(&a)?, pk);
    }
    for (a, ranges) in w.sealed_ranges {
        let a = addr_of_hex(&a)?;
        let mut out = Vec::with_capacity(ranges.len());
        for r in ranges {
            out.push(SealedRange {
                first: r.first,
                last: r.last,
                block_root: root_of_hex(&r.root)?,
                count: r.count,
                sig: hex_decode_fixed(&r.sig, 4627, "seal signature (ML-DSA-87)")?,
                pk: match r.pk {
                    Some(p) => Some(hex_decode_fixed(&p, 2592, "sealed-range inline pk")?),
                    None => None,
                },
            });
        }
        st.sealed_ranges.insert(a, out);
    }
    for (a, v) in w.slashed {
        st.slashed.insert(addr_of_hex(&a)?, v);
    }
    for (a, v) in w.slashed_double_seal {
        st.slashed_double_seal.insert(addr_of_hex(&a)?, v);
    }
    st.fee_pool = w.fee_pool;
    st.fee_burned_total = w.fee_burned_total;
    Ok(st)
}

// ---------------- envelope ----------------

fn assemble_envelope(height: u64, root: [u8; 32], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(54 + payload.len() + 32);
    out.extend_from_slice(&SNAPSHOT_MAGIC);
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&root);
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(payload);
    let mut h = Sha256::new();
    h.update(&out);
    out.extend_from_slice(&h.finalize());
    out
}

fn canonical_payload(st: &StateV03) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&state_to_wire(st)).map_err(|e| format!("payload serialize: {e}"))
}

/// A decoded, fully verified snapshot: height, the root it is anchored by,
/// and the reconstructed state.
#[derive(Debug)]
pub struct DecodedSnapshot {
    pub height: u64,
    pub state_root: [u8; 32],
    pub state: StateV03,
}

/// Encode the state at a checkpoint height into an envelope. Fails closed
/// for non-checkpoint heights (no header root could anchor them).
pub fn encode_snapshot(height: u64, st: &StateV03) -> Result<Vec<u8>, String> {
    if height == 0 || height % STATE_ROOT_EVERY != 0 {
        return Err(format!(
            "height {height} is not a checkpoint (want > 0, % {STATE_ROOT_EVERY} == 0)"
        ));
    }
    let root = state_root_v03(st);
    let payload = canonical_payload(st)?;
    Ok(assemble_envelope(height, root, &payload))
}

/// Decode + verify an envelope. Checks, in order: shape, magic, checksum,
/// height rule, strict payload parse, canonical re-encode equality,
/// `state_root_v03(state) == root`, and — when supplied — `root ==
/// expected_root` (the replica pins this to the checkpoint header value).
pub fn decode_snapshot(
    bytes: &[u8],
    expected_root: Option<&[u8; 32]>,
) -> Result<DecodedSnapshot, String> {
    if bytes.len() < 54 + 32 {
        return Err(format!("envelope too short: {} bytes", bytes.len()));
    }
    if bytes[..6] != SNAPSHOT_MAGIC {
        return Err("bad magic (not a v1 snapshot envelope)".into());
    }
    let body = &bytes[..bytes.len() - 32];
    let mut h = Sha256::new();
    h.update(body);
    let got = h.finalize();
    if got.as_slice() != &bytes[bytes.len() - 32..] {
        return Err("checksum mismatch (envelope corrupted or truncated)".into());
    }
    let height = u64::from_le_bytes(bytes[6..14].try_into().expect("height 8B"));
    let mut root = [0u8; 32];
    root.copy_from_slice(&bytes[14..46]);
    let plen = u64::from_le_bytes(bytes[46..54].try_into().expect("plen 8B")) as usize;
    if bytes.len() != 54 + plen + 32 {
        return Err(format!(
            "payload length mismatch: declared {plen}, envelope holds {}",
            bytes.len() - 54 - 32
        ));
    }
    if height == 0 || height % STATE_ROOT_EVERY != 0 {
        return Err(format!(
            "envelope height {height} is not a checkpoint (want > 0, % {STATE_ROOT_EVERY} == 0)"
        ));
    }
    let payload = &bytes[54..54 + plen];
    let wire: StateWire =
        serde_json::from_slice(payload).map_err(|e| format!("payload parse: {e}"))?;
    let re = serde_json::to_vec(&wire).map_err(|e| format!("re-encode: {e}"))?;
    if re.as_slice() != payload {
        return Err("payload is not canonical (re-encode differs)".into());
    }
    let state = wire_to_state(wire)?;
    let actual = state_root_v03(&state);
    if actual != root {
        return Err(format!(
            "state root mismatch: envelope says {}, state hashes to {}",
            hex_encode(&root),
            hex_encode(&actual)
        ));
    }
    if let Some(want) = expected_root {
        if *want != root {
            return Err(format!(
                "root is not the pinned header root: want {}, got {}",
                hex_encode(want),
                hex_encode(&root)
            ));
        }
    }
    Ok(DecodedSnapshot {
        height,
        state_root: root,
        state,
    })
}

// ---------------- sync plan ----------------

/// The latest checkpoint height at or below `tip` (0 when tip is below the
/// first checkpoint — no snapshot exists yet, a replica replays everything).
pub fn choose_checkpoint(tip: u64) -> u64 {
    tip - tip % STATE_ROOT_EVERY
}

/// How a replica at 0 reaches `tip`: load a snapshot at `checkpoint_height`
/// (skip when 0), then replay blocks `tail_start..=tip`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncPlan {
    pub checkpoint_height: u64,
    pub tail_start: u64,
    pub tip: u64,
}

pub fn sync_plan(tip: u64) -> SyncPlan {
    let checkpoint_height = choose_checkpoint(tip);
    SyncPlan {
        checkpoint_height,
        tail_start: if tip == 0 { 0 } else { checkpoint_height + 1 },
        tip,
    }
}

// ---------------- tests ----------------

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(tag: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        a[1] = tag;
        a
    }

    fn pk(tag: u8) -> Vec<u8> {
        vec![tag; 2592]
    }

    /// A state touching every component, stored order deliberately not the
    /// sorted order (state_root sorts a copy; the wire preserves storage).
    fn rich_state() -> StateV03 {
        let mut st = StateV03::default();
        st.balances.insert(addr(1), 111);
        st.balances.insert(addr(2), 222);
        st.locked.insert(addr(1), 33);
        st.unlocking.push((addr(2), 44, 900));
        st.unlocking.push((addr(1), 10, 800));
        st.pool = 55;
        st.burned = 6;
        st.nonces.insert(addr(1), 3);
        st.escrow.insert(addr(1), vec![(100, 700), (101, 800)]);
        st.escrow.insert(addr(2), vec![(102, 900)]);
        st.escrow_claimed = 7;
        st.escrow_burned = 8;
        st.coinbase_miner_total = 9;
        st.coinbase_stake_total = 10;
        st.pubkeys.insert(addr(1), pk(0xaa));
        st.sealed_ranges.insert(
            addr(1),
            vec![SealedRange {
                first: 1,
                last: 4,
                block_root: [9u8; 32],
                count: 4,
                sig: vec![7u8; 4627],
                pk: Some(pk(0xbb)),
            }],
        );
        st.sealed_ranges.insert(
            addr(2),
            vec![SealedRange {
                first: 5,
                last: 9,
                block_root: [8u8; 32],
                count: 5,
                sig: vec![6u8; 4627],
                pk: None,
            }],
        );
        st.slashed.insert(addr(2), (12, 100));
        st.slashed_double_seal.insert(addr(3), (50, 12345));
        st
    }

    #[test]
    fn roundtrip_preserves_every_field() {
        let st = rich_state();
        let enc = encode_snapshot(50, &st).expect("encode");
        let dec = decode_snapshot(&enc, None).expect("decode");
        assert_eq!(dec.height, 50);
        assert_eq!(dec.state_root, state_root_v03(&st));
        assert_eq!(dec.state, st, "all 17 fields must survive the roundtrip");
        // deterministic: a second encode is byte-identical
        assert_eq!(encode_snapshot(50, &st).expect("encode 2"), enc);
    }

    #[test]
    fn expected_root_pin_is_enforced() {
        let st = rich_state();
        let enc = encode_snapshot(100, &st).expect("encode");
        decode_snapshot(&enc, Some(&state_root_v03(&st))).expect("pinned ok");
        let mut wrong = state_root_v03(&st);
        wrong[0] ^= 0xff;
        let err = decode_snapshot(&enc, Some(&wrong)).unwrap_err();
        assert!(err.contains("pinned header root"), "got: {err}");
    }

    #[test]
    fn tampered_payload_fails_checksum() {
        let st = rich_state();
        let mut enc = encode_snapshot(50, &st).expect("encode");
        let last = enc.len() - 1;
        enc[last - 32] ^= 0x01; // flip one payload byte, keep the checksum
        let err = decode_snapshot(&enc, None).unwrap_err();
        assert!(err.contains("checksum"), "got: {err}");
    }

    #[test]
    fn shape_fails_closed() {
        let st = rich_state();
        let enc = encode_snapshot(50, &st).expect("encode");
        assert!(decode_snapshot(&enc[..enc.len() - 1], None).is_err(), "truncated");
        assert!(decode_snapshot(&[], None).is_err(), "empty");
        let mut magic = enc.clone();
        magic[0] = b'X';
        assert!(decode_snapshot(&magic, None).is_err(), "bad magic");
        // non-checkpoint height: encode refuses outright
        assert!(encode_snapshot(47, &st).is_err());
        assert!(encode_snapshot(0, &st).is_err());
        // hand-built envelope with a VALID checksum but height 47: decode refuses
        let payload = canonical_payload(&st).expect("payload");
        let raw = assemble_envelope(47, state_root_v03(&st), &payload);
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("not a checkpoint"), "got: {err}");
    }

    #[test]
    fn non_canonical_payload_is_rejected_even_with_valid_checksum() {
        let st = rich_state();
        let payload = canonical_payload(&st).expect("payload");
        // inject an extra key: canonical re-encode equality must reject it
        let tampered = payload.clone();
        let cut = tampered.len() - 1; // before the final '}'
        let extra = br#","zzz_extra":1}"#;
        let mut patched = tampered[..cut].to_vec();
        patched.extend_from_slice(extra);
        let raw = assemble_envelope(50, state_root_v03(&st), &patched);
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(
            err.contains("canonical") || err.contains("parse"),
            "got: {err}"
        );
    }

    #[test]
    fn sync_plan_table() {
        assert_eq!(choose_checkpoint(0), 0);
        assert_eq!(choose_checkpoint(49), 0);
        assert_eq!(choose_checkpoint(50), 50);
        assert_eq!(choose_checkpoint(231), 200);
        assert_eq!(
            sync_plan(231),
            SyncPlan {
                checkpoint_height: 200,
                tail_start: 201,
                tip: 231
            }
        );
        // below the first checkpoint: full replay, no snapshot
        assert_eq!(
            sync_plan(49),
            SyncPlan {
                checkpoint_height: 0,
                tail_start: 1,
                tip: 49
            }
        );
        assert_eq!(
            sync_plan(0),
            SyncPlan {
                checkpoint_height: 0,
                tail_start: 0,
                tip: 0
            }
        );
    }
}
