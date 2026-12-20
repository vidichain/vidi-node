// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Promotion (2026-11-20): the three registry gap rules become scripted
//! coverage. The standing lesson: random fuzzing finds crashes, scripted
//! attacks find MISSING rules — "any Err counts" is still the random caliber.
//! Every case here is built from FIXED literal bytes and pins its exact
//! error substring / verdict, measured against the codec source
//! (v03.rs decoders, wire_bin.rs unframe/hello_decode, validate_seal).
//!
//! Covers:
//! * `decoder_hostile_shapes_are_typed` — R-DEC-NOPANIC
//! * `wire_hostile_shapes_are_typed`    — R-WIRE-NOPANIC
//! * `seal_horizon_scripted_cases`      — R-SEAL-HORIZON
//!
//! The generated sweeps (s1_fuzz_*) stay in the registry as random depth;
//! they are depth, never rule coverage.

use sha2::{Digest, Sha256};
use tnet_core::keys;
use tnet_core::v03::{
    addr_bytes_of_pk, assemble_block, decode_block_v03, decode_seal_v03, decode_tx_v03,
    encode_block_v03, merkle_root, seal_leaf, sign_seal, validate_seal, AssembleParams, BodyV03,
    SealCtx, SealV03, SealVerdict, TX_KIND_BATCH, TX_KIND_SEND, TX_MAX_BYTES,
};
use tnet_core::wire_bin::{frame, hello_decode, unframe, PROTOCOL_VERSION};

// ---------------- helpers ----------------

/// LEB128 (the Writer::varint shortest form).
fn vb(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return out;
        }
        out.push(b | 0x80);
    }
}

fn pin_err(name: &str, got: Result<impl std::fmt::Debug, String>, needle: &str) {
    match got {
        Ok(v) => panic!("{name}: expected Err containing {needle:?}, got Ok({v:?})"),
        Err(e) => assert!(
            e.contains(needle),
            "{name}: error {e:?} does not contain the pinned substring {needle:?}"
        ),
    }
}

fn addr33(first: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = first;
    a
}

// ---------------- 1. decoders (R-DEC-NOPANIC) ----------------

/// Minimal well-formed SEND tx body (71B): kind + from + nonce + fee +
/// out_count + to + amount — the substrate for witness-segment attacks.
fn send_body() -> Vec<u8> {
    let mut b = Vec::new();
    b.push(TX_KIND_SEND);
    b.extend_from_slice(&addr33(0x01));
    b.push(0x00); // nonce
    b.push(0x00); // fee
    b.push(0x01); // out_count = 1
    b.extend_from_slice(&addr33(0x01)); // to
    b.push(0x00); // amount
    b
}

#[test]
fn decoder_hostile_shapes_are_typed() {
    // ---- decode_tx_v03 ----
    pin_err(
        "tx empty buf",
        decode_tx_v03(&[]),
        "truncated tx body_len: need 1B at 0, have 0",
    );

    pin_err(
        "tx 1B body_len=0 truncated kind",
        decode_tx_v03(&[0x00]),
        "truncated tx kind: need 1B at 0, have 0",
    );

    pin_err(
        "tx body_len lie truncated body",
        decode_tx_v03(&[100, 0x02]),
        "truncated tx body: need 100B at 1, have 1",
    );

    pin_err(
        "tx body_len u64::MAX length overflow",
        decode_tx_v03(&vb(u64::MAX)),
        "length overflow: pos 10 + 18446744073709551615B for tx body",
    );

    pin_err(
        "tx body_len non-canonical varint",
        decode_tx_v03(&[0x80, 0x00]),
        "varint tx body_len: non-canonical encoding (2B for value 0)",
    );

    // unknown kind: kind + 33B from + nonce + fee, then the kind match fires
    let mut unknown_kind = vec![0x7F];
    unknown_kind.extend_from_slice(&addr33(0x01));
    unknown_kind.push(0x00);
    unknown_kind.push(0x00);
    let mut buf = vb(unknown_kind.len() as u64);
    buf.extend_from_slice(&unknown_kind);
    pin_err(
        "tx unknown kind fail-closed",
        decode_tx_v03(&buf),
        "tx kind 127 is not defined on the v0.3 face (fail-closed)",
    );

    // from ver byte: kind + bad-ver from; the ver check fires right after take
    let mut bad_from = vec![TX_KIND_SEND, 0x02];
    bad_from.extend_from_slice(&[0u8; 32]);
    let mut buf = vb(bad_from.len() as u64);
    buf.extend_from_slice(&bad_from);
    pin_err(
        "tx from ver byte fail-closed",
        decode_tx_v03(&buf),
        "tx from address ver byte != 0x01 (fail-closed)",
    );

    // send out_count lie: kind + good from + nonce + fee + out_count=2
    let mut out_lie = vec![TX_KIND_SEND];
    out_lie.extend_from_slice(&addr33(0x01));
    out_lie.push(0x00);
    out_lie.push(0x00);
    out_lie.push(0x02);
    let mut buf = vb(out_lie.len() as u64);
    buf.extend_from_slice(&out_lie);
    pin_err(
        "tx send out_count lie",
        decode_tx_v03(&buf),
        "send out_count must be 1, got 2",
    );

    // send to ver byte: full prefix + out_count=1 + bad-ver to
    let mut bad_to = vec![TX_KIND_SEND];
    bad_to.extend_from_slice(&addr33(0x01));
    bad_to.push(0x00);
    bad_to.push(0x00);
    bad_to.push(0x01);
    bad_to.push(0x09);
    bad_to.extend_from_slice(&[0u8; 32]);
    let mut buf = vb(bad_to.len() as u64);
    buf.extend_from_slice(&bad_to);
    pin_err(
        "tx send to ver byte fail-closed",
        decode_tx_v03(&buf),
        "tx to address ver byte != 0x01 (fail-closed)",
    );

    // batch op_count=0
    let mut batch0 = vec![TX_KIND_BATCH];
    batch0.extend_from_slice(&addr33(0x01));
    batch0.push(0x00);
    batch0.push(0x00);
    batch0.push(0x00); // op_count = 0
    let mut buf = vb(batch0.len() as u64);
    buf.extend_from_slice(&batch0);
    pin_err(
        "tx batch op_count=0",
        decode_tx_v03(&buf),
        "batch op_count 0 outside 1..=256",
    );

    // batch op kind undefined
    let mut batch_bad_op = vec![TX_KIND_BATCH];
    batch_bad_op.extend_from_slice(&addr33(0x01));
    batch_bad_op.push(0x00);
    batch_bad_op.push(0x00);
    batch_bad_op.push(0x01); // op_count = 1
    batch_bad_op.push(0x09); // op kind 9
    let mut buf = vb(batch_bad_op.len() as u64);
    buf.extend_from_slice(&batch_bad_op);
    pin_err(
        "tx batch op kind undefined",
        decode_tx_v03(&buf),
        "batch op kind 9 undefined (fail-closed)",
    );

    // witness segment: body parses, then witness_len lies past usize arithmetic
    let body = send_body();
    let mut buf = vb(body.len() as u64);
    buf.extend_from_slice(&body);
    buf.extend_from_slice(&vb(u64::MAX));
    pin_err(
        "tx witness u64::MAX length overflow",
        decode_tx_v03(&buf),
        "length overflow: pos 82 + 18446744073709551615B for tx witness",
    );

    // witness parses but the signature cannot fit
    let mut buf = vb(body.len() as u64);
    buf.extend_from_slice(&body);
    buf.push(0x01); // witness_len = 1
    buf.push(0x00); // pk_flag = none
    pin_err(
        "tx sig truncation in witness",
        decode_tx_v03(&buf),
        "truncated tx sig: need 4627B at 1, have 0",
    );

    // full minimal tx (empty-pk witness + 4627B zero sig) + one trailing byte
    let witness_len = 1 + keys::SIG_LEN;
    let mut buf = vb(body.len() as u64);
    buf.extend_from_slice(&body);
    buf.extend_from_slice(&vb(witness_len as u64));
    buf.push(0x00);
    buf.extend_from_slice(&vec![0u8; keys::SIG_LEN]);
    buf.push(0xFF);
    let total = buf.len();
    pin_err(
        "tx trailing bytes",
        decode_tx_v03(&buf),
        &format!("trailing bytes: 1 of {total} unconsumed"),
    );

    // transport cap fires before any parsing
    let big = vec![0u8; TX_MAX_BYTES + 1];
    pin_err(
        "tx TX_MAX_BYTES cap",
        decode_tx_v03(&big),
        &format!("tx wire {}B exceeds TX_MAX_BYTES={TX_MAX_BYTES}", big.len()),
    );

    // ---- decode_seal_v03 ----
    pin_err(
        "seal empty buf",
        decode_seal_v03(&[]),
        "truncated seal flags: need 1B at 0, have 0",
    );

    pin_err(
        "seal unknown flag bits",
        decode_seal_v03(&[0x02]),
        "unknown seal flag bits: 0x2",
    );

    pin_err(
        "seal miner truncation",
        decode_seal_v03(&[0x00, 0x01, 0x02, 0x03]),
        "truncated seal miner: need 33B at 1, have 3",
    );

    let mut bad_miner = vec![0x00u8, 0x02];
    bad_miner.extend_from_slice(&[0u8; 32]);
    pin_err(
        "seal miner ver byte fail-closed",
        decode_seal_v03(&bad_miner),
        "seal miner address ver byte != 0x01 (fail-closed)",
    );

    pin_err(
        "seal first-height truncation",
        decode_seal_v03(&{
            let mut b = vec![0x00u8];
            b.extend_from_slice(&addr33(0x01));
            b
        }),
        "truncated seal first: need 1B at 34, have 0",
    );

    pin_err(
        "seal non-canonical height varint",
        decode_seal_v03(&{
            let mut b = vec![0x00u8];
            b.extend_from_slice(&addr33(0x01));
            b.push(0x80);
            b.push(0x00);
            b
        }),
        "varint seal first: non-canonical encoding (2B for value 0)",
    );

    pin_err(
        "seal count exceeds u32",
        decode_seal_v03(&{
            let mut b = vec![0x00u8];
            b.extend_from_slice(&addr33(0x01));
            b.push(0x01); // first = 1
            b.push(0x01); // last = 1
            b.extend_from_slice(&vb(1u64 << 32)); // count = 2^32
            b
        }),
        "seal count exceeds u32",
    );

    pin_err(
        "seal block_root truncation",
        decode_seal_v03(&{
            let mut b = vec![0x00u8];
            b.extend_from_slice(&addr33(0x01));
            b.push(0x01);
            b.push(0x01);
            b.push(0x01); // count = 1
            b
        }),
        "truncated seal block_root: need 32B at 37, have 0",
    );

    pin_err(
        "seal sig truncation (no pk)",
        decode_seal_v03(&{
            let mut b = vec![0x00u8];
            b.extend_from_slice(&addr33(0x01));
            b.push(0x01);
            b.push(0x01);
            b.push(0x01);
            b.extend_from_slice(&[0u8; 32]);
            b
        }),
        "truncated seal sig: need 4627B at 69, have 0",
    );

    pin_err(
        "seal pk truncation (carries_pk)",
        decode_seal_v03(&{
            let mut b = vec![0x01u8];
            b.extend_from_slice(&addr33(0x01));
            b.push(0x01);
            b.push(0x01);
            b.push(0x01);
            b.extend_from_slice(&[0u8; 32]);
            b
        }),
        "truncated seal pk: need 2592B at 69, have 0",
    );

    pin_err(
        "seal trailing bytes",
        decode_seal_v03(&{
            let mut b = vec![0x00u8];
            b.extend_from_slice(&addr33(0x01));
            b.push(0x01);
            b.push(0x01);
            b.push(0x01);
            b.extend_from_slice(&[0u8; 32]);
            b.extend_from_slice(&vec![0u8; keys::SIG_LEN]);
            b.push(0x7F);
            b
        }),
        "trailing bytes: 1 of 4697 unconsumed",
    );

    let big = vec![0u8; tnet_core::v03::SEAL_MAX_BYTES + 1];
    pin_err(
        "seal SEAL_MAX_BYTES cap",
        decode_seal_v03(&big),
        &format!(
            "seal wire {}B exceeds SEAL_MAX_BYTES={}",
            big.len(),
            tnet_core::v03::SEAL_MAX_BYTES
        ),
    );

    // ---- decode_block_v03 (mutations over a real assembled block) ----
    let block = assemble_block(
        &AssembleParams {
            height: 1,
            prev: [0u8; 32],
            ts: 1,
            bits: 200,
            miner: addr33(0x01),
            state_root: None,
            base_fee: 0,
            fee_burned: 0,
        },
        &BodyV03 {
            service_vouches: vec![],
            seal_votes: vec![],
            txs: vec![],
            seals: vec![],
            vouches: vec![],
        },
    )
    .expect("assemble empty block");
    let face = encode_block_v03(&block).expect("encode empty block");

    // parse the face back into parts: vb(hlen) || header || body_id || vb(blen) || body
    fn read_vb(buf: &[u8]) -> (u64, usize) {
        let mut v = 0u64;
        let mut shift = 0u32;
        for (i, b) in buf.iter().enumerate() {
            v |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return (v, i + 1);
            }
            shift += 7;
        }
        panic!("unterminated varint in face header");
    }
    let (hlen, hn) = read_vb(&face);
    let header: Vec<u8> = face[hn..hn + hlen as usize].to_vec();
    let p = hn + hlen as usize;
    let body_id: [u8; 32] = face[p..p + 32].try_into().unwrap();
    let p2 = p + 32;
    let (blen, bn) = read_vb(&face[p2..]);
    let body: Vec<u8> = face[p2 + bn..p2 + bn + blen as usize].to_vec();
    let rebuild = |header: &[u8], body_id: &[u8; 32], body: &[u8]| -> Vec<u8> {
        let mut f = vb(header.len() as u64);
        f.extend_from_slice(header);
        f.extend_from_slice(body_id);
        f.extend_from_slice(&vb(body.len() as u64));
        f.extend_from_slice(body);
        f
    };

    // oversize transport cap
    let big = vec![0u8; tnet_core::v03::MAX_BLOCK_BYTES + tnet_core::v03::HEADER_MAX_BYTES + 33];
    pin_err(
        "block oversize wire cap",
        decode_block_v03(&big),
        "block wire form exceeds size caps (fail-closed)",
    );

    // block-level caps fire BEFORE take, so u64::MAX lengths are rejected by
    // the cap (the checked_add overflow branch in take is defense-in-depth,
    // unreachable from the block wire — the reachable ones live in the tx
    // body/witness takes above)
    pin_err(
        "block header_len u64::MAX exceeds cap",
        decode_block_v03(&vb(u64::MAX)),
        &format!(
            "header_len {} exceeds HEADER_MAX_BYTES={}",
            u64::MAX,
            tnet_core::v03::HEADER_MAX_BYTES
        ),
    );

    let mut buf = vb((tnet_core::v03::HEADER_MAX_BYTES + 1) as u64);
    buf.extend_from_slice(&[0u8; 16]);
    pin_err(
        "block header_len exceeds cap",
        decode_block_v03(&buf),
        &format!(
            "header_len {} exceeds HEADER_MAX_BYTES={}",
            tnet_core::v03::HEADER_MAX_BYTES + 1,
            tnet_core::v03::HEADER_MAX_BYTES
        ),
    );

    pin_err(
        "block header truncation",
        decode_block_v03(&{
            let mut b = vb(500u64);
            b.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
            b
        }),
        "truncated header: need 500B at 2, have 3",
    );

    // version byte flip (header[0])
    let mut hdr = header.clone();
    hdr[0] = 0xFF;
    pin_err(
        "block version byte fail-closed",
        decode_block_v03(&rebuild(&hdr, &body_id, &body)),
        "block version 255 != 3 (fail-closed)",
    );

    // chain_id lie (header[1]) — the lie is the build's id + 1 so the drill
    // survives an identity flip (mainnet today: 3 vs 2)
    let mut hdr = header.clone();
    let wrong = tnet_core::keys::CHAIN_ID as u8 + 1;
    hdr[1] = wrong;
    pin_err(
        "block chain_id lie fail-closed",
        decode_block_v03(&rebuild(&hdr, &body_id, &body)),
        &format!(
            "chain_id {wrong} != {} (fail-closed)",
            tnet_core::keys::CHAIN_ID
        ),
    );

    // chain_id non-canonical varint (header grows by one byte; rebuild handles it)
    let mut hdr = header.clone();
    hdr[1] = 0x80;
    hdr.insert(2, 0x00);
    pin_err(
        "block chain_id non-canonical varint",
        decode_block_v03(&rebuild(&hdr, &body_id, &body)),
        "varint chain_id: non-canonical encoding (2B for value 0)",
    );

    // body_id flip
    let mut id = body_id;
    id[0] ^= 0xFF;
    pin_err(
        "block body_id mismatch",
        decode_block_v03(&rebuild(&header, &id, &body)),
        "body_id mismatch (body does not match its digest)",
    );

    // body_len: same cap-first ordering
    let mut f = vb(header.len() as u64);
    f.extend_from_slice(&header);
    f.extend_from_slice(&body_id);
    f.extend_from_slice(&vb(u64::MAX));
    pin_err(
        "block body_len u64::MAX exceeds cap",
        decode_block_v03(&f),
        &format!(
            "body_len {} exceeds MAX_BLOCK_BYTES={}",
            u64::MAX,
            tnet_core::v03::MAX_BLOCK_BYTES
        ),
    );

    // body truncation
    let mut f = vb(header.len() as u64);
    f.extend_from_slice(&header);
    f.extend_from_slice(&body_id);
    f.extend_from_slice(&[0xF4, 0x03]); // vb(500)
    let pos = f.len() as u64;
    f.push(0x00);
    pin_err(
        "block body truncation",
        decode_block_v03(&f),
        &format!("truncated body: need 500B at {pos}, have 1"),
    );

    // trailing byte after the body
    let mut f = rebuild(&header, &body_id, &body);
    f.push(0xFF);
    pin_err(
        "block trailing bytes",
        decode_block_v03(&f),
        &format!("trailing bytes: 1 of {} unconsumed", f.len()),
    );

    // the three body-count lies against the empty header counts — the body
    // must carry its OWN consistent body_id or the digest gate fires first
    let id_of = |b: &[u8]| -> [u8; 32] { Sha256::digest(b).into() };
    pin_err(
        "block tx count mismatch",
        decode_block_v03(&rebuild(&header, &id_of(&[1, 0, 0]), &[1, 0, 0])),
        "tx count mismatch header=0 body=1",
    );
    pin_err(
        "block seals count mismatch",
        decode_block_v03(&rebuild(&header, &id_of(&[0, 1, 0]), &[0, 1, 0])),
        "seals count mismatch header=0 body=1",
    );
    pin_err(
        "block vouches count mismatch",
        decode_block_v03(&rebuild(&header, &id_of(&[0, 0, 1]), &[0, 0, 1])),
        "vouches count mismatch header=0 body=1",
    );
}

// ---------------- 2. wire layer (R-WIRE-NOPANIC) ----------------

#[test]
fn wire_hostile_shapes_are_typed() {
    fn wf(b: &[u8]) -> Result<(u8, u8, &[u8]), String> {
        unframe(b).map_err(|e| e.to_string())
    }

    pin_err("unframe empty buf", wf(&[]), "frame shorter than header");
    pin_err(
        "unframe 5B shorter than header",
        wf(&[0u8; 5]),
        "frame shorter than header",
    );
    pin_err(
        "unframe declared len 0 out of range",
        wf(&[0, 0, 0, 0, 1, 1]),
        "frame length 0 out of range",
    );
    pin_err(
        "unframe declared len 1 out of range",
        wf(&[1, 0, 0, 0, 1, 1]),
        "frame length 1 out of range",
    );
    pin_err(
        "unframe declared len u32::MAX out of range",
        wf(&[0xFF, 0xFF, 0xFF, 0xFF, 1, 1]),
        "frame length 4294967295 out of range",
    );
    pin_err(
        "unframe declared 2 actual 3 mismatch",
        wf(&[2, 0, 0, 0, 1, 1, 0]),
        "frame length mismatch: declared 2, got 3",
    );
    pin_err(
        "unframe declared 100 actual 2 mismatch",
        wf(&[100, 0, 0, 0, 1, 1]),
        "frame length mismatch: declared 100, got 2",
    );
    pin_err(
        "unframe version byte 0 fail-closed",
        wf(&[2, 0, 0, 0, 0x00, 5]),
        // the pinned vintage rides the shipped constant (the wire stepped
        // to the draw vintage in the pin commit), so a future fire moves
        // the needle automatically
        &format!("protocol version 0 != {PROTOCOL_VERSION}"),
    );
    pin_err(
        "unframe version byte 0xFF fail-closed",
        wf(&[2, 0, 0, 0, 0xFF, 5]),
        &format!("protocol version 255 != {PROTOCOL_VERSION}"),
    );

    // honest pins: the parser accepts exactly what it should (the frame
    // protocol version rides the shipped PROTOCOL_VERSION constant)
    let (ver, mtype, payload) = wf(&[2, 0, 0, 0, PROTOCOL_VERSION, 5]).expect("minimal frame");
    assert_eq!(
        (ver, mtype, payload),
        (PROTOCOL_VERSION, 5, &[][..]),
        "unframe minimal valid frame empty payload"
    );
    let f42 = frame(42, &[0xAA]);
    let (ver, mtype, payload) = wf(&f42).expect("unknown mtype frame");
    assert_eq!(
        (ver, mtype, payload),
        (PROTOCOL_VERSION, 42, &[0xAA][..]),
        "unframe unknown mtype passes wire layer (session drops it, R-SESSION-IGNORE)"
    );
    let f8 = frame(8, &[1, 2, 3]);
    let (ver, mtype, payload) = wf(&f8).expect("BLKS frame");
    assert_eq!(
        (ver, mtype, payload),
        (PROTOCOL_VERSION, 8, &[1, 2, 3][..]),
        "unframe honest BLKS frame"
    );

    fn hf(b: &[u8]) -> Result<(u64, u8, u8), String> {
        hello_decode(b).map_err(|e| e.to_string())
    }
    pin_err(
        "hello empty payload",
        hf(&[]),
        "truncated hello chain_id: need 1B at 0, have 0",
    );
    pin_err(
        "hello chain_id truncated varint",
        hf(&[0x80]),
        "truncated hello chain_id: need 1B at 1, have 0",
    );
    pin_err(
        "hello chain_id non-canonical",
        hf(&[0x80, 0x00]),
        "varint hello chain_id: non-canonical encoding (2B for value 0)",
    );
    pin_err(
        "hello chain_id too long",
        hf(&[
            0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00,
        ]),
        "varint hello chain_id: exceeds u64",
    );
    // u64::MAX chain_id is canonical (10B); the NEXT field is then missing
    pin_err(
        "hello u64::MAX chain_id then missing wire version",
        hf(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01]),
        "truncated hello wire version: need 1B at 10, have 0",
    );
    pin_err(
        "hello wire version truncation",
        hf(&[0x01]),
        "truncated hello wire version: need 1B at 1, have 0",
    );
    pin_err(
        "hello role truncation",
        hf(&[0x01, 0x01]),
        "truncated hello role: need 1B at 2, have 0",
    );
    pin_err(
        "hello trailing byte",
        hf(&[0x01, 0x01, 0x01, 0xFF]),
        "trailing bytes: 1 of 4 unconsumed",
    );
    let (cid, wv, role) = hf(&[0x01, 0x01, 0x00]).expect("valid hello");
    assert_eq!(
        (cid, wv, role),
        (1, 1, 0),
        "hello valid payload (chain 1, wire 1, ROLE_ORDERING)"
    );
}

// ---------------- 3. seal horizon (R-SEAL-HORIZON) ----------------

const FIRST: u64 = 10;
const LAST: u64 = 13;
const CUR: u64 = 16;
const MINED: [u64; 4] = [10, 11, 12, 13];

fn fake_hash(h: u64) -> [u8; 32] {
    Sha256::digest(h.to_le_bytes()).into()
}

/// Fixed scripted topology: anchor 5, range 10..=13 fully mined by our miner,
/// current height 16. Escrow basis is a per-case literal.
fn verdict(horizon: u64, escrow: &[u64], s: &SealV03) -> SealVerdict {
    let hash_of = |hh: u64| -> Option<[u8; 32]> { (1..CUR).contains(&hh).then(|| fake_hash(hh)) };
    let miner = s.miner;
    let mined_by = |hh: u64, m: &[u8; 33]| -> Option<[u8; 32]> {
        if *m == miner && (1..CUR).contains(&hh) && MINED.contains(&hh) {
            Some(fake_hash(hh))
        } else {
            None
        }
    };
    let pk_of = |_: &[u8; 33]| -> Option<Vec<u8>> { None };
    let sealed_of = |_: &[u8; 33]| -> Vec<tnet_core::v03::SealedRange> { Vec::new() };
    let esc = |_: &[u8; 33]| -> Vec<u64> { escrow.to_vec() };
    let ctx = SealCtx {
        current_height: CUR,
        hash_of: &hash_of,
        mined_by: &mined_by,
        pk_of: &pk_of,
        sealed_of: &sealed_of,
        horizon,
        escrow_heights_of: &esc,
    };
    validate_seal(s, &ctx)
}

fn expect_valid(name: &str, v: SealVerdict) {
    assert!(
        matches!(v, SealVerdict::Valid(_)),
        "{name}: expected Valid, got {v:?}"
    );
}

fn expect_reject(name: &str, v: SealVerdict, needle: &str) {
    match v {
        SealVerdict::Reject(m) => assert!(
            m.contains(needle),
            "{name}: reject reason {m:?} does not contain the pinned substring {needle:?}"
        ),
        other => panic!("{name}: expected Reject containing {needle:?}, got {other:?}"),
    }
}

#[test]
fn seal_horizon_scripted_cases() {
    let seed = [0x33u8; 32];
    let (sk, pk) = keys::keypair_from_seed(&seed);
    let miner = addr_bytes_of_pk(&pk);
    let leaves: Vec<[u8; 32]> = MINED.iter().map(|&h| seal_leaf(h, &fake_hash(h))).collect();
    let honest_root = merkle_root(&leaves);

    let mut honest = SealV03 {
        carries_pk: true,
        miner,
        first_height: FIRST,
        last_height: LAST,
        count: MINED.len() as u32,
        block_root: honest_root,
        pk: Some(pk.clone()),
        sig: vec![],
    };
    sign_seal(&sk, &pk, &mut honest).expect("sign honest seal");

    // ---- horizon edges with the honest escrow basis ----
    expect_valid("h0 honest escrow valid", verdict(0, &MINED, &honest));
    // horizon-0 escrow independence: WILD records cannot change the verdict
    expect_valid(
        "h0 wild escrow valid (escrow-independent)",
        verdict(0, &[FIRST + 999, LAST + 1_000], &honest),
    );
    // horizon BELOW the range: the held-row recount covers the whole range
    expect_valid(
        "horizon below range recount valid",
        verdict(8, &[], &honest),
    );
    expect_valid(
        "horizon first-1 recount valid",
        verdict(FIRST - 1, &[], &honest),
    );
    // horizon AT/INSIDE/AT-END the range: escrow basis carries the claim
    expect_valid("horizon first escrow valid", verdict(FIRST, &[10], &honest));
    expect_valid(
        "horizon inside escrow valid",
        verdict(11, &[10, 11], &honest),
    );
    expect_valid("horizon last escrow valid", verdict(LAST, &MINED, &honest));
    expect_valid(
        "horizon cur-1 escrow valid",
        verdict(CUR - 1, &MINED, &honest),
    );

    // ---- hostile shapes on the exact-recount branch (horizon < first) ----
    let mut count_lie = honest.clone();
    count_lie.count = 3;
    sign_seal(&sk, &pk, &mut count_lie).expect("sign count lie");
    expect_reject(
        "horizon below range count lie rejected",
        verdict(8, &[], &count_lie),
        "seal count mismatch: claimed 3 but chain shows 4 blocks by this miner in range",
    );

    let mut root_lie = honest.clone();
    root_lie.block_root = [0u8; 32];
    sign_seal(&sk, &pk, &mut root_lie).expect("sign root lie");
    expect_reject(
        "horizon below range root lie rejected",
        verdict(8, &[], &root_lie),
        "seal block_root mismatch",
    );

    // ---- hostile escrow records below the horizon ----
    // a dropped record loosens the recount bound: delegation, not rejection
    expect_valid(
        "horizon last dropped escrow record valid (delegation)",
        verdict(LAST, &[10, 12, 13], &honest),
    );
    // a DUPLICATE entry is a self-contradictory state (one entry per height by
    // construction) and is refuted by the exact bound
    expect_reject(
        "horizon last duplicate escrow entry rejected",
        verdict(LAST, &[10, 11, 12, 12, 13], &honest),
        "seal count mismatch below the snapshot horizon: claimed 4 but the anchored \
         state reconciles 5 verifiable and 0 unverifiable heights in range",
    );
    // records OUTSIDE the claimed range are filtered — they cannot inflate
    // the claim (measured filter semantics, same as the c10 phantom shape)
    expect_valid(
        "horizon last out-of-range escrow records filtered valid",
        verdict(LAST, &[9, 10, 11, 12, 13, 14], &honest),
    );
    // below the horizon the merkle root is deliberately not rebuildable —
    // a lying root with a VALID signature over the lie passes (documented
    // residual trust, same trust the snapshot itself rides)
    expect_valid(
        "horizon last root lie valid (documented below-horizon blind spot)",
        verdict(LAST, &MINED, &root_lie),
    );

    // ---- range sanity (typed, before any expensive work) ----
    let mut first_zero = honest.clone();
    first_zero.first_height = 0;
    sign_seal(&sk, &pk, &mut first_zero).expect("sign first=0");
    expect_reject(
        "seal range invalid rejected",
        verdict(0, &[], &first_zero),
        "seal range invalid (need 1 <= first <= last)",
    );

    let mut count_zero = honest.clone();
    count_zero.count = 0;
    sign_seal(&sk, &pk, &mut count_zero).expect("sign count=0");
    expect_reject(
        "seal count zero rejected",
        verdict(0, &[], &count_zero),
        "seal count 0 outside 1..=B=32",
    );

    let mut wide = honest.clone();
    wide.first_height = 1;
    wide.last_height = tnet_core::v03::ESCROW_WINDOW + 1; // span 65 > window 64
    wide.count = 1;
    sign_seal(&sk, &pk, &mut wide).expect("sign wide span");
    expect_reject(
        "seal span over escrow window rejected",
        verdict(0, &[], &wide),
        &format!(
            "seal span {} blocks exceeds the escrow window {} (bounded recount)",
            tnet_core::v03::ESCROW_WINDOW + 1,
            tnet_core::v03::ESCROW_WINDOW
        ),
    );

    let mut circular = honest.clone();
    circular.last_height = CUR; // must be strictly in the past
    sign_seal(&sk, &pk, &mut circular).expect("sign circular");
    expect_reject(
        "seal circularity guard rejected",
        verdict(0, &[], &circular),
        "seal covers a block not strictly in the past (circularity guard)",
    );

    // a corrupted signature fails the FULL check chain (hot-fix order:
    // signature before any overlap judgment)
    let mut sig_lie = honest.clone();
    sig_lie.sig[0] ^= 0xFF;
    expect_reject(
        "seal sig lie rejected",
        verdict(0, &[], &sig_lie),
        "seal signature invalid",
    );
}
