// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! S1 — deterministic mutation fuzzing for the three v0.3 network-face decoders
//! (dispatch S1, 2026-11-17).
//!
//! Targets (all fed by unauthenticated network input):
//!   tnet_core::v03::decode_tx_v03    — `{"submit"}` RPC face
//!   tnet_core::v03::decode_seal_v03  — `{"template"}` RPC face
//!   tnet_core::v03::decode_block_v03 — `{"hit"}` RPC face + gossip
//!
//! Judgment criteria (the ONLY one): no panic, no OOM, no infinite loop.
//! Any `Err` return counts as PASS. tnet-core itself is READ-ONLY this lane,
//! so this lives as an integration test in tnet-node (tests/ may `use
//! tnet_core` directly); no src/ file is touched.
//!
//! Runs UN-GATED in `cargo test` on purpose: this corpus is the regression
//! suite for the Reader::take checked_add fix (history: 9752 panics
//! on 360k inputs before, 0 after). Measured cost, debug profile,
//! 2026-11-17, dev workstation: 360,000 inputs in ~3.1s total wall (the
//! three decoders run as parallel test threads; block is the slowest at
//! ~3.1s, tx 0.8s, seal 0.5s) — noise next to any compile step, so neither
//! `#[ignore]` nor an env gate is warranted. Full-corpus command with
//! visible progress:
//!   cargo test -p tnet-node --test s1_fuzz_v03_decoders -- --nocapture
//!
//! Implementation: no nightly, no cargo-fuzz — a deterministic mutation loop
//! in plain `#[test]`s. Every input is a pure function of
//! (decoder, family, index) with fixed SplitMix64-derived seeds, so any hit
//! is reproducible by re-running with the printed family+idx.
//!
//! Mutation families per decoder (120,000 inputs each):
//!   f0_trunc   random truncation of a valid encoding (multiple cut points)
//!   f1_trail   1..=64 trailing garbage bytes appended
//!   f2_lenlie  LENGTH-FIELD LIES (the priority family): varint-declared
//!              lengths far beyond the buffer — u64::MAX/usize::MAX/near-MAX
//!              window (Reader::take overflow probes), 4e9 count, 40k
//!              header_len, 320KB body_len — at every declared-length slot
//!              of the respective decoder
//!   f3_fill    all-zero / all-0xFF buffers (cap-boundary sizes included)
//!   f4_varint  boundary varints: 10-byte longest forms, non-shortest forms,
//!              11x continuation (exceeds-u64) at the length slots
//!   f5_flip    1..=8 random bit flips on valid encodings
//!   f6_rand    pure random garbage (occasionally large)
//!
//! Timeout protection: batches of 10,000 inputs print wall time; any single
//! decode taking >1s prints a WARN line for manual review. No OOM is
//! expected structurally: every `Vec::with_capacity` in the v03 decode path
//! is driven by header-declared counts already capped (<=32/4/64) by
//! fail-closed checks; declared lengths only index borrowed slices. If the
//! process ever dies from allocation failure, the exit code itself is the
//! report (the dispatch is notified either way).
//!
//! Found panics are RECORDED, NOT FIXED (red line): the report prints the
//! panic message, the first-hit input hex and its (family, idx), plus a
//! catch_unwind replay proof; the test then fails so the signal reaches the
//! dispatcher.

use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::Once;
use std::time::{Duration, Instant};
use tnet_core::keys;
use tnet_core::v03;

// ---------------- deterministic PRNG (SplitMix64) ----------------

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next_u64() % n
        }
    }
    fn byte(&mut self) -> u8 {
        (self.next_u64() >> 24) as u8
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
}

/// Pure seed derivation: (decoder, family, index) fully determines the input.
fn case_rng(decoder: u64, family: usize, i: usize) -> Rng {
    let mut s = decoder
        ^ (family as u64).wrapping_mul(0xA24B_AED4_963E_E407)
        ^ (i as u64)
            .wrapping_mul(0x9FB2_1C65_1E98_DF25)
            .rotate_left(17);
    s ^= s >> 33;
    s = s.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    s ^= s >> 33;
    s = s.wrapping_mul(0xC4CE_B9FE_1A85_EC53);
    s ^= s >> 33;
    Rng(s)
}

// ---------------- panic bookkeeping ----------------

thread_local! {
    static FUZZING: Cell<bool> = const { Cell::new(false) };
    static LAST_PANIC: RefCell<Option<String>> = const { RefCell::new(None) };
}

static HOOK_ONCE: Once = Once::new();

fn install_quiet_hook() {
    HOOK_ONCE.call_once(|| {
        std::panic::set_hook(Box::new(|info| {
            let msg = payload_str(info.payload());
            let loc = info
                .location()
                .map(|l| format!("{}:{}", l.file(), l.line()))
                .unwrap_or_else(|| "<unknown>".to_string());
            LAST_PANIC.with(|p| *p.borrow_mut() = Some(format!("{msg} at {loc}")));
            // panics raised BY the fuzzer's targets are silenced (recorded via
            // catch_unwind); anything else (e.g. harness bugs) still prints.
            if !FUZZING.with(|f| f.get()) {
                eprintln!("PANIC (outside fuzz targets): {msg} at {loc}");
            }
        }));
    });
}

fn payload_str(p: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = p.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = p.downcast_ref::<String>() {
        s.clone()
    } else {
        "<opaque panic payload>".to_string()
    }
}

// ---------------- shared record / stats ----------------

type Gen = Box<dyn FnMut(usize) -> Vec<u8>>;
type Decode = dyn Fn(&[u8]) -> Result<(), String>;

struct Finding {
    family: &'static str,
    idx: usize,
    msg: String,
    count: u64,
    bytes: Vec<u8>,
}

#[derive(Default)]
struct Stats {
    ok: u64,
    err: u64,
    panics: u64,
}

const BATCH: usize = 10_000;
const SLOW_SINGLE_WARN: Duration = Duration::from_millis(1000);

fn run_families(
    decoder: &'static str,
    decode: &Decode,
    fams: Vec<(&'static str, usize, Gen)>,
    findings: &mut Vec<Finding>,
    stats: &mut Stats,
) {
    let mut err_hist: HashMap<String, u64> = HashMap::new();
    for (fname, count, mut gen) in fams {
        let t_fam = Instant::now();
        let mut batch_start = Instant::now();
        let mut batch_no = 0usize;
        for i in 0..count {
            let bytes = gen(i);
            FUZZING.with(|f| f.set(true));
            let t_in = Instant::now();
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| decode(&bytes)));
            let single = t_in.elapsed();
            FUZZING.with(|f| f.set(false));
            match r {
                Ok(Ok(())) => stats.ok += 1,
                Ok(Err(e)) => {
                    stats.err += 1;
                    let key_len = e.len().min(40);
                    *err_hist.entry(e[..key_len].to_string()).or_insert(0) += 1;
                }
                Err(payload) => {
                    stats.panics += 1;
                    let from_payload = payload_str(&*payload);
                    let msg = LAST_PANIC
                        .with(|p| p.borrow().clone())
                        .unwrap_or(from_payload);
                    if let Some(f) = findings.iter_mut().find(|f| f.msg == msg) {
                        f.count += 1;
                    } else {
                        findings.push(Finding {
                            family: fname,
                            idx: i,
                            msg,
                            count: 1,
                            bytes,
                        });
                    }
                }
            }
            if single > SLOW_SINGLE_WARN {
                println!(
                    "[s1/{decoder}] WARN slow single decode {:.3}s at {fname}/idx={i} — manual review",
                    single.as_secs_f64()
                );
            }
            if (i + 1) % BATCH == 0 || i + 1 == count {
                batch_no += 1;
                let el = batch_start.elapsed();
                println!(
                    "[s1/{decoder}] {fname} {}/{} batch#{batch_no} in {:.3}s (family cum {:.1}s, panics={})",
                    i + 1,
                    count,
                    el.as_secs_f64(),
                    t_fam.elapsed().as_secs_f64(),
                    stats.panics
                );
                batch_start = Instant::now();
            }
        }
        println!(
            "[s1/{decoder}] {fname} DONE ({count} inputs in {:.1}s)",
            t_fam.elapsed().as_secs_f64()
        );
    }
    // reject-message distribution (top 10, for the review record)
    let mut top: Vec<(String, u64)> = err_hist.into_iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    println!("[s1/{decoder}] top reject reasons:");
    for (k, v) in top.iter().take(10) {
        println!("  {v:>7}x  {k}");
    }
}

fn hex_cap(b: &[u8], cap: usize) -> String {
    let n = b.len().min(cap);
    let mut s: String = b[..n].iter().map(|x| format!("{x:02x}")).collect();
    if b.len() > cap {
        s.push_str(&format!("..(total {} B)", b.len()));
    }
    s
}

fn finish(
    decoder: &'static str,
    t0: Instant,
    findings: &[Finding],
    stats: &Stats,
    decode: &Decode,
) {
    let wall = t0.elapsed();
    let total = stats.ok + stats.err + stats.panics;
    println!(
        "==== S1 FUZZ REPORT [{decoder}] inputs={total} (ok={} rejected={} PANICS={}) wall={:.1}s ====",
        stats.ok,
        stats.err,
        stats.panics,
        wall.as_secs_f64()
    );
    if findings.is_empty() {
        println!("[{decoder}] no panic/OOM/hang class found — PASS-CRITERIA met");
        return;
    }
    println!(
        "!!!! S1 [{decoder}] FOUND {} PANIC CLASS(ES), {} panic hits total — REAL BUG, recorded for dispatch (NOT fixed here) !!!!",
        findings.len(),
        stats.panics
    );
    for f in findings {
        // replay proof: the recorded first-hit input must panic deterministically
        FUZZING.with(|x| x.set(true));
        let replay_panics =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| decode(&f.bytes))).is_err();
        FUZZING.with(|x| x.set(false));
        println!(
            "  CLASS [{decoder}/{} idx={} x{} replay_panics={replay_panics}]\n    msg: {}\n    input: {} B  hex: {}",
            f.family,
            f.idx,
            f.count,
            f.msg,
            f.bytes.len(),
            hex_cap(&f.bytes, 512)
        );
    }
    assert_eq!(
        stats.panics,
        0,
        "S1 fuzz [{decoder}]: {} panic class(es) / {} panic hits — see S1 FUZZ REPORT above; \
         inputs are deterministic (family+idx), deliberately NOT fixed in this lane",
        findings.len(),
        stats.panics
    );
}

// ---------------- wire helpers (test-side, mirrors the canonical LEB128) ----------------

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}

fn varint_of(v: u64) -> Vec<u8> {
    let mut o = Vec::new();
    put_varint(&mut o, v);
    o
}

/// read one canonical LEB128 at the front; returns (bytes consumed, value)
fn read_varint(b: &[u8]) -> (usize, usize) {
    let mut v = 0usize;
    let mut shift = 0u32;
    let mut i = 0usize;
    loop {
        let byte = b[i];
        v |= ((byte & 0x7f) as usize) << shift;
        i += 1;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
    }
    (i, v)
}

fn addr(tag: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    for b in a.iter_mut().skip(1) {
        *b = tag;
    }
    a
}

fn root32(tag: u8) -> [u8; 32] {
    [tag; 32]
}

/// A minimal well-formed LOCK tx BODY (parses fully, br.done() clean): 37 B.
fn lock_body() -> Vec<u8> {
    let mut b = Vec::new();
    b.push(0); // kind = TX_KIND_LOCK
    b.extend_from_slice(&addr(0x21));
    put_varint(&mut b, 5); // nonce
    put_varint(&mut b, 0); // fee
    put_varint(&mut b, 42); // amount
    b
}

// ---------------- length-lie tables ----------------

/// Declared-length values the fuzzers plant at the decoders' length slots.
/// The u64::MAX / usize::MAX / near-MAX entries are the Reader::take overflow
/// probes; 4e9 / 40k / 320KB are the dispatch's named "count declared as 4
/// billion / header_len declared as 40k / body_len declared as 320KB" cases.
const LIE_V: &[u64] = &[
    u64::MAX,
    u64::MAX - 1,
    u64::MAX - 2,
    u64::MAX - 16,
    u64::MAX - 1024,
    u64::MAX - 65536,
    usize::MAX as u64,
    1u64 << 63,
    (1u64 << 63) + 1,
    (1u64 << 63) + 4096,
    1u64 << 32,
    (1u64 << 32) + 1,
    4_000_000_000,
    40_000,
    320 * 1024,
    320 * 1024 + 1,
    32 * 1024,
    32 * 1024 + 1,
    i64::MAX as u64,
];

/// Boundary varint byte patterns (longest canonical forms, non-shortest
/// forms, over-long forms).
const LONG_FORMS: &[&[u8]] = &[
    &[0xFF; 11], // 10 continuation bytes -> exceeds u64
    &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00], // non-shortest 0
    &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00], // padded, non-canonical
    &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01], // u64::MAX, canonical 10B
    &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01], // 2^63, canonical 10B
    &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F], // near-MAX, canonical 10B
    &[0x7F],     // 1B max
    &[0x80, 0x01], // 2B boundary
    &[0xFF, 0x7F], // 2B max
    &[0xFF, 0xFF, 0x7F], // 3B max
    &[0xFF, 0xFF, 0xFF, 0xFF, 0x7F], // 5B max
    &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F], // 9B max
];

// ---------------- valid-encoding corpora (public encoders only) ----------------

fn lock_tx(with_pk: bool) -> v03::TxV03 {
    v03::TxV03 {
        htlc: None,
        kind: v03::TX_KIND_LOCK,
        from: addr(0x11),
        nonce: 3,
        fee: 0,
        to: [0u8; 33],
        amount: 9,
        ops: vec![],
        gov: None,
        first_pk: if with_pk {
            Some(vec![7u8; keys::PK_LEN])
        } else {
            None
        },
        sig: vec![0xaau8; keys::SIG_LEN],
        challenge: None,
    }
}

fn send_tx() -> v03::TxV03 {
    v03::TxV03 {
        htlc: None,
        kind: v03::TX_KIND_SEND,
        from: addr(0x12),
        nonce: 4,
        fee: 0,
        to: addr(0x22),
        amount: 500,
        ops: vec![],
        gov: None,
        first_pk: None,
        sig: vec![0xbbu8; keys::SIG_LEN],
            challenge: None,
    }
}

fn batch_tx() -> v03::TxV03 {
    v03::TxV03 {
        htlc: None,
        kind: v03::TX_KIND_BATCH,
        from: addr(0x13),
        nonce: 5,
        fee: 0,
        to: [0u8; 33],
        amount: 0,
        ops: (0..v03::MAX_BATCH_OPS)
            .map(|j| v03::BatchOp::Send {
                to: addr((0x30 + (j % 32)) as u8),
                amount: j as u64,
            })
            .collect(),
        gov: None,
        first_pk: Some(vec![9u8; keys::PK_LEN]),
        sig: vec![0xccu8; keys::SIG_LEN],
            challenge: None,
    }
}

fn tx_corpus() -> Vec<Vec<u8>> {
    vec![
        v03::encode_tx_v03(&lock_tx(false)).unwrap(),
        v03::encode_tx_v03(&lock_tx(true)).unwrap(),
        v03::encode_tx_v03(&send_tx()).unwrap(),
        v03::encode_tx_v03(&batch_tx()).unwrap(),
    ]
}

fn seal(carries_pk: bool) -> v03::SealV03 {
    v03::SealV03 {
        carries_pk,
        miner: addr(0x44),
        first_height: 3,
        last_height: 10,
        count: 3,
        block_root: root32(0x5a),
        pk: if carries_pk {
            Some(vec![7u8; keys::PK_LEN])
        } else {
            None
        },
        sig: vec![0xcdu8; keys::SIG_LEN],
    }
}

fn seal_corpus() -> Vec<Vec<u8>> {
    vec![
        v03::encode_seal_v03(&seal(false)).unwrap(),
        v03::encode_seal_v03(&seal(true)).unwrap(),
    ]
}

fn valid_block_1tx() -> v03::BlockV03 {
    let body = v03::BodyV03 { service_vouches: vec![],
        txs: vec![lock_tx(false)],
        seals: vec![],
        vouches: vec![],
        seal_votes: vec![],
    };
    v03::assemble_block(
        &v03::AssembleParams {
            height: 77,
            prev: root32(0xa7),
            ts: 1_794_000_000,
            bits: 4,
            miner: addr(0x33),
            state_root: None,
            base_fee: 0,
            fee_burned: 0,
        },
        &body,
    )
    .unwrap()
}

fn valid_block_empty() -> v03::BlockV03 {
    v03::assemble_block(
        &v03::AssembleParams {
            height: 78,
            prev: root32(0xa8),
            ts: 1_794_000_060,
            bits: 4,
            miner: addr(0x33),
            state_root: None,
            base_fee: 0,
            fee_burned: 0,
        },
        &v03::BodyV03 { service_vouches: vec![],
            txs: vec![],
            seals: vec![],
            vouches: vec![],
            seal_votes: vec![],
        },
    )
    .unwrap()
}

fn block_corpus() -> Vec<Vec<u8>> {
    vec![
        v03::encode_block_v03(&valid_block_empty()).unwrap(),
        v03::encode_block_v03(&valid_block_1tx()).unwrap(),
    ]
}

/// Split a valid block wire form into (header_len varint, header, body).
fn block_parts(enc: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (n, hlen) = read_varint(enc);
    let hvar = enc[..n].to_vec();
    let header = enc[n..n + hlen].to_vec();
    let mut i = n + hlen + 32; // skip body_id
    let (m, blen) = read_varint(&enc[i..]);
    i += m;
    let body = enc[i..i + blen].to_vec();
    (hvar, header, body)
}

/// Rebuild a block wire form with a chosen body (body_id recomputed so the
/// digest gate passes and parsing reaches the body decoder).
fn rebuild_block(hvar: &[u8], header: &[u8], body: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    o.extend_from_slice(hvar);
    o.extend_from_slice(header);
    o.extend_from_slice(&Sha256::digest(body));
    put_varint(&mut o, body.len() as u64);
    o.extend_from_slice(body);
    o
}

// ---------------- shared family builders ----------------

fn fill_sizes() -> Vec<usize> {
    let mut v: Vec<usize> = (1..=64).collect();
    for s in [
        128usize, 256, 512, 1024, 2048, 4096, 8192, 16384, 32767, 32768, 32769, 65536, 131072,
        262144, 331_807, 331_808, 331_809,
    ] {
        v.push(s);
    }
    v
}

const F_TRUNC: usize = 0;
const F_TRAIL: usize = 1;
const F_LENLIE: usize = 2;
const F_FILL: usize = 3;
const F_VARINT: usize = 4;
const F_FLIP: usize = 5;
const F_RAND: usize = 6;

fn flip_bits(rng: &mut Rng, bytes: &mut [u8]) {
    let k = 1 + rng.below(8);
    for _ in 0..k {
        let pos = rng.below(bytes.len() as u64) as usize;
        let bit = rng.below(8) as usize;
        bytes[pos] ^= 1 << bit;
    }
}

/// 0..max random bytes (arg evaluated first, so `rng` is only borrowed once)
fn rng_tail(rng: &mut Rng, max: u64) -> Vec<u8> {
    let k = rng.below(max) as usize;
    rng.bytes(k)
}

// ---------------- TX decoder families ----------------

fn tx_families(corpus: &[Vec<u8>]) -> Vec<(&'static str, usize, Gen)> {
    const DEC: u64 = 1;
    let mut fams: Vec<(&'static str, usize, Gen)> = Vec::new();
    // f0_trunc: random cut points over valid encodings
    {
        let corpus = corpus.to_vec();
        fams.push((
            "f0_trunc",
            18_000,
            Box::new(move |i| {
                let mut rng = case_rng(DEC, F_TRUNC, i);
                let pick = &corpus[i % corpus.len()];
                let cut = rng.below((pick.len() + 1) as u64) as usize;
                let mut b = Vec::with_capacity(cut);
                b.extend_from_slice(&pick[..cut]);
                b
            }),
        ));
    }
    // f1_trail: 1..=64 trailing garbage bytes
    {
        let corpus = corpus.to_vec();
        fams.push((
            "f1_trail",
            18_000,
            Box::new(move |i| {
                let mut rng = case_rng(DEC, F_TRAIL, i);
                let mut b = corpus[i % corpus.len()].clone();
                let k = 1 + rng.below(64) as usize;
                b.extend_from_slice(&rng.bytes(k));
                b
            }),
        ));
    }
    // f2_lenlie: declared-length lies at the tx face's two length slots
    // (body_len = first varint; witness_len = the varint after the body).
    {
        let ln = LIE_V.len();
        fams.push((
            "f2_lenlie",
            30_000,
            Box::new(move |i| {
                let mut rng = case_rng(DEC, F_LENLIE, i);
                let lie = LIE_V[i % ln];
                let body = lock_body();
                let mut b = Vec::new();
                match (i / ln) % 4 {
                    0 => {
                        // body_len lies huge; the buffer holds one tiny body
                        b.extend_from_slice(&varint_of(lie));
                        b.extend_from_slice(&body);
                        b.extend_from_slice(&varint_of(37));
                        b.extend_from_slice(&rng_tail(&mut rng, 16));
                    }
                    1 => {
                        // valid body, then witness_len lies huge
                        b.extend_from_slice(&varint_of(body.len() as u64));
                        b.extend_from_slice(&body);
                        b.extend_from_slice(&varint_of(lie));
                        b.extend_from_slice(&rng_tail(&mut rng, 32));
                    }
                    2 => {
                        // both slots lie
                        b.extend_from_slice(&varint_of(lie));
                        b.extend_from_slice(&body);
                        b.extend_from_slice(&varint_of(lie));
                    }
                    _ => {
                        // deterministic sweep across the near-MAX window
                        let lie2 = u64::MAX - (i as u64 % 4096);
                        b.extend_from_slice(&varint_of(body.len() as u64));
                        b.extend_from_slice(&body);
                        b.extend_from_slice(&varint_of(lie2));
                        b.extend_from_slice(&rng_tail(&mut rng, 16));
                    }
                }
                b
            }),
        ));
    }
    // f3_fill: all-zero / all-0xFF buffers, cap-boundary sizes included
    {
        let sizes = fill_sizes();
        fams.push((
            "f3_fill",
            12_000,
            Box::new(move |i| {
                let mut rng = case_rng(DEC, F_FILL, i);
                let (n, fill) = if i < 6000 {
                    (sizes[(i / 2) % sizes.len()], i % 2 == 1)
                } else {
                    (1 + rng.below(8192) as usize, rng.below(2) == 1)
                };
                vec![if fill { 0xFF } else { 0x00 }; n]
            }),
        ));
    }
    // f4_varint: boundary varints at the tx length slots
    {
        let lf = LONG_FORMS.len();
        let body = lock_body();
        fams.push((
            "f4_varint",
            10_000,
            Box::new(move |i| {
                let mut rng = case_rng(DEC, F_VARINT, i);
                let form = LONG_FORMS[i % lf];
                let mut b = Vec::new();
                match (i / lf) % 4 {
                    0 => {
                        b.extend_from_slice(form);
                        b.extend_from_slice(&rng_tail(&mut rng, 32));
                    }
                    1 => {
                        // body_len slot
                        b.extend_from_slice(form);
                        b.extend_from_slice(&body);
                        b.push(0x00);
                    }
                    2 => {
                        // witness_len slot
                        b.extend_from_slice(&varint_of(body.len() as u64));
                        b.extend_from_slice(&body);
                        b.extend_from_slice(form);
                        b.extend_from_slice(&rng_tail(&mut rng, 16));
                    }
                    _ => {
                        // both slots
                        b.extend_from_slice(form);
                        b.extend_from_slice(&body);
                        b.extend_from_slice(form);
                    }
                }
                b
            }),
        ));
    }
    // f5_flip: 1..=8 random bit flips on valid encodings
    {
        let corpus = corpus.to_vec();
        fams.push((
            "f5_flip",
            22_000,
            Box::new(move |i| {
                let mut rng = case_rng(DEC, F_FLIP, i);
                let mut b = corpus[i % corpus.len()].clone();
                flip_bits(&mut rng, &mut b);
                b
            }),
        ));
    }
    // f6_rand: pure garbage (every 97th case large)
    {
        fams.push((
            "f6_rand",
            10_000,
            Box::new(move |i| {
                let mut rng = case_rng(DEC, F_RAND, i);
                let n = if i % 97 == 0 {
                    320_000 + rng.below(12_000) as usize
                } else {
                    1 + rng.below(2048) as usize
                };
                rng.bytes(n)
            }),
        ));
    }
    fams
}

// ---------------- SEAL decoder families ----------------

fn seal_families(corpus: &[Vec<u8>]) -> Vec<(&'static str, usize, Gen)> {
    const DEC: u64 = 2;
    let mut fams: Vec<(&'static str, usize, Gen)> = Vec::new();
    {
        let corpus = corpus.to_vec();
        fams.push((
            "f0_trunc",
            18_000,
            Box::new(move |i| {
                let mut rng = case_rng(DEC, F_TRUNC, i);
                let pick = &corpus[i % corpus.len()];
                let cut = rng.below((pick.len() + 1) as u64) as usize;
                let mut b = Vec::with_capacity(cut);
                b.extend_from_slice(&pick[..cut]);
                b
            }),
        ));
    }
    {
        let corpus = corpus.to_vec();
        fams.push((
            "f1_trail",
            18_000,
            Box::new(move |i| {
                let mut rng = case_rng(DEC, F_TRAIL, i);
                let mut b = corpus[i % corpus.len()].clone();
                let k = 1 + rng.below(64) as usize;
                b.extend_from_slice(&rng.bytes(k));
                b
            }),
        ));
    }
    // f2_lenlie: the seal face declares no lengths — this family plants the
    // extreme varints at its only attacker-controlled numeric slots
    // (first_height / last_height / count, incl. the 4-billion-count case).
    {
        let ln = LIE_V.len();
        let miner = addr(0x44);
        let root = root32(0x5a);
        fams.push((
            "f2_lenlie",
            30_000,
            Box::new(move |i| {
                let mut rng = case_rng(DEC, F_LENLIE, i);
                let lie = LIE_V[i % ln];
                let mut b = Vec::new();
                match (i / ln) % 4 {
                    0 => {
                        // count lies
                        b.push(0x00);
                        b.extend_from_slice(&miner);
                        b.push(0x01); // first_height
                        b.push(0x02); // last_height
                        b.extend_from_slice(&varint_of(lie));
                        b.extend_from_slice(&root);
                        b.extend_from_slice(&[0xa5u8; keys::SIG_LEN]);
                    }
                    1 => {
                        // first/last lie
                        b.push(0x00);
                        b.extend_from_slice(&miner);
                        b.extend_from_slice(&varint_of(lie));
                        b.extend_from_slice(&varint_of(lie.rotate_left(1)));
                        b.push(0x01);
                        b.extend_from_slice(&root);
                        b.extend_from_slice(&[0xa5u8; keys::SIG_LEN]);
                    }
                    2 => {
                        // flags byte truncated from the lie value
                        b.push((lie & 0xff) as u8);
                        b.extend_from_slice(&miner);
                        b.push(0x01);
                        b.push(0x02);
                        b.extend_from_slice(&varint_of(lie >> 8));
                        b.extend_from_slice(&root);
                        b.extend_from_slice(&[0xa5u8; keys::SIG_LEN]);
                    }
                    _ => {
                        // near-MAX sweep on count, short sig (truncation variant)
                        let lie2 = u64::MAX - (i as u64 % 4096);
                        b.push(0x00);
                        b.extend_from_slice(&miner);
                        b.push(0x01);
                        b.push(0x02);
                        b.extend_from_slice(&varint_of(lie2));
                        b.extend_from_slice(&root);
                        b.extend_from_slice(&[0xa5u8; 100]);
                        let _ = &mut rng;
                    }
                }
                b
            }),
        ));
    }
    {
        let sizes = fill_sizes();
        fams.push((
            "f3_fill",
            12_000,
            Box::new(move |i| {
                let mut rng = case_rng(DEC, F_FILL, i);
                let (n, fill) = if i < 6000 {
                    (sizes[(i / 2) % sizes.len()], i % 2 == 1)
                } else {
                    (1 + rng.below(8192) as usize, rng.below(2) == 1)
                };
                vec![if fill { 0xFF } else { 0x00 }; n]
            }),
        ));
    }
    {
        let lf = LONG_FORMS.len();
        let miner = addr(0x44);
        let root = root32(0x5a);
        fams.push((
            "f4_varint",
            10_000,
            Box::new(move |i| {
                let mut rng = case_rng(DEC, F_VARINT, i);
                let form = LONG_FORMS[i % lf];
                let mut b = Vec::new();
                match (i / lf) % 3 {
                    0 => {
                        b.extend_from_slice(form);
                        b.extend_from_slice(&rng_tail(&mut rng, 32));
                    }
                    1 => {
                        // boundary forms at the three varint slots
                        b.push(0x00);
                        b.extend_from_slice(&miner);
                        b.extend_from_slice(form);
                        b.extend_from_slice(form);
                        b.extend_from_slice(form);
                        b.extend_from_slice(&root);
                        b.extend_from_slice(&[0xa5u8; keys::SIG_LEN]);
                    }
                    _ => {
                        // boundary form at count only, short sig
                        b.push(0x00);
                        b.extend_from_slice(&miner);
                        b.push(0x01);
                        b.push(0x02);
                        b.extend_from_slice(form);
                        b.extend_from_slice(&root);
                        b.extend_from_slice(&[0xa5u8; 100]);
                    }
                }
                b
            }),
        ));
    }
    {
        let corpus = corpus.to_vec();
        fams.push((
            "f5_flip",
            22_000,
            Box::new(move |i| {
                let mut rng = case_rng(DEC, F_FLIP, i);
                let mut b = corpus[i % corpus.len()].clone();
                flip_bits(&mut rng, &mut b);
                b
            }),
        ));
    }
    {
        fams.push((
            "f6_rand",
            10_000,
            Box::new(move |i| {
                let mut rng = case_rng(DEC, F_RAND, i);
                let n = if i % 97 == 0 {
                    320_000 + rng.below(12_000) as usize
                } else {
                    1 + rng.below(2048) as usize
                };
                rng.bytes(n)
            }),
        ));
    }
    fams
}

// ---------------- BLOCK decoder families ----------------

fn block_families(corpus: &[Vec<u8>]) -> Vec<(&'static str, usize, Gen)> {
    const DEC: u64 = 3;
    let (hvar, header, body) = block_parts(&corpus[1]); // the 1-tx block
    let mut fams: Vec<(&'static str, usize, Gen)> = Vec::new();
    {
        let corpus = corpus.to_vec();
        fams.push((
            "f0_trunc",
            18_000,
            Box::new(move |i| {
                let mut rng = case_rng(DEC, F_TRUNC, i);
                let pick = &corpus[i % corpus.len()];
                let cut = rng.below((pick.len() + 1) as u64) as usize;
                let mut b = Vec::with_capacity(cut);
                b.extend_from_slice(&pick[..cut]);
                b
            }),
        ));
    }
    {
        let corpus = corpus.to_vec();
        fams.push((
            "f1_trail",
            18_000,
            Box::new(move |i| {
                let mut rng = case_rng(DEC, F_TRAIL, i);
                let mut b = corpus[i % corpus.len()].clone();
                let k = 1 + rng.below(64) as usize;
                b.extend_from_slice(&rng.bytes(k));
                b
            }),
        ));
    }
    // f2_lenlie: lies at the block face's declared-length slots —
    //   m0 header_len (pre-checked <= 4096), m1 body_len (pre-checked
    //   <= 320KB), m2 body tx_count, m3 INNER TX body_len (uncapped!),
    //   m4 INNER TX witness_len (uncapped!). m3/m4 need a body whose
    //   digest matches — rebuild_block recomputes body_id so parsing
    //   actually reaches the inner tx decoder.
    {
        let ln = LIE_V.len();
        let hvar = hvar.clone();
        let header = header.clone();
        let body = body.clone();
        fams.push((
            "f2_lenlie",
            30_000,
            Box::new(move |i| {
                let mut rng = case_rng(DEC, F_LENLIE, i);
                let _ = &mut rng;
                let lie = LIE_V[i % ln];
                let mut b = Vec::new();
                match (i / ln) % 5 {
                    0 => {
                        // header_len lie (check-before-take slot)
                        b.extend_from_slice(&varint_of(lie));
                        b.extend_from_slice(&header);
                        b.extend_from_slice(&Sha256::digest(&body));
                        b.extend_from_slice(&varint_of(body.len() as u64));
                        b.extend_from_slice(&body);
                    }
                    1 => {
                        // body_len lie (check-before-take slot)
                        b.extend_from_slice(&hvar);
                        b.extend_from_slice(&header);
                        b.extend_from_slice(&Sha256::digest(&body));
                        b.extend_from_slice(&varint_of(lie));
                        b.extend_from_slice(&body);
                    }
                    2 => {
                        // body tx_count lie
                        let mut body2 = varint_of(lie);
                        body2.extend_from_slice(&body[1..]);
                        b = rebuild_block(&hvar, &header, &body2);
                    }
                    3 => {
                        // inner tx body_len lie (UNCAPPED slot)
                        let mut body2 = varint_of(1u64);
                        body2.extend_from_slice(&varint_of(lie));
                        body2.extend_from_slice(&lock_body());
                        b = rebuild_block(&hvar, &header, &body2);
                    }
                    _ => {
                        // inner tx witness_len lie (UNCAPPED slot)
                        let mut body2 = varint_of(1u64);
                        body2.extend_from_slice(&varint_of(37u64));
                        body2.extend_from_slice(&lock_body());
                        body2.extend_from_slice(&varint_of(lie));
                        b = rebuild_block(&hvar, &header, &body2);
                    }
                }
                b
            }),
        ));
    }
    {
        let sizes = fill_sizes();
        fams.push((
            "f3_fill",
            12_000,
            Box::new(move |i| {
                let mut rng = case_rng(DEC, F_FILL, i);
                let (n, fill) = if i < 6000 {
                    (sizes[(i / 2) % sizes.len()], i % 2 == 1)
                } else {
                    (1 + rng.below(8192) as usize, rng.below(2) == 1)
                };
                vec![if fill { 0xFF } else { 0x00 }; n]
            }),
        ));
    }
    {
        let lf = LONG_FORMS.len();
        let hvar = hvar.clone();
        let header = header.clone();
        let body = body.clone();
        fams.push((
            "f4_varint",
            10_000,
            Box::new(move |i| {
                let mut rng = case_rng(DEC, F_VARINT, i);
                let form = LONG_FORMS[i % lf];
                let mut b = Vec::new();
                match (i / lf) % 4 {
                    0 => {
                        b.extend_from_slice(form);
                        b.extend_from_slice(&rng_tail(&mut rng, 32));
                    }
                    1 => {
                        // header_len slot
                        b.extend_from_slice(form);
                        b.extend_from_slice(&header);
                        b.extend_from_slice(&Sha256::digest(&body));
                        b.extend_from_slice(&varint_of(body.len() as u64));
                        b.extend_from_slice(&body);
                    }
                    2 => {
                        // body_len slot
                        b.extend_from_slice(&hvar);
                        b.extend_from_slice(&header);
                        b.extend_from_slice(&Sha256::digest(&body));
                        b.extend_from_slice(form);
                        b.extend_from_slice(&body);
                    }
                    _ => {
                        // body tx_count slot
                        let mut body2 = form.to_vec();
                        body2.extend_from_slice(&body[1..]);
                        b = rebuild_block(&hvar, &header, &body2);
                    }
                }
                b
            }),
        ));
    }
    {
        let corpus = corpus.to_vec();
        fams.push((
            "f5_flip",
            22_000,
            Box::new(move |i| {
                let mut rng = case_rng(DEC, F_FLIP, i);
                let mut b = corpus[i % corpus.len()].clone();
                flip_bits(&mut rng, &mut b);
                b
            }),
        ));
    }
    {
        fams.push((
            "f6_rand",
            10_000,
            Box::new(move |i| {
                let mut rng = case_rng(DEC, F_RAND, i);
                let n = if i % 97 == 0 {
                    320_000 + rng.below(12_000) as usize
                } else {
                    1 + rng.below(2048) as usize
                };
                rng.bytes(n)
            }),
        ));
    }
    fams
}

// ---------------- the three fuzz tests ----------------

#[test]
fn s1_fuzz_decode_tx_v03() {
    install_quiet_hook();
    let corpus = tx_corpus();
    let t0 = Instant::now();
    let mut findings: Vec<Finding> = Vec::new();
    let mut stats = Stats::default();
    let dec: &Decode = &|b: &[u8]| v03::decode_tx_v03(b).map(|_| ());
    run_families("tx", dec, tx_families(&corpus), &mut findings, &mut stats);
    finish("tx", t0, &findings, &stats, dec);
}

#[test]
fn s1_fuzz_decode_seal_v03() {
    install_quiet_hook();
    let corpus = seal_corpus();
    let t0 = Instant::now();
    let mut findings: Vec<Finding> = Vec::new();
    let mut stats = Stats::default();
    let dec: &Decode = &|b: &[u8]| v03::decode_seal_v03(b).map(|_| ());
    run_families(
        "seal",
        dec,
        seal_families(&corpus),
        &mut findings,
        &mut stats,
    );
    finish("seal", t0, &findings, &stats, dec);
}

#[test]
fn s1_fuzz_decode_block_v03() {
    install_quiet_hook();
    let corpus = block_corpus();
    let t0 = Instant::now();
    let mut findings: Vec<Finding> = Vec::new();
    let mut stats = Stats::default();
    let dec: &Decode = &|b: &[u8]| v03::decode_block_v03(b).map(|_| ());
    run_families(
        "block",
        dec,
        block_families(&corpus),
        &mut findings,
        &mut stats,
    );
    finish("block", t0, &findings, &stats, dec);
}
