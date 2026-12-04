// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Batch 34r tx-throughput drill (the drill changes no constant; it reads
//! MAX_TXS / MAX_BLOCK_BYTES / MAX_VOUCHES / the schedule constants exactly
//! as committed — MAX_TXS moved 32→44 in batch 34t on this drill's numbers).
//! Two independent `#[ignore]`d tests, each run
//! EXPLICITLY, in RELEASE, on a quiet machine, ONE AT A TIME (FleetLock is
//! re-entrant inside one process, so `--exact` serialization is part of the
//! run recipe):
//!
//! ```text
//! cargo test --release -p tnet-node --test tx_throughput_drill n32_end_to_end -- --ignored --exact --nocapture
//! cargo test --release -p tnet-node --test tx_throughput_drill cost_only_counts -- --ignored --exact --nocapture
//! ```
//!
//! The question this drill fed: is `MAX_TXS=32` the right cap when a body
//! is 320 KiB? Per the dispatch calipers a first-spend send is ~7.3 KB (so
//! ~43 fill a body) and a follow-up send is ~4.7 KB (so ~69 fill one). The
//! drill measured, it did not decide — the ruling came in batch 34t:
//! MAX_TXS 32→44 (the first-spend byte-fill number; a 45th first-spend
//! send overflows a body). The count checks below read the constant, so
//! N=43 faces now assemble as within-cap rows and only N=64 is refused.
//!
//! 1. `n32_end_to_end` — REAL node, honest miner flow: 12 blocks each
//!    carrying exactly 32 FIRST-SPEND sends (inline 2592 B pk), then 12
//!    blocks each carrying exactly 32 FOLLOW-UP sends (no pk), every block
//!    going through `{"template"}` -> assemble -> `{"hit"}` with the hit
//!    round trip timed (p50/p95/max per phase). Funding is self-calibrating:
//!    the miner first mines empty blocks until minted+released coinbase
//!    covers every stamped fee with margin (balance AND pending escrow —
//!    coinbase only becomes spendable at the seal), then seals the escrow in
//!    SEAL_RUN_MAX/ MAX_SEALS-legal chunks. Empty blocks also decay the
//!    drill chain's base fee toward 0, so fees stamped for landing bases
//!    <= 64 never underpay the landing charge of the tx-heavy blocks (those
//!    blocks push the base back up only a few steps of `max(1, base>>3)`).
//!
//! 2. `cost_only_counts` — IN-PROCESS, no node: for N in {32, 43, 64} x
//!    {first-spend, follow-up} faces, the verification/apply cost is
//!    measured by calling the real functions directly. With MAX_TXS=44
//!    (batch 34t) the N=43 faces assemble as within-cap rows; the N=64
//!    faces exceed the cap and go through the raw codec bypass. Every
//!    number from this test is labeled cost-only, not consensus acceptance:
//!    the drill prints each above-cap face's own refusal
//!    (`tx_count 64 exceeds MAX_TXS=44`) verbatim as part of the evidence.
//!    Faces measured (the node's real
//!    accept decomposition minus gossip/target/seed):
//!    - per-tx signature verify, sequential (tx_sign_msg + keys::verify);
//!    - whole-face signature verify on the node's REAL P-4 path
//!      (`verify_block_tx_signatures`, compiled in via the standard
//!      module-first `#[path]` include; scoped threads at
//!      min(available_parallelism, 8) — same caliper as bench-cpu);
//!    - per-tx codec (encode + decode round trip);
//!    - tx ids + the tx_root Merkle over the whole face;
//!    - whole-face state apply through the real `advance_block_v03`.
//!
//! Gate note: both drills are `#[ignore]`d; the normal gate run of this file
//! executes only the fast fixture-shape unit test at the bottom. No drill
//! workload ever runs uninvited.
//!
//! Every number below is printed straight from a measured `Duration` or a
//! byte count; nothing is hand-derived.

mod common;
#[path = "../src/first_spend.rs"]
mod first_spend;

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tnet_core::keys;
use tnet_core::state_v03::StateV03;
use tnet_core::tx;
use tnet_core::v03::{
    addr_bytes_of_pk, assemble_block, block_hash_v03, decode_tx_v03, encode_block_v03,
    encode_seal_v03, encode_tx_v03, genesis_anchor, merkle_root, pow_seed_v03, seal_leaf,
    sign_seal, tx_id_v03, tx_sign_msg, tx_weight, AssembleParams, BodyV03, SealV03, TxV03,
    MAX_BLOCK_BYTES, MAX_TXS, SEAL_RUN_MAX, TX_KIND_SEND,
};
use first_spend::verify_block_tx_signatures;

// ---------------- drill calipers (paper constants from the dispatch) ----------------

/// Fees are stamped for landing bases up to this bound. The end-to-end drill
/// decays the chain base to 0 with empty blocks before any tx phase, and the
/// 32-tx phases move it by at most a few steps of `max(1, base>>3)`, so 64
/// is a margin of >5x over anything the run can produce.
const FEE_STAMP_BASE: u64 = 64;
/// Measured blocks per phase (p50/p95/max sample count).
const MEASURED_BLOCKS: u64 = 12;
/// Txs per measured block = the cap on trial when this drill was written
/// (32; the cap is 44 since batch 34t). Kept at 32 — a legal subset under
/// the new cap — so the measured faces stay comparable across the ruling.
const TXS_PER_BLOCK: usize = 32;
/// Fee-margin floor added to every funded balance.
const FUND_MARGIN: u64 = 1_000;
/// The node's rpc `{"submit"}` face is rate-limited to 120 txs / 60 s per
/// peer IP (genesis.rs SUBMIT_RATE, a spam backstop; templates and hits are
/// unlimited). The drill submits ~1,152 txs from one IP, so every submit is
/// paced to ~96/min — under the limiter with margin. This stretches the
/// submit phases to ~12 min of wall clock; the MEASURED metric is the hit
/// round trip, which pacing never touches.
const SUBMIT_PACING_MS: u64 = 620;
/// Empty blocks mined before ANY tx is submitted: the drill chain's base fee
/// starts at FEE_BASE_INITIAL=1000 and decays by max(1, base>>3) per
/// underweight block — 70 blocks drive it to 0, so the pool-admission floor
/// (which prices the NEXT height's schedule base against the tx weight,
/// signatures excluded) can never refuse a fee stamped for base<=64.
const BASE_DECAY_BLOCKS: u64 = 70;

// ---------------- node process handling (kill on every exit path) ----------------

struct NodeProc {
    child: Child,
}

/// Owns the spawned node; Drop kills and reaps it, so a panic mid-test
/// cannot leak a vidid-genesis exe (which would lock the target binary on
/// Windows). Test-mode nodes only (TN_TEST_SKIP_GPU=1): no GPU is ever
/// touched, so a hard kill is the same safe shape the other fleet drills use.
struct Kid {
    node: Option<NodeProc>,
    log_path: PathBuf,
    err_path: PathBuf,
}

impl Kid {
    /// batch 34n 2b-ii: rpc AND gossip both ride `:0`; the caller learns the
    /// real rpc address off `log_path` via `common::wait_listening_port`.
    fn spawn(data_dir: &Path, tag: &str) -> Kid {
        let log_path = data_dir.join(format!("{tag}-stdout.log"));
        let out = std::fs::File::create(&log_path).expect("stdout log");
        let err_path = data_dir.join(format!("{tag}-stderr.log"));
        let err = std::fs::File::create(&err_path).expect("stderr log");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
        cmd.arg("--mode").arg("ordering");
        cmd.arg("--data").arg(data_dir);
        cmd.arg("--rpc").arg("127.0.0.1:0");
        cmd.arg("--gossip").arg("127.0.0.1:0");
        cmd.env("TN_TEST_SKIP_GPU", "1");
        cmd.stdout(Stdio::from(out));
        cmd.stderr(Stdio::from(err));
        Kid {
            node: Some(NodeProc {
                child: cmd.spawn().expect("spawn vidid-genesis"),
            }),
            log_path,
            err_path,
        }
    }

    fn kill(&mut self) {
        if let Some(mut n) = self.node.take() {
            let _ = n.child.kill();
            let _ = n.child.wait();
        }
    }
}

impl Drop for Kid {
    fn drop(&mut self) {
        self.kill();
    }
}

// ---------------- rpc / timing helpers (scale-drill pattern) ----------------

fn rpc_raw(addr: &str, request: &str) -> Value {
    let stream = TcpStream::connect(addr).expect("connect rpc");
    stream.set_read_timeout(Some(Duration::from_secs(120))).ok();
    let mut stream = stream;
    stream.write_all(request.as_bytes()).expect("write rpc");
    stream.write_all(b"\n").expect("write rpc newline");
    stream.flush().expect("flush rpc");
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read rpc response");
    // 34m: drain to EOF before dropping - the node then closes first, so
    // this client never lands in TIME_WAIT on its ephemeral port (Windows
    // reuses the same source port for the next connect to the same node
    // port -> WSAEADDRINUSE under gate pressure; 34l-fix doctrine).
    loop {
        let mut sink = [0u8; 4096];
        match reader.read(&mut sink) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
    serde_json::from_str(line.trim()).expect("rpc json")
}

fn tip_height(addr: &str) -> u64 {
    rpc_raw(addr, r#"{"tip":null}"#)
        .pointer("/tip/height")
        .and_then(Value::as_u64)
        .expect("tip height")
}

fn wait_tip(addr: &str, want_h: u64, cap_secs: u64) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(cap_secs);
    loop {
        if tip_height(addr) >= want_h {
            return tip_height(addr);
        }
        if Instant::now() >= deadline {
            panic!("tip never reached {want_h} within {cap_secs}s");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn acct_field(addr: &str, hex66: &str, field: &str) -> u64 {
    rpc_raw(addr, &format!(r#"{{"acct":{{"a":"{hex66}"}}}}"#))
        .pointer(&format!("/acct/{field}"))
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("acct/{field} missing for {hex66}"))
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hex32(s: &str) -> [u8; 32] {
    let b = tx::hex_to_bytes(s).expect("hex");
    <[u8; 32]>::try_from(b.as_slice()).expect("32B")
}

fn pct(samples: &mut [Duration]) -> (Duration, Duration, Duration) {
    samples.sort();
    let p50 = samples[samples.len() / 2];
    let p95 = samples[(samples.len() as f32 * 0.95).ceil() as usize - 1];
    (p50, p95, samples[samples.len() - 1])
}

fn stats_line(label: &str, samples: &mut [Duration]) {
    let n = samples.len();
    let (p50, p95, mx) = pct(samples);
    println!(
        "{label:<44}: n={n:<4} p50={:>10}ms p95={:>10}ms max={:>10}ms",
        ms(p50),
        ms(p95),
        ms(mx)
    );
}

fn ms(d: Duration) -> String {
    format!("{:.2}", d.as_secs_f64() * 1000.0)
}

fn uniq_dir(prefix: &str) -> PathBuf {
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let d = std::env::temp_dir().join(format!(
        "{prefix}_{}_{}",
        std::process::id(),
        uniq
    ));
    std::fs::create_dir_all(&d).expect("temp dir");
    d
}

// ---------------- tx construction (both drills share the shapes) ----------------

/// Deterministic keygen seed that stays INJECTIVE across a wide index range:
/// the 64-bit index is spread over all 8 seed bytes (an `idx mod 256` mix
/// would collide sender i with sender i+256 — real nonce conflicts).
fn mix_seed(tag: u8, idx: u64) -> [u8; 32] {
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = (i as u8)
            .wrapping_mul(tag)
            .wrapping_add(((idx >> (8 * (i % 8))) & 0xff) as u8);
    }
    seed
}

/// A send from a keypair. `first` decides the load class: true = first spend
/// (inline 2592 B pk), false = follow-up (no pk; the caller must have the
/// address registered wherever it is applied). The fee is stamped for
/// landing bases up to [`FEE_STAMP_BASE`] at the fixed point, then the tx is
/// signed LAST (fee is inside the signed message).
fn make_send(tag: u8, idx: u64, nonce: u64, first: bool, to: [u8; 33]) -> (TxV03, Vec<u8>) {
    let (sk, pk) = keys::keypair_from_seed(&mix_seed(tag, idx));
    let mut t = TxV03 {
        htlc: None,
        kind: TX_KIND_SEND,
        from: addr_bytes_of_pk(&pk),
        nonce,
        fee: 0,
        to,
        amount: 1,
        ops: Vec::new(),
        gov: None,
        first_pk: first.then(|| pk.clone()),
        sig: Vec::new(),
    };
    t.fee = common::fee_for(FEE_STAMP_BASE, &t);
    let msg = tx_sign_msg(&t).expect("sign msg");
    t.sig = keys::sign(&sk, &msg).expect("sign");
    (t, pk)
}

/// `to` addresses: ver byte + little-endian index, distinct per recipient.
fn sink_addr(i: u64) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    a[1..9].copy_from_slice(&i.to_le_bytes());
    a
}

fn submit_ok(rpc: &str, face_hex: &str, ctx: &str) {
    std::thread::sleep(Duration::from_millis(SUBMIT_PACING_MS));
    let r = rpc_raw(rpc, &format!(r#"{{"submit":{{"tx":"{face_hex}"}}}}"#));
    assert_eq!(
        r.pointer("/ok").and_then(Value::as_bool),
        Some(true),
        "{ctx}: submit refused: {r}"
    );
}

// ---------------- drill 1: N=32 end-to-end through the real node ----------------

/// One template -> assemble -> hit cycle over the CURRENT pool; returns
/// (hash, face bytes, hit round trip, template base_fee). The body is
/// exactly the template's tx order (the template's state_root is computed
/// for that order — reordering would change the state commitment).
#[allow(clippy::too_many_arguments)] // fix-form: allow 优先,e2e_soak:472 在案先例,struct 备选候窗,34zP123
fn mine_pooled_block(
    rpc: &str,
    miner_hex: &str,
    miner: [u8; 33],
    height: u64,
    prev: &mut [u8; 32],
    prev_ts: &mut u64,
    seals: Vec<SealV03>,
    expect_count: usize,
    expect_faces: Option<&BTreeSet<String>>,
    label: &str,
) -> ([u8; 32], usize, Duration, u64) {
    let seal_wires: Vec<String> = seals
        .iter()
        .map(|s| to_hex(&encode_seal_v03(s).expect("encode seal")))
        .collect();
    let seal_refs: Vec<&str> = seal_wires.iter().map(|s| s.as_str()).collect();
    let tpl = rpc_raw(
        rpc,
        &format!(
            r#"{{"template":{{"miner":"{miner_hex}","seals":{}}}}}"#,
            serde_json::to_string(&seal_refs).expect("seal refs")
        ),
    )
    .get("template")
    .cloned()
    .unwrap_or_else(|| panic!("{label}: template refused at h={height}"));
    assert_eq!(
        tpl.get("height").and_then(Value::as_u64),
        Some(height),
        "{label}: template height"
    );
    let body_txs: Vec<TxV03> = tpl
        .get("txs")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(|h| {
                    decode_tx_v03(&tx::hex_to_bytes(h).expect("tx hex")).expect("template tx decode")
                })
                .collect()
        })
        .expect("template txs");
    assert_eq!(
        body_txs.len(),
        expect_count,
        "{label}: h={height} pooled count {} != expected {expect_count}",
        body_txs.len()
    );
    if let Some(want) = expect_faces {
        let got: BTreeSet<String> = body_txs
            .iter()
            .map(|t| to_hex(&encode_tx_v03(t).expect("re-encode")))
            .collect();
        assert_eq!(&got, want, "{label}: pooled set != submitted set");
    }
    let base_fee = tpl.get("base_fee").and_then(Value::as_u64).unwrap_or(0);
    let fee_burned = tpl.get("fee_burned").and_then(Value::as_u64).unwrap_or(0);
    // the node's pricing must equal the drill-side schedule walk (every
    // block in this drill is underweight in the sig-excluded fee weight, so
    // the walks coincide by construction — assert it, never assume it)
    assert_eq!(
        base_fee,
        common::drill_base_fee(height),
        "{label}: h={height} template base_fee walks the drill schedule"
    );
    assert_eq!(
        fee_burned,
        common::drill_fee_burned(height, &body_txs),
        "{label}: h={height} template fee_burned == the drill-side charge sum"
    );
    let params = AssembleParams {
        height,
        prev: hex32(tpl.get("prev").and_then(Value::as_str).expect("prev")),
        ts: *prev_ts + 1,
        bits: tpl.get("bits").and_then(Value::as_u64).expect("bits") as u8,
        miner,
        state_root: tpl.get("state_root").and_then(Value::as_str).map(hex32),
        base_fee,
        fee_burned,
    };
    let mut block = assemble_block(
        &params,
        &BodyV03 {
            txs: body_txs,
            seals,
            vouches: vec![],
        },
    )
    .unwrap_or_else(|e| panic!("{label}: assemble h{height}: {e}"));
    block.header.unit.seed =
        pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
    let hash = block_hash_v03(&block).expect("block hash");
    let face = to_hex(&encode_block_v03(&block).expect("encode block"));
    let face_bytes = face.len() / 2;
    let t0 = Instant::now();
    let hit = rpc_raw(rpc, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#));
    let hit_rt = t0.elapsed();
    assert_eq!(
        hit.pointer("/hitr/ok").and_then(Value::as_bool),
        Some(true),
        "{label}: h={height} accepted (response: {hit})"
    );
    *prev = hash;
    *prev_ts = params.ts;
    (hash, face_bytes, hit_rt, base_fee)
}

/// A multi-height escrow seal over `heights` (all mined by `miner`), within
/// the SEAL_RUN_MAX span cap. Real ML-DSA-87 signature over the real leaves.
fn make_range_seal(
    sk: &[u8],
    pk: &[u8],
    miner: &[u8; 33],
    hashes: &BTreeMap<u64, [u8; 32]>,
    heights: &[u64],
) -> SealV03 {
    let first = *heights.first().expect("first");
    let last = *heights.last().expect("last");
    assert!(
        last - first < SEAL_RUN_MAX,
        "seal span {} exceeds SEAL_RUN_MAX={SEAL_RUN_MAX}",
        last - first + 1
    );
    let leaves: Vec<[u8; 32]> = heights.iter().map(|h| seal_leaf(*h, &hashes[h])).collect();
    let mut seal = SealV03 {
        carries_pk: true,
        miner: *miner,
        first_height: first,
        last_height: last,
        count: leaves.len() as u32,
        block_root: merkle_root(&leaves),
        pk: Some(pk.to_vec()),
        sig: Vec::new(),
    };
    sign_seal(sk, pk, &mut seal).expect("sign seal");
    seal
}

#[test]
#[ignore = "tx throughput: run explicitly in release, one drill at a time (--exact)"]
fn n32_end_to_end() {
    let _fleet = common::FleetLock::acquire("n32_end_to_end");

    // ---- identities: M = miner + funder; senders are minted per phase ----
    let (m_sk, m_pk) = keys::keypair_from_seed(&mix_seed(200, 0));
    let m_addr = addr_bytes_of_pk(&m_pk);
    let m_hex = to_hex(&m_addr);

    let senders = MEASURED_BLOCKS as usize * TXS_PER_BLOCK; // fresh key per measured tx
    // Per-sender funding: first-spend stamp + follow-up stamp + amount +
    // margin. M's own funding spends pay one stamp each (tips return — M
    // mines every block, so every overpay comes straight back).
    let (fs_probe, _) = make_send(101, 1, 0, true, sink_addr(0));
    let (fu_probe, _) = make_send(101, 1, 1, false, sink_addr(0));
    let fund_i = fs_probe.fee + fu_probe.fee + 1 + FUND_MARGIN;
    let m_own = fs_probe.fee + fu_probe.fee * (senders as u64 - 1);
    let need = fund_i * senders as u64 + m_own + FUND_MARGIN;

    let base = uniq_dir("txtp32");
    let mut kid = Kid::spawn(&base, "ord");
    let rpc = common::wait_listening_port(
        &kid.log_path,
        "node rpc listening on ",
        &kid.err_path,
    );
    assert_eq!(tip_height(&rpc), 0, "fresh chain");
    let anchor = genesis_anchor().expect("genesis anchor");
    let mut prev: [u8; 32] = anchor;
    let mut prev_ts: u64 = 0;
    let mut hashes: BTreeMap<u64, [u8; 32]> = BTreeMap::new();

    println!("\n==== TX THROUGHPUT: n32_end_to_end (release, hermetic, TN_TEST_SKIP_GPU=1) ====");
    println!(
        "plan: {senders} funded senders, {MEASURED_BLOCKS} measured first-spend blocks + {MEASURED_BLOCKS} follow-up blocks, {TXS_PER_BLOCK} txs each; fee stamp base {FEE_STAMP_BASE}; funding need {need} atoms"
    );

    // ---- phase F: mine empty blocks until minted coinbase (balance +
    // pending escrow — the escrow only becomes spendable at the seal)
    // covers every stamped fee with margin ----
    let t_fund = Instant::now();
    let mut mined: u64 = 0;
    while mined < BASE_DECAY_BLOCKS
        || acct_field(&rpc, &m_hex, "balance") + acct_field(&rpc, &m_hex, "escrow") < need
    {
        assert!(
            mined < 2_000,
            "funding did not converge after 2000 empty blocks"
        );
        mined += 1;
        let (hash, _, _, _) = mine_pooled_block(
            &rpc, &m_hex, m_addr, mined, &mut prev, &mut prev_ts, vec![], 0, None, "fund",
        );
        hashes.insert(mined, hash);
    }
    let decayed_base = common::drill_base_fee(mined + 1);
    assert!(
        decayed_base <= FEE_STAMP_BASE,
        "base must have decayed to the stamp bound before any tx: next base {decayed_base}"
    );
    println!(
        "F: {mined} empty blocks -> M minted {} (balance {} + escrow {}) >= need {need}; schedule base decayed to {decayed_base} (stamp bound {FEE_STAMP_BASE}); wall {} ms",
        acct_field(&rpc, &m_hex, "balance") + acct_field(&rpc, &m_hex, "escrow"),
        acct_field(&rpc, &m_hex, "balance"),
        acct_field(&rpc, &m_hex, "escrow"),
        ms(t_fund.elapsed())
    );

    // ---- seal the escrow in SEAL_RUN_MAX spans, <= MAX_SEALS per block ----
    let mut remaining: Vec<u64> = (1..=mined).collect();
    let mut seal_blocks = 0u64;
    while !remaining.is_empty() {
        let take: Vec<u64> = remaining
            .drain(..remaining.len().min(4 * SEAL_RUN_MAX as usize))
            .collect();
        let seals: Vec<SealV03> = take
            .chunks(SEAL_RUN_MAX as usize)
            .map(|ch| make_range_seal(&m_sk, &m_pk, &m_addr, &hashes, ch))
            .collect();
        seal_blocks += 1;
        mined += 1;
        let (hash, _, _, _) = mine_pooled_block(
            &rpc, &m_hex, m_addr, mined, &mut prev, &mut prev_ts, seals, 0, None, "seal",
        );
        hashes.insert(mined, hash);
    }
    let released = acct_field(&rpc, &m_hex, "balance");
    assert!(released >= need, "escrow release fell short: {released} < {need}");
    println!("S: {seal_blocks} seal blocks -> escrow released, M balance {released} (>= need {need})");

    // ---- fund the senders from M in TXS_PER_BLOCK batches ----
    let t_fa = Instant::now();
    let mut m_nonce: u64 = 0;
    let fund_blocks = senders.div_ceil(TXS_PER_BLOCK);
    for batch in 0..fund_blocks {
        let mut faces: BTreeSet<String> = BTreeSet::new();
        for k in 0..TXS_PER_BLOCK {
            let si = batch * TXS_PER_BLOCK + k;
            if si >= senders {
                break;
            }
            // THE SAME identity the measured phases spend from (make_send
            // derives tag 31, idx si+1): funding a different keypair would
            // leave every measured tx spend-from-an-unfunded-address.
            let (_sk, pk) = keys::keypair_from_seed(&mix_seed(31, si as u64 + 1));
            let mut t = TxV03 {
                htlc: None,
                kind: TX_KIND_SEND,
                from: m_addr,
                nonce: m_nonce,
                fee: 0,
                to: addr_bytes_of_pk(&pk),
                amount: fund_i,
                ops: Vec::new(),
                gov: None,
                first_pk: (m_nonce == 0).then(|| m_pk.clone()),
                sig: Vec::new(),
            };
            t.fee = 0;
            common::stamp_drill_fee(mined + 1, &mut t); // lands at h=mined+1 (base 0 post-decay)
            let msg = tx_sign_msg(&t).expect("sign msg");
            t.sig = keys::sign(&m_sk, &msg).expect("sign");
            m_nonce += 1;
            let f = to_hex(&encode_tx_v03(&t).expect("fund enc"));
            submit_ok(&rpc, &f, "fund");
            faces.insert(f);
        }
        mined += 1;
        mine_pooled_block(
            &rpc,
            &m_hex,
            m_addr,
            mined,
            &mut prev,
            &mut prev_ts,
            vec![],
            faces.len(),
            Some(&faces),
            "fund-batch",
        );
    }
    println!(
        "FA: funded {senders} senders in {fund_blocks} blocks ({m_nonce} M-spends), wall {} ms",
        ms(t_fa.elapsed())
    );

    // ---- phase MA: MEASURED first-spend blocks (senders spend, inline pk) ----
    let mut hit_fs: Vec<Duration> = Vec::new();
    let mut face_bytes_fs: Vec<usize> = Vec::new();
    let mut bases_fs: Vec<u64> = Vec::new();
    let t_ma = Instant::now();
    for b in 0..MEASURED_BLOCKS {
        let mut faces: BTreeSet<String> = BTreeSet::new();
        for k in 0..TXS_PER_BLOCK {
            let si = b as usize * TXS_PER_BLOCK + k;
            let (t, _) = make_send(31, si as u64 + 1, 0, true, sink_addr(1_000_000 + si as u64));
            assert_eq!(t.first_pk.as_ref().map(|p| p.len()), Some(keys::PK_LEN));
            let f = to_hex(&encode_tx_v03(&t).expect("fs enc"));
            submit_ok(&rpc, &f, "first-spend");
            faces.insert(f);
        }
        mined += 1;
        let (_, face_b, rt, bfee) = mine_pooled_block(
            &rpc,
            &m_hex,
            m_addr,
            mined,
            &mut prev,
            &mut prev_ts,
            vec![],
            TXS_PER_BLOCK,
            Some(&faces),
            "MA",
        );
        hit_fs.push(rt);
        face_bytes_fs.push(face_b);
        bases_fs.push(bfee);
    }
    println!(
        "MA: {MEASURED_BLOCKS} first-spend blocks accepted, wall {} ms; landing bases {bases_fs:?}",
        ms(t_ma.elapsed())
    );

    // ---- phase MB: MEASURED follow-up blocks (same senders, nonce 1, no pk) ----
    let mut hit_fu: Vec<Duration> = Vec::new();
    let mut face_bytes_fu: Vec<usize> = Vec::new();
    let mut bases_fu: Vec<u64> = Vec::new();
    let t_mb = Instant::now();
    for b in 0..MEASURED_BLOCKS {
        let mut faces: BTreeSet<String> = BTreeSet::new();
        for k in 0..TXS_PER_BLOCK {
            let si = b as usize * TXS_PER_BLOCK + k;
            let (t, _) = make_send(31, si as u64 + 1, 1, false, sink_addr(2_000_000 + si as u64));
            assert!(t.first_pk.is_none(), "follow-up must not carry a pk");
            let f = to_hex(&encode_tx_v03(&t).expect("fu enc"));
            submit_ok(&rpc, &f, "follow-up");
            faces.insert(f);
        }
        mined += 1;
        let (_, face_b, rt, bfee) = mine_pooled_block(
            &rpc,
            &m_hex,
            m_addr,
            mined,
            &mut prev,
            &mut prev_ts,
            vec![],
            TXS_PER_BLOCK,
            Some(&faces),
            "MB",
        );
        hit_fu.push(rt);
        face_bytes_fu.push(face_b);
        bases_fu.push(bfee);
    }
    println!(
        "MB: {MEASURED_BLOCKS} follow-up blocks accepted, wall {} ms; landing bases {bases_fu:?}",
        ms(t_mb.elapsed())
    );

    // ---- convergence + on-chain spot checks ----
    assert_eq!(wait_tip(&rpc, mined, 120), mined, "tip reached");
    // sender idx 1 (phase tag 31) spent once per phase -> nonce 2; its
    // first-spend sink holds its 1 atom.
    let (probe, probe_pk) = make_send(31, 1, 1, false, sink_addr(2_000_001));
    let _ = probe;
    let chk_acct = rpc_raw(
        &rpc,
        &format!(r#"{{"acct":{{"a":"{}"}}}}"#, to_hex(&addr_bytes_of_pk(&probe_pk))),
    );
    assert_eq!(
        chk_acct.pointer("/acct/nonce").and_then(Value::as_u64),
        Some(2),
        "sender idx 1 spent once per phase"
    );
    let sink0 = rpc_raw(
        &rpc,
        &format!(r#"{{"acct":{{"a":"{}"}}}}"#, to_hex(&sink_addr(1_000_001))),
    );
    assert_eq!(
        sink0.pointer("/acct/balance").and_then(Value::as_u64),
        Some(1),
        "first-spend sink holds its 1 atom"
    );
    kid.kill();

    // ---- the report ----
    let fs_wire_mean = face_bytes_fs.iter().sum::<usize>() as f64 / face_bytes_fs.len() as f64;
    let fu_wire_mean = face_bytes_fu.iter().sum::<usize>() as f64 / face_bytes_fu.len() as f64;
    println!("---- END-TO-END ACCEPT (hit round trip), {TXS_PER_BLOCK}-tx blocks ----");
    stats_line("first-spend blocks (32x inline-pk sends)", &mut hit_fs);
    stats_line("follow-up blocks  (32x no-pk sends)", &mut hit_fu);
    println!(
        "block face bytes: first-spend mean {:.0} B ({:.1}% of MAX_BLOCK_BYTES={}); follow-up mean {:.0} B ({:.1}%)",
        fs_wire_mean,
        fs_wire_mean / MAX_BLOCK_BYTES as f64 * 100.0,
        MAX_BLOCK_BYTES,
        fu_wire_mean,
        fu_wire_mean / MAX_BLOCK_BYTES as f64 * 100.0
    );
    println!(
        "per-tx wire (face bytes / 32): first-spend ~{:.0} B, follow-up ~{:.0} B (dispatch calipers: 7.3 KB / 4.7 KB)",
        fs_wire_mean / TXS_PER_BLOCK as f64,
        fu_wire_mean / TXS_PER_BLOCK as f64
    );
    let measured = 2 * MEASURED_BLOCKS as usize;
    println!(
        "chain: {mined} blocks total ({} empty + {seal_blocks} seal + {fund_blocks} fund + {measured} measured)",
        mined as usize - seal_blocks as usize - fund_blocks - measured
    );
    println!("=============================================================================");
    std::fs::remove_dir_all(&base).ok();
}

// ---------------- drill 2: cost-only counts (43/64 bypass the cap) ----------------

/// In-process verification/apply cost of bodies the count cap refuses.
/// EVERY number here is cost-only, not consensus acceptance: the node's
/// encode/assemble/decode count checks reject these faces (the refusals are
/// printed verbatim below). The faces measured are the node's real accept
/// decomposition minus gossip/target/seed: sig verify (seq + the real P-4
/// parallel path), codec, tx ids + root, whole-face state apply.
#[test]
#[ignore = "tx throughput: run explicitly in release, one drill at a time (--exact)"]
fn cost_only_counts() {
    let _fleet = common::FleetLock::acquire("cost_only_counts");

    const ITERS: usize = 50;
    const APPLY_ITERS: usize = 30;
    const H: u64 = 200;

    let (_m_sk, m_pk) = keys::keypair_from_seed(&mix_seed(200, 0));
    let miner = addr_bytes_of_pk(&m_pk);

    println!("\n==== TX THROUGHPUT: cost_only_counts (release, in-process) ====");
    println!(
        "COST-ONLY, NOT CONSENSUS ACCEPTANCE: MAX_TXS={MAX_TXS}; every N>{MAX_TXS} face below is REFUSED by the count checks (verbatim per face) and only its verification/apply cost is measured; within-cap faces assemble as reference rows. threads(par)=min(available_parallelism,8)."
    );
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 8);

    for &(count, first) in &[
        (32usize, true),
        (32, false),
        (43, true),
        (43, false),
        (64, true),
        (64, false),
    ] {
        let class = if first { "first-spend" } else { "follow-up" };
        let nonce = if first { 0 } else { 1 };

        // ---- fixtures: `count` distinct senders, fee-stamped + signed ----
        let t0 = Instant::now();
        let mut txs: Vec<TxV03> = Vec::with_capacity(count);
        let mut pks: Vec<Vec<u8>> = Vec::with_capacity(count);
        for i in 0..count {
            let (t, pk) = make_send(
                23,
                (i + 1) as u64,
                nonce,
                first,
                sink_addr(5_000_000 + i as u64),
            );
            txs.push(t);
            pks.push(pk);
        }
        let mut wire_sum = 0usize;
        for t in &txs {
            wire_sum += encode_tx_v03(t).expect("fixture encode").len();
        }
        let body_bytes = wire_sum + 1; // + tx_count varint (<=127 -> 1 B)
        println!(
            "\n---- N={count} {class} ---- fixtures {} ms; per-tx wire {} B (uniform); body ~{body_bytes} B = {:.1}% of MAX_BLOCK_BYTES={MAX_BLOCK_BYTES}",
            ms(t0.elapsed()),
            wire_sum / count,
            body_bytes as f64 / MAX_BLOCK_BYTES as f64 * 100.0
        );
        if body_bytes <= MAX_BLOCK_BYTES {
            println!(
                "  body fit: YES ({body_bytes} <= {MAX_BLOCK_BYTES}); txs of this class to fill the body: {} (MAX_TXS allows {MAX_TXS})",
                MAX_BLOCK_BYTES / (wire_sum / count)
            );
        } else {
            println!(
                "  body fit: NO ({body_bytes} > {MAX_BLOCK_BYTES}) — this load cannot exist on chain at any count"
            );
        }

        // ---- the count cap's own verdict (assemble path; the encode/decode
        // paths carry the same cap): N=32 is the within-cap reference row,
        // N>32 must refuse and the refusal is printed verbatim ----
        let probe = assemble_block(
            &AssembleParams {
                height: H,
                prev: genesis_anchor().expect("anchor"),
                ts: H,
                bits: 4,
                miner,
                state_root: None,
                base_fee: 0,
                fee_burned: 0,
            },
            &BodyV03 {
                txs: txs.clone(),
                seals: vec![],
                vouches: vec![],
            },
        );
        if count > MAX_TXS {
            let refusal = probe.expect_err("an above-cap face must refuse");
            println!("  consensus refusal (verbatim): {refusal}");
        } else {
            assert!(probe.is_ok(), "the within-cap reference row must assemble");
            println!("  within cap ({count} <= MAX_TXS={MAX_TXS}): assembles (reference row)");
        }

        // ---- per-tx signature verify, SEQUENTIAL (each tx against ITS pk) ----
        let mut per_tx: Vec<Duration> = Vec::with_capacity(count);
        let t0 = Instant::now();
        for (t, pk) in txs.iter().zip(pks.iter()) {
            let s = Instant::now();
            let msg = tx_sign_msg(t).expect("sign msg");
            assert!(keys::verify(pk, &msg, &t.sig), "seq verify");
            per_tx.push(s.elapsed());
        }
        stats_line("sig verify SEQ per tx", &mut per_tx);
        println!("  seq whole face: {} ms", ms(t0.elapsed()));

        // ---- whole-face verify on the node's REAL P-4 parallel path ----
        // registry view: follow-ups resolve via the pre-block registry;
        // first-spends carry their pk inline (empty registry view).
        let registered: BTreeMap<[u8; 33], Vec<u8>> = if first {
            BTreeMap::new()
        } else {
            txs.iter()
                .zip(pks.iter())
                .map(|(t, pk)| (t.from, pk.clone()))
                .collect()
        };
        assert!(
            verify_block_tx_signatures(&registered, &txs).is_ok(),
            "fixture signatures must verify on the real path"
        );
        let mut par: Vec<Duration> = Vec::with_capacity(ITERS);
        for _ in 0..ITERS {
            let s = Instant::now();
            assert!(verify_block_tx_signatures(&registered, &txs).is_ok());
            par.push(s.elapsed());
        }
        stats_line(
            &format!("sig verify PAR face ({threads}T, node P-4)"),
            &mut par,
        );

        // ---- codec: decode per tx (the verify-side cost) ----
        let mut dec_per_tx: Vec<Duration> = Vec::with_capacity(count);
        for t in &txs {
            let wire = encode_tx_v03(t).expect("enc");
            let s = Instant::now();
            let back = decode_tx_v03(&wire).expect("dec");
            dec_per_tx.push(s.elapsed());
            assert_eq!(
                to_hex(&encode_tx_v03(&back).expect("re-enc")),
                to_hex(&wire),
                "codec roundtrip"
            );
        }
        stats_line("decode per tx", &mut dec_per_tx);

        // ---- tx ids + tx_root over the whole face ----
        let mut roots: Vec<Duration> = Vec::with_capacity(APPLY_ITERS);
        for _ in 0..APPLY_ITERS {
            let s = Instant::now();
            let ids: Vec<[u8; 32]> = txs
                .iter()
                .map(tx_id_v03)
                .collect::<Result<_, String>>()
                .expect("tx ids");
            let root = merkle_root(&ids);
            roots.push(s.elapsed());
            assert_eq!(root.len(), 32);
        }
        stats_line("tx ids + tx_root (whole face)", &mut roots);

        // ---- whole-face state apply through the real advance ----
        // Preload: sender balance = fee + amount (fee == the base charge at
        // the stamp, tip 0); follow-up senders pre-registered at nonce 1.
        let base_state = {
            let mut st = StateV03::default();
            for (t, pk) in txs.iter().zip(pks.iter()) {
                st.balances.insert(t.from, t.fee + t.amount);
                if t.first_pk.is_none() {
                    st.pubkeys.insert(t.from, pk.clone());
                    st.nonces.insert(t.from, nonce);
                }
            }
            st
        };
        let mut applies: Vec<Duration> = Vec::with_capacity(APPLY_ITERS);
        for _ in 0..APPLY_ITERS {
            let mut st = base_state.clone();
            let s = Instant::now();
            st.advance_block_v03(H, miner, &txs, FEE_STAMP_BASE, &[])
                .unwrap_or_else(|e| panic!("advance N={count} {class}: {e}"));
            applies.push(s.elapsed());
        }
        stats_line("state apply face (advance_block_v03)", &mut applies);
    }

    println!("\ncost-only accounting: SEQ per-tx + PAR face + codec + ids/root + advance are INDEPENDENT faces; the node's real accept runs them once each per block (plus gossip/target/seed checks, not measured here). NOTHING above is a consensus acceptance claim for N>32.");
    println!("=============================================================================");
}

// ---------------- gate-visible unit test: the fixture shapes ----------------

/// The two load classes are what the report claims: a first-spend send
/// carries the inline 2592 B pk (+ the presence byte) over a follow-up send,
/// everything else byte-equal at the same fee-varint length.
#[test]
fn fixture_shapes_are_the_reported_classes() {
    let (fs, _) = make_send(201, 9, 0, true, sink_addr(9_000_001));
    let (fu, _) = make_send(201, 9, 1, false, sink_addr(9_000_002));
    let fs_wire = encode_tx_v03(&fs).expect("fs wire").len();
    let fu_wire = encode_tx_v03(&fu).expect("fu wire").len();
    assert_eq!(
        fs.first_pk.as_ref().map(|p| p.len()),
        Some(keys::PK_LEN),
        "first spend carries the full inline pk"
    );
    assert!(fu.first_pk.is_none(), "follow-up carries no pk");
    assert_eq!(
        fs_wire - fu_wire,
        keys::PK_LEN,
        "the load-class delta is exactly the inline pk (2592 B); the presence byte exists in both classes"
    );
    assert_eq!(fs.nonce, 0);
    assert_eq!(fu.nonce, 1);
    // the fee stamps sit at the admission fixed point for FEE_STAMP_BASE
    let w_fs = tx_weight(&fs).expect("fs weight");
    let w_fu = tx_weight(&fu).expect("fu weight");
    assert_eq!(fs.fee, FEE_STAMP_BASE * w_fs, "first-spend fee at the fixed point");
    assert_eq!(fu.fee, FEE_STAMP_BASE * w_fu, "follow-up fee at the fixed point");
}
