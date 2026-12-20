// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.

//! bench-cpu — CPU performance benchmark harness against the genesis budget gate.
//!
//! std-only (no criterion — offline environment): `std::time::Instant` per
//! iteration + hand-rolled p50/p95/max over the per-iteration samples.
//! Release mode only — debug numbers are not measurements.
//!
//! Scenarios mirror the node's CPU acceptance path (genesis.rs accept_phase1 +
//! state_transition) re-expressed over tnet-core primitives, which is the same
//! library the node links. The tx-signature precheck mirrors
//! first_spend::verify_block_tx_signatures logic exactly. All data is
//! synthetic; keys come from `keys::keypair_from_seed` with fixed seeds — no
//! real key file is ever read. No GPU, no live chain, no network port.
//!
//! Budget gate (mainnet genesis spec v0.3, 2026-11-17):
//!   block verify (excl. inference) < 50ms | state_root (10^6 accounts) < 2s
//!   verify 32 signatures < 5ms            | sync 1000 blocks < 60s
//! Verdict rule: PASS iff p95(per-iteration) < budget (max reported too).
//! The LLM-inference unit fields (toks/prompt_sha/logits_digest) are NOT
//! recomputed on the node's CPU cheap layer (they are the GPU recompute's
//! job — the budget explicitly excludes inference), so synthetic blocks fill
//! them with fixed bytes; `pow_digest` alone must hit the target because
//! `check_target_v2` runs on the CPU path.

use std::collections::BTreeMap;
use std::hint::black_box;
use std::time::Instant;

// Measures THE node's parallel block-signature
// precheck — the same function the bin's state_transition calls — included
// by path because tnet-node has no lib target (the module-first pattern its
// own tests use; first_spend.rs depends only on tnet_core + std).
#[path = "../../tnet-node/src/first_spend.rs"]
mod first_spend;

use first_spend::verify_block_tx_signatures;

use tnet_core::keys;
use tnet_core::state_v03::{state_root_v03, state_root_v03_at, StateV03};
use tnet_core::validate::{check_target_v2, pow_digest_of};
use tnet_core::v03::{
    addr_bytes_of_pk, assemble_block, bits_for_height_v03, block_hash_v03, decode_block_v03,
    encode_block_v03, genesis_anchor, merkle_root, pow_seed_v03, seal_leaf, seal_id_v03,
    sign_seal, tx_id_v03, tx_root_of_body, tx_sign_msg, validate_seal, validate_state_root_rule,
    validate_ts_v03, vouch_entry_leaf_id, AssembleParams, BodyV03, BlockV03, SealCtx,
    SealRelease,
    SealedRange, SealV03, SealVerdict, TxV03, STATE_ROOT_EVERY, TX_KIND_SEND,
};

/// A wall-clock "now" far enough in the future for every fixture timestamp
/// (validate_ts_v03 allows ts <= now + 600s).
const NOW_S: u64 = 1_900_000_000;

/// Fixed block interval for all synthetic chains: exactly the retarget ideal,
/// so bits stays at START_BITS for every height (schedule check = trivial).
const BLOCK_TS_STEP: u64 = 60;
const FIXTURE_BITS: u8 = 4;

// ---------------- harness ----------------

struct Stats {
    name: &'static str,
    iters: usize,
    p50_us: f64,
    p95_us: f64,
    max_us: f64,
    budget_us: Option<u64>,
    budget_label: &'static str,
    note: String,
}

fn summarize(
    name: &'static str,
    budget_us: Option<u64>,
    budget_label: &'static str,
    note: String,
    mut samples: Vec<f64>,
) -> Stats {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = samples.len();
    Stats {
        name,
        iters: n,
        p50_us: samples[n / 2],
        p95_us: samples[((n as f64 * 0.95) as usize).min(n - 1)],
        max_us: samples[n - 1],
        budget_us,
        budget_label,
        note,
    }
}

/// Warmup then measure: one Instant per iteration, microseconds as f64.
fn run_iters(warmup: usize, iters: usize, mut f: impl FnMut()) -> Vec<f64> {
    for _ in 0..warmup {
        f();
    }
    let mut out = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        f();
        out.push(t0.elapsed().as_secs_f64() * 1e6);
    }
    out
}

fn fmt_us(us: f64) -> String {
    if us >= 1000.0 {
        format!("{:.3}ms", us / 1000.0)
    } else {
        format!("{:.3}us", us)
    }
}

fn print_header() {
    println!(
        "{:<30} {:>6} {:>12} {:>12} {:>12} {:>10}  {:>6}",
        "scenario", "iters", "p50", "p95", "max", "budget", "verdict"
    );
    println!("{}", "-".repeat(96));
}

/// Print one result row; returns true when the budget line FAILED.
fn emit(s: Stats) -> bool {
    let failed = s.budget_us.map(|b| s.p95_us >= b as f64).unwrap_or(false);
    println!(
        "{:<30} {:>6} {:>12} {:>12} {:>12} {:>10}  {:>6}",
        s.name,
        s.iters,
        fmt_us(s.p50_us),
        fmt_us(s.p95_us),
        fmt_us(s.max_us),
        s.budget_label,
        if s.budget_us.is_some() {
            if failed { "FAIL" } else { "PASS" }
        } else {
            "info"
        }
    );
    if !s.note.is_empty() {
        println!("{:<30} note: {}", "", s.note);
    }
    failed
}

// ---------------- synthetic-data helpers ----------------

/// Deterministic 32B seed for keypair_from_seed (distinct per tag byte).
fn seed_bytes(tag: u8) -> [u8; 32] {
    std::array::from_fn(|i| tag.wrapping_mul(31).wrapping_add(i as u8 * 7 + 1))
}

/// Injective address builder for bulk fixture states: the first 8 identity
/// bytes carry the counter little-endian, so distinct counters give distinct
/// addresses; the remaining lanes are spread filler (ver byte 0x01 first).
fn addr_from_counter(i: u64) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    a[1..9].copy_from_slice(&i.to_le_bytes());
    a[9..17].copy_from_slice(&(i ^ 0xA5A5_A5A5_A5A5_A5A5).to_le_bytes());
    a[17..25].copy_from_slice(&i.rotate_left(17).to_le_bytes());
    a[25..33].copy_from_slice(&i.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes());
    a
}

fn hash_from_counter(i: u64) -> [u8; 32] {
    let mut h = [0u8; 32];
    h[..8].copy_from_slice(&i.to_le_bytes());
    h[8..16].copy_from_slice(&(!i).to_le_bytes());
    h[16..24].copy_from_slice(&i.rotate_left(33).to_le_bytes());
    h[24..32].copy_from_slice(&i.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes());
    h
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hex_decode_32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, pair) in s.as_bytes().chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
    out
}

// The local mirror of first_spend::verify_block_tx_signatures
// was replaced by the REAL node function, included by path above — the bench
// now measures what the node actually runs (parallel, scoped threads), not a
// serial re-implementation of it.

// ---------------- fixture: block-verify chain (tip h=149, block under test h=150) ----------------

struct BvFixture {
    /// [h] = header hash of block h; index 0 = genesis anchor.
    hashes: Vec<[u8; 32]>,
    /// [h] = block ts (h*60).
    ts: Vec<u64>,
    tip_height: u64,
    tip: [u8; 32],
    state: StateV03,
    miner: [u8; 33],
    wire: Vec<u8>,
}

fn build_bv_fixture() -> BvFixture {
    let (sk_m, pk_m) = keys::keypair_from_seed(&seed_bytes(0xA1));
    let miner = addr_bytes_of_pk(&pk_m);
    let (sk_s, pk_s) = keys::keypair_from_seed(&seed_bytes(0xB2));
    let sender = addr_bytes_of_pk(&pk_s);

    // history 1..=149: empty blocks, single miner, ideal ts schedule
    let mut st = StateV03::default();
    let mut hashes = vec![genesis_anchor().expect("genesis anchor")];
    let mut ts = vec![0u64];
    let mut prev = hashes[0];
    for h in 1..=149u64 {
        st.advance_block_v03(h, miner, &[], 0, &[]).expect("fixture advance");
        let body = BodyV03 { service_vouches: vec![],
            seal_votes: vec![],
            txs: vec![],
            seals: vec![],
            vouches: vec![],
        };
        let sroot = if h % STATE_ROOT_EVERY == 0 {
            Some(state_root_v03_at(&st, h))
        } else {
            None
        };
        let b = assemble_block(
            &AssembleParams {
                height: h,
                prev,
                ts: h * BLOCK_TS_STEP,
                bits: FIXTURE_BITS,
                miner,
                state_root: sroot,
                base_fee: 0,
                fee_burned: 0,
            },
            &body,
        )
        .expect("fixture assemble");
        prev = block_hash_v03(&b).expect("fixture hash");
        hashes.push(prev);
        ts.push(h * BLOCK_TS_STEP);
    }
    st.escrow_conservation_v03().expect("fixture conservation");

    // sender funding + registry (mirrors "funded/registered via earlier
    // releases/spends"; external to the escrow conservation identity)
    st.balances.insert(sender, 1_000_000_000);
    st.pubkeys.insert(sender, pk_s.clone());
    st.pubkeys.insert(miner, pk_m.clone());

    // aggregation seal [117,148] (count 32 = SEAL_RUN_MAX, strictly past tip 149)
    let mut leaves = Vec::new();
    for h in 117..=148u64 {
        leaves.push(seal_leaf(h, &hashes[h as usize]));
    }
    let block_root = merkle_root(&leaves);
    let mut seal = SealV03 {
        carries_pk: false,
        miner,
        first_height: 117,
        last_height: 148,
        count: 32,
        block_root,
        pk: None,
        sig: Vec::new(),
    };
    sign_seal(&sk_m, &pk_m, &mut seal).expect("seal sign");

    // 4 sends from the funded sender (registry-resolved, fee 0), really signed
    // — the timed path verifies every tx signature
    let txs: Vec<TxV03> = (0..4u64)
        .map(|j| {
            let mut t = TxV03 {
                htlc: None,
                challenge: None,
                kind: TX_KIND_SEND,
                from: sender,
                nonce: j,
                fee: 0,
                to: addr_from_counter(0x700 + j),
                amount: 1000,
                ops: vec![],
                gov: None,
                first_pk: None,
                sig: Vec::new(),
            };
            let msg = tx_sign_msg(&t).expect("tx preimage");
            t.sig = keys::sign(&sk_s, &msg).expect("tx sign");
            t
        })
        .collect();

    // validate the seal once at build (deterministic; the timed path re-derives
    // the same release) and compute the post-advance checkpoint state_root the
    // miner would claim in the header
    let hash_of = |hh: u64| -> Option<[u8; 32]> { hashes.get(hh as usize).copied() };
    let mined_by = |hh: u64, m: &[u8; 33]| -> Option<[u8; 32]> {
        if *m == miner {
            hashes.get(hh as usize).copied()
        } else {
            None
        }
    };
    let registry = st.pubkeys.clone();
    let pk_of = move |a: &[u8; 33]| -> Option<Vec<u8>> { registry.get(a).cloned() };
    let sealed_empty = |_a: &[u8; 33]| -> Vec<SealedRange> { Vec::new() };
    let ctx = SealCtx {
        current_height: 149,
        hash_of: &hash_of,
        mined_by: &mined_by,
        pk_of: &pk_of,
        sealed_of: &sealed_empty,
        horizon: 0,
        escrow_heights_of: &|_: &[u8; 33]| Vec::new(),
    };
    let release = match validate_seal(&seal, &ctx) {
        SealVerdict::Valid(r) => r,
        other => panic!("fixture seal must validate: {other:?}"),
    };
    let mut proj = st.clone();
    proj.advance_block_v03(150, miner, &txs, 0, &[release])
        .expect("fixture block-150 advance");
    let sroot = state_root_v03_at(&proj, 150);

    let body = BodyV03 { service_vouches: vec![],
        seal_votes: vec![],
        txs,
        seals: vec![seal],
        vouches: vec![],
    };
    let mut blk = assemble_block(
        &AssembleParams {
            height: 150,
            prev,
            ts: 150 * BLOCK_TS_STEP,
            bits: FIXTURE_BITS,
            miner,
            state_root: Some(sroot),
            base_fee: 0,
            fee_burned: 0,
        },
        &body,
    )
    .expect("fixture block-150 assemble");

    // unit: pow_digest must hit the bit-granularity target (CPU cheap layer);
    // the LLM fields are inference products (excluded from the CPU budget) and
    // get fixed synthetic bytes; seed binds to the final envelope.
    let toks = vec![1i64, 2, 3, 4];
    let mut logits = [0u8; 32];
    let pow_digest;
    let mut c: u64 = 0;
    loop {
        logits[..8].copy_from_slice(&c.to_le_bytes());
        let pd_hex = pow_digest_of(&toks, &hex_encode(&logits));
        if check_target_v2(&pd_hex, FIXTURE_BITS as usize) {
            pow_digest = hex_decode_32(&pd_hex);
            break;
        }
        c += 1;
    }
    blk.header.unit.pow_digest = pow_digest;
    blk.header.unit.toks = toks;
    blk.header.unit.prompt_sha = hash_from_counter(0xA0);
    blk.header.unit.logits_digest = logits;
    blk.header.unit.nonce = 0;
    blk.header.unit.seed = pow_seed_v03(&blk.header, 0).expect("fixture pow_seed");

    let wire = encode_block_v03(&blk).expect("fixture encode");
    BvFixture {
        hashes,
        ts,
        tip_height: 149,
        tip: prev,
        state: st,
        miner,
        wire,
    }
}

/// Full CPU acceptance of the block under test — decode + the accept_phase1
/// checks + tx signatures + advance + checkpoint state_root, mirroring the
/// node's accept_block minus the GPU delegation (budget: "excluding inference").
fn bv_verify(fx: &BvFixture) -> Result<[u8; 32], String> {
    let b = decode_block_v03(&fx.wire)?;
    // continuity (tip binding)
    if b.header.height != fx.tip_height + 1 {
        return Err(format!(
            "height mismatch: {} want {}",
            b.header.height,
            fx.tip_height + 1
        ));
    }
    if b.header.prev != fx.tip {
        return Err("prev != tip hash".into());
    }
    let prev_ts = fx.ts[fx.tip_height as usize];
    validate_ts_v03(&b.header, prev_ts, NOW_S)?;
    let exp_bits = bits_for_height_v03(b.header.height, |hh: u64| {
        fx.ts.get(hh as usize).copied().unwrap_or(0)
    });
    if b.header.bits as u32 != exp_bits {
        return Err(format!(
            "bits mismatch: got {} want {}",
            b.header.bits, exp_bits
        ));
    }
    validate_state_root_rule(&b.header)?;
    // three roots: body vs header
    if tx_root_of_body(&b.body.txs)? != b.header.tx_root {
        return Err("tx_root mismatch".into());
    }
    let mut seal_entries: Vec<(Vec<u8>, u64, [u8; 32])> = Vec::new();
    for s in &b.body.seals {
        seal_entries.push((s.miner.to_vec(), s.first_height, seal_id_v03(s)?));
    }
    seal_entries.sort_by(|a, z| a.0.cmp(&z.0).then(a.1.cmp(&z.1)));
    let seals_root = merkle_root(&seal_entries.iter().map(|e| e.2).collect::<Vec<_>>());
    if seals_root != b.header.seals_root {
        return Err("seals_root mismatch".into());
    }
    let mut vouch_ids: Vec<(Vec<u8>, [u8; 32])> = Vec::new();
    for e in &b.body.vouches {
        vouch_ids.push((e.signer().to_vec(), vouch_entry_leaf_id(e)?));
    }
    vouch_ids.sort_by(|a, z| a.0.cmp(&z.0));
    let vouches_root = merkle_root(&vouch_ids.iter().map(|e| e.1).collect::<Vec<_>>());
    if vouches_root != b.header.vouches_root {
        return Err("vouches_root mismatch".into());
    }
    // genesis fail-closed surfaces
    if b.header.base_fee != 0 || b.header.fee_burned != 0 || b.body.txs.iter().any(|t| t.fee != 0)
    {
        return Err("fee surfaces must be zero".into());
    }
    if !b.body.vouches.is_empty() {
        return Err("vouches must be empty".into());
    }
    // cheap PoW surface: target + envelope seed binding
    if !check_target_v2(&hex_encode(&b.header.unit.pow_digest), b.header.bits as usize) {
        return Err("pow_digest below target".into());
    }
    if b.header.unit.seed != pow_seed_v03(&b.header, b.header.unit.nonce)? {
        return Err("unit.seed binding failure".into());
    }
    // duplicate tx_id
    let mut seen = std::collections::HashSet::new();
    for t in &b.body.txs {
        if !seen.insert(tx_id_v03(t)?) {
            return Err("duplicate tx_id".into());
        }
    }
    // seal validation against the fixture chain view
    let hash_of = |hh: u64| -> Option<[u8; 32]> { fx.hashes.get(hh as usize).copied() };
    let mined_by = |hh: u64, m: &[u8; 33]| -> Option<[u8; 32]> {
        if *m == fx.miner {
            fx.hashes.get(hh as usize).copied()
        } else {
            None
        }
    };
    let pk_of = |a: &[u8; 33]| -> Option<Vec<u8>> { fx.state.pubkeys.get(a).cloned() };
    let sealed_of = |a: &[u8; 33]| -> Vec<SealedRange> {
        fx.state.sealed_ranges.get(a).cloned().unwrap_or_default()
    };
    let ctx = SealCtx {
        current_height: fx.tip_height,
        hash_of: &hash_of,
        mined_by: &mined_by,
        pk_of: &pk_of,
        sealed_of: &sealed_of,
        horizon: 0,
        escrow_heights_of: &|_: &[u8; 33]| Vec::new(),
    };
    let mut releases: Vec<SealRelease> = Vec::new();
    for s in &b.body.seals {
        match validate_seal(s, &ctx) {
            SealVerdict::Valid(r) => releases.push(r),
            SealVerdict::Reject(e) => return Err(format!("seal rejected: {e}")),
            SealVerdict::DoubleSeal { reason, .. } => return Err(format!("double seal: {reason}")),
        }
    }
    // tx signatures (first-spend overlay, same order as the node)
    verify_block_tx_signatures(&fx.state.pubkeys, &b.body.txs)?;
    // state transition on the projection
    let mut proj = fx.state.clone();
    proj.advance_block_v03(
        b.header.height,
        b.header.miner,
        &b.body.txs,
        b.header.base_fee,
        &releases,
    )?;
    if let Some(claimed) = b.header.state_root {
        if state_root_v03_at(&proj, b.header.height) != claimed {
            return Err("state_root mismatch".into());
        }
    }
    block_hash_v03(&b)
}

// ---------------- fixture: 1000-block sync replay ----------------

struct SyncFixture {
    blocks: Vec<BlockV03>,
    seed_state: StateV03,
}

fn build_sync_fixture(n: u64) -> SyncFixture {
    let (_sk_m, pk_m) = keys::keypair_from_seed(&seed_bytes(0xD1));
    let miner = addr_bytes_of_pk(&pk_m);
    let (_sk_s, pk_s) = keys::keypair_from_seed(&seed_bytes(0xD2));
    let sender = addr_bytes_of_pk(&pk_s);

    let mut st = StateV03::default();
    st.balances.insert(sender, 1_000_000_000_000);
    st.pubkeys.insert(sender, pk_s);
    // the replay must start from the INITIAL state, not the post-replay one
    let seed_state = st.clone();
    let mut blocks = Vec::new();
    let mut prev = genesis_anchor().expect("genesis anchor");
    for h in 1..=n {
        let txs: Vec<TxV03> = (0..4u64)
            .map(|j| TxV03 {
                htlc: None,
                challenge: None,
                kind: TX_KIND_SEND,
                from: sender,
                nonce: (h - 1) * 4 + j,
                fee: 0,
                to: addr_from_counter(((h - 1) * 4 + j) % 64),
                amount: 1000,
                ops: vec![],
                gov: None,
                first_pk: None,
                // replay scope is advance_block_v03 only (signatures are the
                // block-verify scenario's job); zero-filled witness bytes
                sig: vec![0u8; keys::SIG_LEN],
            })
            .collect();
        st.advance_block_v03(h, miner, &txs, 0, &[]).expect("fixture advance");
        let sroot = if h % STATE_ROOT_EVERY == 0 {
            Some(state_root_v03_at(&st, h))
        } else {
            None
        };
        let body = BodyV03 { service_vouches: vec![],
            seal_votes: vec![],
            txs,
            seals: vec![],
            vouches: vec![],
        };
        let b = assemble_block(
            &AssembleParams {
                height: h,
                prev,
                ts: h * BLOCK_TS_STEP,
                bits: FIXTURE_BITS,
                miner,
                state_root: sroot,
                base_fee: 0,
                fee_burned: 0,
            },
            &body,
        )
        .expect("fixture assemble");
        prev = block_hash_v03(&b).expect("fixture hash");
        blocks.push(b);
    }
    st.escrow_conservation_v03().expect("fixture conservation");
    SyncFixture {
        blocks,
        seed_state,
    }
}

/// Replay every block through advance_block_v03. Checkpoint heights recompute
/// state_root and assert against the header claim (the node's state_transition
/// rule). `root_every_block` additionally recomputes per block (the
/// recompute-per-block accounting the budget question asks about).
fn sync_replay(fx: &SyncFixture, root_every_block: bool) -> u64 {
    let mut st = fx.seed_state.clone();
    let mut checkpoints = 0u64;
    for b in &fx.blocks {
        st.advance_block_v03(
            b.header.height,
            b.header.miner,
            &b.body.txs,
            b.header.base_fee,
            &[],
        )
        .unwrap_or_else(|e| panic!("replay advance h={}: {e}", b.header.height));
        if let Some(claimed) = b.header.state_root {
            let actual = state_root_v03_at(&st, b.header.height);
            assert_eq!(
                actual, claimed,
                "checkpoint state_root mismatch at h={}",
                b.header.height
            );
            checkpoints += 1;
        } else if root_every_block {
            black_box(state_root_v03_at(&st, b.header.height));
        }
    }
    checkpoints
}

// ---------------- bulk states for state_root ----------------

fn representative_state() -> StateV03 {
    // steady-state shape: ~64 funded accounts (+nonces), 16 stakers, 4
    // unlocking entries, 8 miners at the 64-entry escrow window, 8 registry
    // entries, 4 sealed ranges
    let mut st = StateV03::default();
    for i in 0..64u64 {
        st.balances.insert(addr_from_counter(i), 1000 + i);
        st.nonces.insert(addr_from_counter(i), (i % 7) + 1);
    }
    for i in 64..80u64 {
        st.locked.insert(addr_from_counter(i), 500 + i);
    }
    for i in 0..4u64 {
        st.unlocking
            .push((addr_from_counter(100 + i), 300 + i, 5000 + i));
    }
    for m in 0..8u64 {
        let a = addr_from_counter(200 + m);
        let entries: Vec<(u64, u64)> =
            (0..64u64).map(|e| (1000 + m * 100 + e, 350_000_000_000)).collect();
        st.escrow.insert(a, entries);
    }
    for i in 0..8u64 {
        st.pubkeys
            .insert(addr_from_counter(300 + i), vec![(300 + i) as u8; keys::PK_LEN]);
    }
    for i in 0..4u64 {
        st.sealed_ranges.insert(
            addr_from_counter(400 + i),
            vec![SealedRange {
                first: 1,
                last: 32,
                block_root: hash_from_counter(i),
                count: 32,
                sig: vec![0u8; 16],
                pk: None,
            }],
        );
    }
    st
}

/// 10^6-account state for the budget comparison. `dense_nonces` = the
/// upper-bound composition (every account also has a nonce entry); without it,
/// balances-only composition.
fn big_state(dense_nonces: bool) -> StateV03 {
    const N: u64 = 1_000_000;
    let mut st = StateV03::default();
    for i in 0..N {
        st.balances.insert(addr_from_counter(i), 100 + i % 900);
    }
    if dense_nonces {
        for i in 0..N {
            st.nonces.insert(addr_from_counter(i), (i % 9) + 1);
        }
    }
    for i in (0..N).step_by(100) {
        st.locked.insert(addr_from_counter(i), 400 + i % 50); // 10k stakers
    }
    for i in (0..N).step_by(100) {
        st.pubkeys
            .insert(addr_from_counter(i), vec![(i % 251) as u8; keys::PK_LEN]); // 10k registry
    }
    for m in 0..200u64 {
        let entries: Vec<(u64, u64)> =
            (0..64u64).map(|e| (10_000 + m * 100 + e, 350_000_000_000)).collect();
        st.escrow.insert(addr_from_counter(900_000 + m), entries); // 12.8k escrow leaves
    }
    for i in 0..1000u64 {
        st.unlocking
            .push((addr_from_counter(950_000 + i), 250 + i, 60_000 + i));
    }
    for i in 0..200u64 {
        st.sealed_ranges.insert(
            addr_from_counter(990_000 + i),
            vec![SealedRange {
                first: 1,
                last: 32,
                block_root: hash_from_counter(i),
                count: 32,
                sig: vec![0u8; 16],
                pk: None,
            }],
        );
    }
    st
}

fn leaf_count(st: &StateV03) -> usize {
    let escrow: usize = st.escrow.values().map(std::vec::Vec::len).sum();
    let sealed: usize = st.sealed_ranges.values().map(std::vec::Vec::len).sum();
    st.balances.len()
        + st.locked.len()
        + st.nonces.len()
        + st.unlocking.len()
        + escrow
        + st.pubkeys.len()
        + sealed
        + 3
}

// ---------------- scenarios ----------------

fn sc_block_decode(fx: &BvFixture) -> Stats {
    eprintln!("[bench] running block_decode ...");
    let samples = run_iters(100, 500, || {
        black_box(decode_block_v03(&fx.wire).expect("decode"));
    });
    summarize(
        "block_decode",
        None,
        "",
        format!(
            "info: decode_block_v03 on the {}B block-under-test wire (part of verify)",
            fx.wire.len()
        ),
        samples,
    )
}

fn sc_block_verify(fx: &BvFixture) -> Stats {
    eprintln!("[bench] running block_verify ...");
    let samples = run_iters(30, 300, || {
        black_box(bv_verify(fx).expect("verify"));
    });
    summarize(
        "block_verify",
        Some(50_000),
        "<=50ms",
        format!(
            "h=150 checkpoint ({}B wire): decode + continuity + 3 roots + target + seed binding + 1 seal + 4 tx sigs + advance + state_root",
            fx.wire.len()
        ),
        samples,
    )
}

fn sc_sig_verify_32() -> Stats {
    eprintln!("[bench] running sig_verify_32 (the node's parallel precheck path) ...");
    // The node's REAL precheck shape: 32 distinct-key signed sends, each
    // carrying its first_pk (pk resolution is then trivial bookkeeping and
    // the wall clock is dominated by the parallel signature checks).
    let mut txs = Vec::with_capacity(32);
    for i in 0..32u8 {
        let (sk, pk) = keys::keypair_from_seed(&seed_bytes(0xC0u8.wrapping_add(i)));
        let from = addr_bytes_of_pk(&pk);
        let mut to = [0u8; 33];
        to[0] = 0x01;
        for b in to.iter_mut().skip(1) {
            *b = i.wrapping_add(1);
        }
        let mut t = TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_SEND,
            from,
            nonce: 0,
            fee: 0,
            to,
            amount: 1,
            ops: Vec::new(),
            gov: None,
            first_pk: Some(pk.clone()),
            sig: Vec::new(),
        };
        let msg = tx_sign_msg(&t).expect("fixture sign msg");
        t.sig = keys::sign(&sk, &msg).expect("fixture sign");
        txs.push(t);
    }
    // The thread count is the node's own parallelism formula; reported so the
    // budget is never read as a serial number.
    let threads = std::thread::available_parallelism()
        .map(std::num::NonZero::get)
        .unwrap_or(1)
        .clamp(1, 8);
    let registered: BTreeMap<[u8; 33], Vec<u8>> = BTreeMap::new();
    let samples = run_iters(20, 300, || {
        black_box(verify_block_tx_signatures(&registered, &txs).is_ok());
    });
    summarize(
        "sig_verify_32",
        Some(5_000),
        "<=5ms (parallel wall clock)",
        format!(
            "the node's parallel block-signature precheck over 32 distinct-key signed sends; scoped threads at min(available_parallelism,8) = {threads} on this machine; includes the sequential pk-resolution preface"
        ),
        samples,
    )
}

fn sc_state_root_small() -> Stats {
    eprintln!("[bench] running state_root_small ...");
    let st = representative_state();
    let leaves = leaf_count(&st);
    let samples = run_iters(30, 300, || {
        black_box(state_root_v03(&st));
    });
    summarize(
        "state_root_small",
        None,
        "",
        format!(
            "info: single recompute on the representative state ({leaves} leaves; ~64 accounts + locks + escrow window)"
        ),
        samples,
    )
}

fn sc_state_root_1m(dense_nonces: bool) -> Stats {
    eprintln!("[bench] running state_root_1m (dense_nonces={dense_nonces}) ...");
    let st = big_state(dense_nonces);
    let leaves = leaf_count(&st);
    let (name, comp) = if dense_nonces {
        (
            "state_root_1m_dense",
            "1e6 balances + 1e6 nonces (upper-bound composition)",
        )
    } else {
        ("state_root_1m_balances", "1e6 balances (balances-only composition)")
    };
    let samples = run_iters(1, 8, || {
        black_box(state_root_v03(&st));
    });
    summarize(
        name,
        Some(2_000_000),
        "<=2s",
        format!("heavy scenario: 8 iters; {comp}; {leaves} leaves"),
        samples,
    )
}

fn sc_sync_replay(fx: &SyncFixture) -> Stats {
    eprintln!("[bench] running sync_replay_1000 ...");
    let warm = sync_replay(fx, false);
    assert_eq!(warm, 20, "fixture must hold 20 checkpoints");
    let samples = run_iters(3, 30, || {
        black_box(sync_replay(fx, false));
    });
    summarize(
        "sync_replay_1000",
        Some(60_000_000),
        "<=60s",
        "1000 blocks via advance_block_v03 (4 sends each) + state_root assert at every 50th block".to_string(),
        samples,
    )
}

fn sc_root_every_block(fx: &SyncFixture) -> Stats {
    eprintln!("[bench] running state_root_every_block_1000 ...");
    let samples = run_iters(2, 30, || {
        black_box(sync_replay(fx, true));
    });
    summarize(
        "state_root_every_block_1000",
        None,
        "",
        "info: same replay with state_root recomputed every block (per-block recompute accounting)".to_string(),
        samples,
    )
}

// ---------------- main ----------------

const SCENARIOS: [&str; 8] = [
    "block_decode",
    "block_verify",
    "sig_verify_32",
    "state_root_small",
    "state_root_1m_balances",
    "state_root_1m_dense",
    "sync_replay_1000",
    "state_root_every_block_1000",
];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut filter: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--scenario" => {
                i += 1;
                filter = Some(args.get(i).cloned().unwrap_or_else(|| {
                    eprintln!("--scenario needs a name");
                    std::process::exit(2);
                }));
                i += 1;
            }
            "--list" => {
                for s in SCENARIOS {
                    println!("{s}");
                }
                return;
            }
            other => {
                eprintln!("unknown arg {other}; usage: bench-cpu [--scenario NAME] [--list]");
                std::process::exit(2);
            }
        }
    }
    let want = |n: &str| filter.as_deref().map(|f| f == n).unwrap_or(true);

    println!("bench-cpu: CPU acceptance-path benchmarks vs the genesis budget gate");
    println!("release profile; verdict = p95 < budget; synthetic data, no GPU/chain/network\n");
    print_header();

    let mut failed = false;
    if want("block_decode") || want("block_verify") {
        eprintln!("[bench] building block-verify fixture (chain to h=149, mined h=150) ...");
        let fx = build_bv_fixture();
        if want("block_decode") {
            failed |= emit(sc_block_decode(&fx));
        }
        if want("block_verify") {
            failed |= emit(sc_block_verify(&fx));
        }
    }
    if want("sig_verify_32") {
        failed |= emit(sc_sig_verify_32());
    }
    if want("state_root_small") {
        failed |= emit(sc_state_root_small());
    }
    if want("state_root_1m_balances") {
        failed |= emit(sc_state_root_1m(false));
    }
    if want("state_root_1m_dense") {
        failed |= emit(sc_state_root_1m(true));
    }
    if want("sync_replay_1000") || want("state_root_every_block_1000") {
        eprintln!("[bench] building sync fixture (1000 blocks) ...");
        let fx = build_sync_fixture(1000);
        if want("sync_replay_1000") {
            failed |= emit(sc_sync_replay(&fx));
        }
        if want("state_root_every_block_1000") {
            failed |= emit(sc_root_every_block(&fx));
        }
    }

    if failed {
        eprintln!("\nverdict: at least one budget FAILED (see rows above)");
        std::process::exit(1);
    }
    // The success path must also carry a verdict line — the gate
    // asserts its presence (an all-PASS bench once printed
    // nothing matchable, so a gate artifact could not witness bench health,
    // and a FAIL was equally invisible).
    println!("verdict: all budgets within budget");
}
