// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! D4 header-first relay tests (module-first).
//!
//! tnet-node has no lib target (`autobins = false`), so the module under test
//! is included by path — the standard module-first compile surface.
//!
//! Every chain in this file is built with the REAL tnet-core constructors
//! (`assemble_block` + `pow_seed_v03` + `pow_digest_of` + `check_target_v2`),
//! and several tests round-trip headers through the real wire codec
//! (`encode_block_v03` / `decode_block_v03`). No parallel header type exists
//! here; tamper tests only flip bytes on real `HeaderV03` values. The retarget
//! carry is cross-checked against the tnet-core oracle
//! (`bits_for_height_v03`) at every height.
//!
//! Hermetic: no sockets, no files, no clock reads — timestamps and `now_s`
//! are fixed constants, so every verdict is deterministic.

#[path = "../src/header_relay.rs"]
mod header_relay;

use std::cell::Cell;
use std::collections::HashMap;

use header_relay::{
    fallback_required, fetch_window, header_hash, plan_window, schedule_matches_oracle,
    sync_window, validate_window, AnchorV03, Checks, RelayError, RelayVerdict, WindowPlan,
    WindowPolicy,
};
use sha2::{Digest, Sha256};
use tnet_core::validate::{check_target_v2, pow_digest_of, prompt_sha_of};
use tnet_core::v03::{
    assemble_block, bits_for_height_v03, decode_block_v03, encode_block_v03, hash_str,
    pow_seed_v03, AssembleParams, BlockV03, BodyV03, HeaderV03, STATE_ROOT_EVERY,
};
use tnet_core::START_BITS;

// ---------------- deterministic clock ----------------

/// Fixed epoch base for every synthetic chain (unix seconds).
const BASE_TS: u64 = 1_000_000;
/// Fixed "now" far beyond any synthetic chain span (no clock reads).
const NOW_S: u64 = 4_000_000;

// ---------------- helpers ----------------

fn sha32(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// Fixed-style miner identity (pub-key-free; cheap-layer checks do not verify
/// signatures, and the field is 33 opaque bytes to the header schedule).
fn miner_id(tag: u8) -> [u8; 33] {
    let mut m = [0u8; 33];
    m[0] = 0x01;
    for b in m.iter_mut().skip(1) {
        *b = tag;
    }
    m
}

fn empty_body() -> BodyV03 {
    BodyV03 { service_vouches: vec![],
        txs: Vec::new(),
        seals: Vec::new(),
        vouches: Vec::new(),
        seal_votes: Vec::new(),
    }
}

fn unhex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex nibble pair");
    }
    out
}

/// Synthetic genesis header (height 0, empty body, fixed state root).
fn genesis_block() -> BlockV03 {
    let params = AssembleParams {
        height: 0,
        prev: [0u8; 32],
        ts: BASE_TS,
        bits: START_BITS as u8,
        miner: miner_id(0x10),
        state_root: Some(sha32(b"genesis-state")),
        base_fee: 0,
        fee_burned: 0,
    };
    assemble_block(&params, &empty_body()).expect("genesis assembles")
}

/// Extend a chain by `count` real blocks. `stamp_bits = None` stamps the
/// tnet-core oracle schedule (`bits_for_height_v03` over the full ts map);
/// `Some(b)` stamps a constant (used to pin the unobservable-epoch carry).
/// `with_pow` mines `unit.toks` until `pow_digest_of` meets the target, so
/// `Checks::target_check = true` passes; otherwise digests stay zeroed.
fn extend_chain(
    chain: &mut Vec<BlockV03>,
    count: u64,
    ts_step: u64,
    stamp_bits: Option<u8>,
    with_pow: bool,
) {
    let mut ts_map: HashMap<u64, u64> = chain
        .iter()
        .map(|b| (b.header.height, b.header.ts))
        .collect();
    for _ in 0..count {
        let prev = chain.last().expect("non-empty chain").clone();
        let height = prev.header.height + 1;
        let ts = prev.header.ts + ts_step;
        ts_map.insert(height, ts);
        let bits = match stamp_bits {
            Some(b) => b,
            None => bits_for_height_v03(height, |h| ts_map[&h]) as u8,
        };
        let params = AssembleParams {
            height,
            prev: header_hash(&prev.header).expect("parent header hash"),
            ts,
            bits,
            miner: miner_id(0x20),
            state_root: if height.is_multiple_of(STATE_ROOT_EVERY) {
                Some(sha32(&height.to_le_bytes()))
            } else {
                None
            },
            base_fee: 0,
            fee_burned: 0,
        };
        let mut blk = assemble_block(&params, &empty_body()).expect("block assembles");
        blk.header.unit.nonce = 0;
        if with_pow {
            let logits_hex = hash_str(&blk.header.unit.logits_digest);
            let mut mined = None;
            for n in 0..100_000i64 {
                let toks = vec![n, 0, 0, 0];
                let digest_hex = pow_digest_of(&toks, &logits_hex);
                if check_target_v2(&digest_hex, bits as usize) {
                    mined = Some((toks, unhex32(&digest_hex)));
                    break;
                }
            }
            let (toks, digest) = mined.expect("target reachable within the mining cap");
            blk.header.unit.toks = toks;
            blk.header.unit.pow_digest = digest;
        }
        blk.header.unit.seed = pow_seed_v03(&blk.header, blk.header.unit.nonce)
            .expect("pow seed recomputes");
        // the catch-up window now also enforces the prompt face —
        // fixtures must be production-legal units (prompt recomputes from the
        // final seed).
        blk.header.unit.prompt_sha = unhex32(
            &prompt_sha_of(&hash_str(&blk.header.unit.seed)).expect("prompt recompute"),
        );
        chain.push(blk);
    }
}

/// A chain of `count` post-genesis blocks.
fn chain_of(count: u64, ts_step: u64, stamp_bits: Option<u8>, with_pow: bool) -> Vec<BlockV03> {
    let mut chain = vec![genesis_block()];
    extend_chain(&mut chain, count, ts_step, stamp_bits, with_pow);
    chain
}

/// Trusted anchor from the chain block at `idx` (hash via the real shim).
fn anchor_at(chain: &[BlockV03], idx: usize) -> AnchorV03 {
    let h = &chain[idx].header;
    AnchorV03 {
        height: h.height,
        hash: header_hash(h).expect("anchor header hash"),
        ts: h.ts,
        bits: h.bits,
    }
}

fn post_genesis_headers(chain: &[BlockV03]) -> Vec<HeaderV03> {
    chain.iter().skip(1).map(|b| b.header.clone()).collect()
}

fn ts_map_of(chain: &[BlockV03]) -> HashMap<u64, u64> {
    chain
        .iter()
        .map(|b| (b.header.height, b.header.ts))
        .collect()
}

/// Peer stub over an in-memory chain: filters the requested inclusive range,
/// counts every call. Pure in-process closure, no sockets.
fn chain_fetch<'a>(
    chain: &'a [BlockV03],
    calls: &'a Cell<usize>,
) -> impl Fn(u64, u64) -> Result<Vec<HeaderV03>, String> + 'a {
    move |start, end| {
        calls.set(calls.get() + 1);
        Ok(chain
            .iter()
            .filter(|b| b.header.height >= start && b.header.height <= end)
            .map(|b| b.header.clone())
            .collect())
    }
}

fn expect_valid(v: &RelayVerdict) -> ([u8; 32], u64) {
    match v {
        RelayVerdict::Valid {
            tip_hash,
            tip_height,
        } => (*tip_hash, *tip_height),
        other => panic!("expected Valid, got {other:?}"),
    }
}

fn expect_reject(v: &RelayVerdict) -> &RelayError {
    match v {
        RelayVerdict::Reject { error } => error,
        other => panic!("expected Reject, got {other:?}"),
    }
}

// ---------------- tests ----------------

#[test]
fn valid_chain_validates_to_tip_and_sync_window_round_trips() {
    let chain = chain_of(12, 60, None, false);
    let anchor = anchor_at(&chain, 0);
    let headers = post_genesis_headers(&chain);

    let checks = Checks {
        target_check: false,
    };
    let verdict = validate_window(&anchor, &headers, NOW_S, &checks);
    let (tip_hash, tip_height) = expect_valid(&verdict);
    assert_eq!(tip_height, 12);
    assert_eq!(tip_hash, header_hash(&chain[12].header).expect("tip hash"));

    // Same chain through the full sync path: exactly one bounded fetch.
    let calls = Cell::new(0);
    let fetch = chain_fetch(&chain, &calls);
    let verdict = sync_window(
        &anchor,
        12,
        &WindowPolicy::default(),
        fetch,
        NOW_S,
        &checks,
    );
    let (tip_hash2, tip_height2) = expect_valid(&verdict);
    assert_eq!((tip_hash2, tip_height2), (tip_hash, tip_height));
    assert_eq!(calls.get(), 1, "one window = one fetch");
}

#[test]
fn real_types_end_to_end_through_wire_codec() {
    // Build real blocks, push them through the REAL wire codec, and validate
    // the decoded headers — the full public-type path, no local structs.
    let chain = chain_of(8, 60, None, false);
    let anchor = anchor_at(&chain, 0);
    let decoded: Vec<HeaderV03> = chain
        .iter()
        .skip(1)
        .map(|b| {
            let wire = encode_block_v03(b).expect("block encodes");
            decode_block_v03(&wire).expect("block decodes").header
        })
        .collect();
    assert_eq!(decoded.len(), 8);
    let checks = Checks {
        target_check: false,
    };
    let (tip_hash, tip_height) = expect_valid(&validate_window(&anchor, &decoded, NOW_S, &checks));
    assert_eq!(tip_height, 8);
    assert_eq!(tip_hash, header_hash(&chain[8].header).expect("tip hash"));
}

#[test]
fn tampered_parent_hash_rejects_and_requires_fallback() {
    let chain = chain_of(10, 60, None, false);
    let anchor = anchor_at(&chain, 0);
    let mut headers = post_genesis_headers(&chain);
    headers[5].prev[0] ^= 0xff; // height 6 now claims a bogus parent

    let checks = Checks {
        target_check: false,
    };
    let verdict = validate_window(&anchor, &headers, NOW_S, &checks);
    let err = expect_reject(&verdict);
    match err {
        RelayError::ParentMismatch {
            at_height,
            got_prev,
            ..
        } => {
            assert_eq!(*at_height, 6);
            assert_eq!(*got_prev, headers[5].prev);
        }
        other => panic!("expected ParentMismatch, got {other:?}"),
    }
    assert!(fallback_required(err));
}

#[test]
fn height_gap_rejects_and_requires_fallback() {
    let chain = chain_of(10, 60, None, false);
    let anchor = anchor_at(&chain, 0);
    let headers: Vec<HeaderV03> = post_genesis_headers(&chain)
        .into_iter()
        .enumerate()
        .filter(|(i, _)| *i != 6) // drop height 7 -> gap 7 vs 8
        .map(|(_, h)| h)
        .collect();

    let checks = Checks {
        target_check: false,
    };
    let verdict = validate_window(&anchor, &headers, NOW_S, &checks);
    let err = expect_reject(&verdict);
    assert_eq!(
        err,
        &RelayError::HeightDiscontinuity {
            expected: 7,
            got: 8
        }
    );
    assert!(fallback_required(err));
}

#[test]
fn wrong_anchor_binding_rejects_and_requires_fallback() {
    let chain = chain_of(6, 60, None, false);
    let headers = post_genesis_headers(&chain);
    let checks = Checks {
        target_check: false,
    };

    // Different genesis -> first header's parent does not match the anchor.
    let other_genesis = {
        let mut g = genesis_block();
        g.header.miner = miner_id(0x77);
        g
    };
    let wrong_anchor = AnchorV03 {
        height: 0,
        hash: header_hash(&other_genesis.header).expect("other genesis hash"),
        ts: other_genesis.header.ts,
        bits: other_genesis.header.bits,
    };
    let verdict = validate_window(&wrong_anchor, &headers, NOW_S, &checks);
    let err = expect_reject(&verdict);
    match err {
        RelayError::BadAnchorBinding {
            got_height,
            expected_height,
            prev_hash_matches,
        } => {
            assert_eq!(*got_height, 1);
            assert_eq!(*expected_height, 1);
            assert!(!prev_hash_matches);
        }
        other => panic!("expected BadAnchorBinding, got {other:?}"),
    }
    assert!(fallback_required(err));

    // Height-only misbinding: anchor claims a mid-chain height.
    let shifted = AnchorV03 {
        height: 3,
        hash: header_hash(&chain[3].header).expect("h3 hash"),
        ts: chain[3].header.ts,
        bits: chain[3].header.bits,
    };
    let short: Vec<HeaderV03> = headers[..4].to_vec();
    let verdict = validate_window(&shifted, &short, NOW_S, &checks);
    let err = expect_reject(&verdict);
    assert!(matches!(err, RelayError::BadAnchorBinding { .. }));
    assert!(fallback_required(err));
}

#[test]
fn window_cap_enforced_without_fetch_storm() {
    let chain = chain_of(40, 60, None, false);
    let anchor = anchor_at(&chain, 0);
    let checks = Checks {
        target_check: false,
    };
    let policy = WindowPolicy {
        max_headers: 8,
        max_tip_gap: 100_000,
    };

    // Claim far ahead of the cap: paginated, exactly one fetch, no storm.
    let calls = Cell::new(0);
    let verdict = sync_window(&anchor, 40, &policy, chain_fetch(&chain, &calls), NOW_S, &checks);
    let (_, tip_height) = expect_valid(&verdict);
    assert_eq!(tip_height, anchor.height + 8, "window capped at 8");
    assert_eq!(calls.get(), 1, "one window = one fetch, no storm");

    // The plan itself reports it does not reach the tip yet.
    let plan = plan_window(&anchor, 40, &policy).expect("plans");
    assert_eq!(
        plan,
        WindowPlan {
            start_height: anchor.height + 1,
            end_height: anchor.height + 8,
            tip_height: 40,
            reaches_tip: false
        }
    );

    // Absurd gap: refused before any fetch.
    let calls2 = Cell::new(0);
    let verdict = sync_window(
        &anchor,
        anchor.height + 200_000,
        &policy,
        chain_fetch(&chain, &calls2),
        NOW_S,
        &checks,
    );
    let err = expect_reject(&verdict);
    assert_eq!(
        err,
        &RelayError::AbsurdGap {
            anchor_height: anchor.height,
            tip_height: anchor.height + 200_000,
            max_gap: 100_000
        }
    );
    assert_eq!(calls2.get(), 0, "refused before fetching");
    assert!(fallback_required(err));

    // Tip at/below anchor: typed refusal, still no fetch.
    let calls3 = Cell::new(0);
    let verdict = sync_window(
        &anchor,
        anchor.height,
        &policy,
        chain_fetch(&chain, &calls3),
        NOW_S,
        &checks,
    );
    let err = expect_reject(&verdict);
    assert!(matches!(err, RelayError::TipBehindAnchor { .. }));
    assert_eq!(calls3.get(), 0);
}

#[test]
fn oversize_and_short_responses_rejected() {
    let chain = chain_of(12, 60, None, false);
    let anchor = anchor_at(&chain, 0);
    let plan = plan_window(&anchor, 8, &WindowPolicy::default()).expect("plans");
    assert_eq!(plan.len(), 8);

    let all_headers = post_genesis_headers(&chain);
    // Oversize: 9 headers where 8 were requested.
    let mut over = all_headers[..8].to_vec();
    over.push(all_headers[8].clone());
    let err = fetch_window(plan, |_, _| Ok(over)).expect_err("oversize must fail");
    assert_eq!(
        err,
        RelayError::OversizeResponse {
            requested: 8,
            got: 9
        }
    );
    assert!(fallback_required(&err));

    // Short: 5 headers where 8 were requested.
    let short = all_headers[..5].to_vec();
    let err = fetch_window(plan, |_, _| Ok(short)).expect_err("short must fail");
    assert_eq!(
        err,
        RelayError::ShortResponse {
            requested: 8,
            got: 5
        }
    );
    assert!(fallback_required(&err));

    // Transport failure: retryable, NOT a fallback.
    let err = fetch_window(plan, |_, _| Err("conn reset".into())).expect_err("fetch fails");
    assert_eq!(err, RelayError::FetchFailed("conn reset".into()));
    assert!(!fallback_required(&err));
}

#[test]
fn retarget_epoch_crossing_matches_tnet_core_oracle() {
    let checks = Checks {
        target_check: false,
    };

    // Fast epoch: 30 blocks in 300s < 3/4 ideal -> +1 bit at height 31.
    let chain = chain_of(40, 10, None, false);
    let anchor = anchor_at(&chain, 0);
    let headers = post_genesis_headers(&chain);
    assert_eq!(headers[29].bits, START_BITS as u8, "height 30 pre-epoch");
    assert_eq!(
        headers[30].bits,
        (START_BITS + 1) as u8,
        "height 31 applies the +1"
    );
    let verdict = validate_window(&anchor, &headers, NOW_S, &checks);
    expect_valid(&verdict);
    let ts_map = ts_map_of(&chain);
    assert!(
        schedule_matches_oracle(&anchor, &headers, |h| ts_map[&h]),
        "carry must equal the tnet-core oracle at every height"
    );

    // Slow epoch: 30 blocks in 9000s > 3/2 ideal -> -1 bit at height 31.
    let slow = chain_of(40, 300, None, false);
    let slow_anchor = anchor_at(&slow, 0);
    let slow_headers = post_genesis_headers(&slow);
    assert_eq!(
        slow_headers[30].bits,
        (START_BITS - 1) as u8,
        "height 31 applies the -1"
    );
    expect_valid(&validate_window(&slow_anchor, &slow_headers, NOW_S, &checks));
    let slow_ts = ts_map_of(&slow);
    assert!(schedule_matches_oracle(&slow_anchor, &slow_headers, |h| slow_ts[&h]));
}

#[test]
fn blind_window_skips_unobservable_epoch_and_carries_anchor_bits() {
    // Anchor mid-epoch at height 40 (bits already adjusted to 5 by the fast
    // epoch at height 31). The next boundary e=60 spans [30, 60]; its start is
    // BELOW the anchor, so the carry skips the adjustment and the headers
    // stamped with the carried bits (5) validate as Valid — while the
    // full-history oracle would demand 6 there. This pins the documented
    // one-epoch blind spot instead of failing closed on unknown history.
    let mut chain = chain_of(40, 10, None, false);
    let anchor = anchor_at(&chain, 40);
    assert_eq!(anchor.bits, (START_BITS + 1) as u8);
    extend_chain(&mut chain, 25, 10, Some(anchor.bits), false); // heights 41..=65
    let headers = post_genesis_headers(&chain[40..]);
    let checks = Checks {
        target_check: false,
    };
    let (tip_hash, tip_height) = expect_valid(&validate_window(&anchor, &headers, NOW_S, &checks));
    assert_eq!(tip_height, 65);
    assert_eq!(tip_hash, header_hash(&chain[65].header).expect("tip hash"));

    let ts_map = ts_map_of(&chain);
    assert!(
        !schedule_matches_oracle(&anchor, &headers, |h| ts_map[&h]),
        "in the blind window the carry intentionally diverges from the oracle"
    );
    // The divergence is exactly the skipped adjustment at heights 61..=65.
    let carried = header_relay::scheduled_bits(&anchor, &headers);
    for (i, h) in headers.iter().enumerate() {
        let oracle = bits_for_height_v03(h.height, |x| ts_map[&x]);
        if h.height >= 61 {
            assert_ne!(carried[i], oracle, "height {} must diverge", h.height);
        } else {
            assert_eq!(carried[i], oracle, "height {} must agree", h.height);
        }
    }
}

#[test]
fn bits_tamper_rejects_and_requires_fallback() {
    let chain = chain_of(12, 60, None, false);
    let anchor = anchor_at(&chain, 0);
    let mut headers = post_genesis_headers(&chain);
    headers[10].bits += 1; // height 11 deviates from the schedule
    let checks = Checks {
        target_check: false,
    };
    let verdict = validate_window(&anchor, &headers, NOW_S, &checks);
    let err = expect_reject(&verdict);
    match err {
        RelayError::BitsMismatch {
            at_height,
            expected,
            got,
        } => {
            assert_eq!(*at_height, 11);
            assert_eq!(*expected, START_BITS);
            assert_eq!(*got, START_BITS + 1);
        }
        other => panic!("expected BitsMismatch, got {other:?}"),
    }
    assert!(fallback_required(err));
}

#[test]
fn pow_target_gate_and_mined_chain() {
    // Cheap gate: the ALL-ZERO digest is rejected outright with a typed
    // error — it used to slip through (64 leading zeros meet any bit target),
    // which the old pin below documented. The explicit rejection keeps the
    // degenerate case fail-closed and loud; it is still only a cheap gate,
    // not the security boundary (the target check remains the anchor).
    let chain = chain_of(4, 60, None, false);
    let anchor = anchor_at(&chain, 0);
    let zeroed = post_genesis_headers(&chain);
    let verdict = validate_window(
        &anchor,
        &zeroed,
        NOW_S,
        &Checks { target_check: true },
    );
    let err = expect_reject(&verdict);
    match err {
        RelayError::ZeroPowDigest { at_height } => assert_eq!(*at_height, 1),
        other => panic!("expected ZeroPowDigest, got {other:?}"),
    }
    assert!(fallback_required(err));

    // A digest with entropy but not enough leading zero bits misses the
    // target. Exercised on a MINED chain so the earlier headers carry real
    // digests and the failure isolates to the corrupted height (on an unmined
    // chain the zero-digest gate now fires first).
    let mined = chain_of(4, 60, None, true);
    let mined_anchor = anchor_at(&mined, 0);
    let mut mined_headers = post_genesis_headers(&mined);
    mined_headers[2].unit.pow_digest = [0xff; 32]; // height 3: no leading zero bits
    let verdict = validate_window(
        &mined_anchor,
        &mined_headers,
        NOW_S,
        &Checks { target_check: true },
    );
    let err = expect_reject(&verdict);
    match err {
        RelayError::TargetMiss { at_height, bits } => {
            assert_eq!(*at_height, 3);
            assert_eq!(*bits, START_BITS);
        }
        other => panic!("expected TargetMiss, got {other:?}"),
    }
    assert!(fallback_required(err));

    // The same chain with mined digests passes the gate end-to-end.
    let mined_headers = post_genesis_headers(&mined);
    let (tip_hash, tip_height) = expect_valid(&validate_window(
        &mined_anchor,
        &mined_headers,
        NOW_S,
        &Checks { target_check: true },
    ));
    assert_eq!(tip_height, 4);
    assert_eq!(tip_hash, header_hash(&mined[4].header).expect("tip hash"));
}

#[test]
fn seed_binding_tamper_rejects_and_requires_fallback() {
    let chain = chain_of(6, 60, None, false);
    let anchor = anchor_at(&chain, 0);
    let mut headers = post_genesis_headers(&chain);
    headers[3].unit.seed[0] ^= 0x01; // height 4's unit no longer recomputes
    let checks = Checks {
        target_check: false,
    };
    let verdict = validate_window(&anchor, &headers, NOW_S, &checks);
    let err = expect_reject(&verdict);
    assert_eq!(err, &RelayError::SeedBinding { at_height: 4 });
    assert!(fallback_required(err));
}

#[test]
fn ts_regression_and_future_ts_reject() {
    let chain = chain_of(6, 60, None, false);
    let anchor = anchor_at(&chain, 0);
    let checks = Checks {
        target_check: false,
    };

    // Regression: ts equal to the parent's (must be strictly increasing).
    let mut headers = post_genesis_headers(&chain);
    headers[4].ts = headers[3].ts;
    let verdict = validate_window(&anchor, &headers, NOW_S, &checks);
    let err = expect_reject(&verdict);
    match err {
        RelayError::TsRegression {
            at_height,
            got_ts,
            prev_ts,
        } => {
            assert_eq!(*at_height, 5);
            assert_eq!(*got_ts, *prev_ts);
        }
        other => panic!("expected TsRegression, got {other:?}"),
    }
    assert!(fallback_required(err));

    // Future: a now_s far behind the first header's ts (beyond the 600s skew
    // bound) trips the future-timestamp rule.
    let fresh = post_genesis_headers(&chain);
    let verdict = validate_window(
        &anchor,
        &fresh,
        BASE_TS - 1_000,
        &checks,
    );
    let err = expect_reject(&verdict);
    match err {
        RelayError::FutureTs { at_height, .. } => assert_eq!(*at_height, 1),
        other => panic!("expected FutureTs, got {other:?}"),
    }
    assert!(fallback_required(err));
}

#[test]
fn state_root_rule_rejects_and_valid_chain_crossing_50_passes() {
    let chain = chain_of(55, 10, None, false); // crosses the height-50 checkpoint
    let anchor = anchor_at(&chain, 0);
    let headers = post_genesis_headers(&chain);
    let checks = Checks {
        target_check: false,
    };

    // Positive: the correctly stamped chain validates through height 55.
    let (_, tip_height) = expect_valid(&validate_window(&anchor, &headers, NOW_S, &checks));
    assert_eq!(tip_height, 55);

    // Negative: strip the required state root at height 50.
    let mut tampered = headers.clone();
    tampered[49].state_root = None;
    let verdict = validate_window(&anchor, &tampered, NOW_S, &checks);
    let err = expect_reject(&verdict);
    assert!(matches!(err, RelayError::StateRootRule { at_height: 50, .. }));
    assert!(fallback_required(err));
}

#[test]
fn empty_window_validates_to_anchor() {
    let chain = chain_of(3, 60, None, false);
    let anchor = anchor_at(&chain, 0);
    let checks = Checks {
        target_check: false,
    };
    let (tip_hash, tip_height) = expect_valid(&validate_window(&anchor, &[], NOW_S, &checks));
    assert_eq!(tip_height, anchor.height);
    assert_eq!(tip_hash, anchor.hash);
}

#[test]
fn malformed_unit_shape_rejects_and_requires_fallback() {
    let chain = chain_of(4, 60, None, false);
    let anchor = anchor_at(&chain, 0);
    let mut headers = post_genesis_headers(&chain);
    headers[2].unit.toks = vec![1, 2, 3]; // exactly 4 required
    let checks = Checks {
        target_check: false,
    };
    let verdict = validate_window(&anchor, &headers, NOW_S, &checks);
    let err = expect_reject(&verdict);
    assert!(matches!(err, RelayError::Malformed { at_height: 3, .. }));
    assert!(fallback_required(err));
}

/// The catch-up window enforces the previous-header formula bindings —
/// prompt_sha recomputes from the seed and pow_digest matches the
/// (toks, logits_digest) formula. An honest with_pow chain passes; a unit
/// with a transplanted prompt_sha, or a pow_digest that still meets the
/// target but is not the formula's output, is a typed reject.
#[test]
fn catchup_formula_bindings_reject_tampered_units() {
    let chain = chain_of(6, 60, None, true);
    let anchor = anchor_at(&chain, 0);
    let headers = post_genesis_headers(&chain);
    let checks = Checks { target_check: true };
    expect_valid(&validate_window(&anchor, &headers, NOW_S, &checks));

    let mut tampered = headers.clone();
    tampered[2].unit.prompt_sha = sha32(b"not the prompt");
    let verdict = validate_window(&anchor, &tampered, NOW_S, &checks);
    let err = expect_reject(&verdict);
    match err {
        RelayError::Malformed { at_height, reason } => {
            assert_eq!(*at_height, 3);
            assert!(reason.contains("prompt_sha"), "reason: {reason}");
        }
        other => panic!("expected Malformed, got {other:?}"),
    }

    // flip the LAST bit: the target face still passes (leading zeros
    // unchanged) but the formula face no longer reproduces the digest
    let mut tampered2 = headers.clone();
    tampered2[2].unit.pow_digest[31] ^= 0x01;
    let verdict2 = validate_window(&anchor, &tampered2, NOW_S, &checks);
    let err2 = expect_reject(&verdict2);
    match err2 {
        RelayError::Malformed { reason, .. } => {
            assert!(reason.contains("pow_digest"), "reason: {reason}");
        }
        other => panic!("expected Malformed, got {other:?}"),
    }
    assert!(fallback_required(err2));
}
