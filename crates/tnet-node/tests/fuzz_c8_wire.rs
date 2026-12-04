// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Batch-8 C lane, part 1: deterministic fuzz over the batch-6/7 module
//! decision cores — the header-first relay validator (`header_relay.rs`) and
//! the E4 peer scoring table (`peer_score.rs`). Pure std-only faces: no
//! sockets, no files, no clock reads; every number is derived from fixed LCG
//! seeds written below, so failures replay bit-for-bit.
//!
//! Assertion discipline (batch 6/7 just hardened both modules — panics are
//! never pinned): every hostile input must yield ONE typed verdict — a
//! `RelayVerdict::Reject { error: RelayError }` or a
//! `Result<Verdict, ScoreError>` — never a panic, never an untyped path.
//! Every Reject must obey the module's own fallback doctrine
//! (`fallback_required == !FetchFailed`), and `BitsMismatch` — the one
//! variant the node's relay gate treats as the tolerated one-epoch blind
//! spot — must always carry fallback semantics. Honest control cases are
//! interleaved throughout: the good peer is never blocked.
//!
//! Coverage note: `#[path]` include, the standard module-first compile
//! surface (same as header_relay_tests / peer_score_tests / metrics_tests).

#[path = "../src/header_relay.rs"]
mod header_relay;

#[path = "../src/peer_score.rs"]
mod peer_score;

use header_relay::{
    fallback_required, header_hash, plan_window, scheduled_bits, sync_window, validate_window,
    AnchorV03, Checks, RelayError, RelayVerdict, WindowPolicy, DEFAULT_MAX_TIP_GAP,
};
use peer_score::{BadBlockReason, PeerId, PeerScore, Policy, ScoreEvent, Verdict};
use tnet_core::v03::{bits_for_height_v03, pow_seed_v03, HeaderV03, UnitV03, MAX_TXS};
use tnet_core::{BITS_MAX, START_BITS};

// ---------------- deterministic LCG (fixed seed, written) ----------------

/// Fixed LCG constants (Knuth MMIX); every fuzz sweep below draws from a
/// seed spelled out at the call site, so a failing case replays exactly.
fn lcg(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    *state
}

// ---------------- header fixture builder ----------------

const ANCHOR_HASH: [u8; 32] = [0x55; 32];
const ANCHOR_TS: u64 = 1_000_000;
/// `now_s` supplied to most validate calls: 100 s of future headroom over
/// the anchor, so honest stamps never trip the 600 s future-skew rule.
const NOW_S: u64 = ANCHOR_TS + 100;

fn unit_placeholder() -> UnitV03 {
    UnitV03 {
        seed: [0; 32],
        nonce: 0,
        prompt_sha: [0; 32],
        toks: vec![0, 0, 0, 0],
        logits_digest: [0; 32],
        pow_digest: [0; 32],
    }
}

/// Fill the unit to full replay-audit consistency (34zA4 follow-through,
/// 34zP13): the seed derives from the envelope — which covers NO unit
/// fields, so there is no circularity; prompt_sha recomputes from the seed;
/// and (toks, logits_digest) are ground until pow_digest both matches the
/// formula and clears the carried target. These are exactly the three faces
/// the replay binding audit enforces since 59e001b, in the fleet-drill
/// synthetic shape (the live test-mode accept skips them; the boot and
/// reorg-rebuild replay paths do not — 34zP13 finding).
fn fill_honest_unit(h: &mut HeaderV03) {
    let hx = |b: &[u8]| -> String { b.iter().map(|x| format!("{x:02x}")).collect() };
    let hex32 = |s: &str| -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("hex digest");
        }
        out
    };
    h.unit.seed = pow_seed_v03(h, h.unit.nonce).expect("honest seed recomputes");
    h.unit.prompt_sha = hex32(
        &tnet_core::validate::prompt_sha_of(&hx(&h.unit.seed)).expect("prompt_sha recompute"),
    );
    let logits = [0u8; 32];
    h.unit.logits_digest = logits;
    let mut toks = vec![0i64, 0, 0, 0];
    let mut pd = tnet_core::validate::pow_digest_of(&toks, &hx(&logits));
    let mut g: u64 = 0;
    while !tnet_core::validate::check_target_v2(&pd, h.bits as usize) {
        g += 1;
        toks[0] = (g % 1_000) as i64;
        toks[1] = ((g / 1_000) % 1_000) as i64;
        toks[2] = ((g / 1_000_000) % 1_000) as i64;
        toks[3] = ((g / 1_000_000_000) % 1_000) as i64;
        pd = tnet_core::validate::pow_digest_of(&toks, &hx(&logits));
    }
    h.unit.toks = toks;
    h.unit.pow_digest = hex32(&pd);
}

/// Build an honest window of `len` headers binding to an anchor at
/// `anchor_height` (synthetic anchor: hash/ts/bits chosen here, the module
/// never validates the anchor itself). Bits come from the module's own
/// carried schedule (which reads only height/ts), linkage chains off the
/// FINAL previous header, and each seed is recomputed last, so the whole
/// window clears every layer.
fn honest_window(anchor_height: u64, len: usize, ts_step: u64) -> (AnchorV03, Vec<HeaderV03>) {
    let anchor = AnchorV03 {
        height: anchor_height,
        hash: ANCHOR_HASH,
        ts: ANCHOR_TS,
        bits: START_BITS as u8,
    };
    // skeleton pass: height + ts only (the schedule reads exactly those)
    let mut headers: Vec<HeaderV03> = (0..len)
        .map(|i| HeaderV03 {
            height: anchor_height + 1 + i as u64,
            prev: [0; 32],
            ts: ANCHOR_TS + (i as u64 + 1) * ts_step,
            bits: 0,
            unit: unit_placeholder(),
            miner: [0; 33],
            tx_count: 0,
            tx_root: [0; 32],
            state_root: None,
            seals_count: 0,
            seals_root: [0; 32],
            vouches_count: 0,
            vouches_root: [0; 32],
            base_fee: 0,
            fee_burned: 0,
        })
        .collect();
    let carried = scheduled_bits(&anchor, &headers);
    for (h, b) in headers.iter_mut().zip(carried.iter()) {
        h.bits = *b as u8;
    }
    for i in 0..headers.len() {
        headers[i].prev = if i == 0 {
            anchor.hash
        } else {
            header_hash(&headers[i - 1]).expect("honest header hash")
        };
        fill_honest_unit(&mut headers[i]);
    }
    (anchor, headers)
}

fn expect_reject(verdict: RelayVerdict, what: &str) -> RelayError {
    match verdict {
        RelayVerdict::Reject { error } => error,
        other => panic!("{what}: expected a typed Reject, got {other:?}"),
    }
}

fn expect_valid(verdict: RelayVerdict, what: &str) -> ([u8; 32], u64) {
    match verdict {
        RelayVerdict::Valid { tip_hash, tip_height } => (tip_hash, tip_height),
        other => panic!("{what}: expected Valid, got {other:?}"),
    }
}

// ===========================================================================
// Surface 1: header_relay validate_window / RelayError families
// ===========================================================================

/// Honest control group: multi-length windows on genesis and mid-epoch
/// anchors all validate to their own tip, the genesis-anchored carried
/// schedule equals the tnet-core oracle, and the mid-epoch anchor's blind
/// spot (epoch span starting below the anchor) carries the anchor bits
/// verbatim — while an honest peer serving the ORACLE's adjusted bits at
/// that same boundary is exactly the tolerated BitsMismatch shape.
#[test]
fn c8_relay_honest_windows_and_blind_spot() {
    // genesis-anchored: every length validates and matches the oracle
    for len in [1usize, 2, 3, 7, 30, 31, 40] {
        let (anchor, headers) = honest_window(0, len, 1);
        let verdict = validate_window(&anchor, &headers, NOW_S, &Checks::default());
        let (tip_hash, tip_height) = expect_valid(verdict, &format!("genesis len={len}"));
        assert_eq!(tip_height, len as u64, "genesis len={len}: tip height");
        assert_eq!(
            tip_hash,
            header_hash(headers.last().expect("non-empty")).expect("tip hash"),
            "genesis len={len}: tip hash must be the last header's own hash"
        );
        let ts_of = |h: u64| ANCHOR_TS + h; // step 1, index = height
        assert!(
            header_relay::schedule_matches_oracle(&anchor, &headers, ts_of),
            "genesis len={len}: carried schedule must equal the oracle"
        );
    }
    // mid-epoch anchor at h=25: the e=30 boundary's span [0, 30] starts below
    // the anchor, so the adjustment is SKIPPED and every header carries the
    // anchor bits — the documented one-epoch blind spot, accepted silently.
    for len in [1usize, 5, 6, 7] {
        let (anchor, headers) = honest_window(25, len, 2);
        let carried = scheduled_bits(&anchor, &headers);
        for (i, h) in headers.iter().enumerate() {
            assert_eq!(
                carried[i], anchor.bits as u32,
                "blind spot: h={} must carry the anchor bits verbatim",
                h.height
            );
        }
        let verdict = validate_window(&anchor, &headers, NOW_S, &Checks::default());
        expect_valid(verdict, &format!("mid-epoch len={len}"));
    }
    // the oracle's adjusted bits at the blind-spot boundary are the exact
    // tolerated BitsMismatch shape: BitsMismatch and nothing else. len 7
    // from anchor 25 covers h=26..=32, so h=31 sits at index 5.
    {
        let (anchor, mut headers) = honest_window(25, 7, 2);
        let carried = scheduled_bits(&anchor, &headers);
        assert_eq!(headers[5].height, 31, "anchor 25 + index 5 is h=31");
        headers[5].bits = (carried[5] + 1) as u8;
        let verdict = validate_window(&anchor, &headers, NOW_S, &Checks::default());
        match expect_reject(verdict, "blind-spot oracle bits") {
            RelayError::BitsMismatch { at_height, expected, got } => {
                assert_eq!(at_height, 31);
                assert_eq!(expected, anchor.bits as u32, "the carry holds anchor bits");
                assert_eq!(got, (anchor.bits + 1) as u32);
            }
            other => panic!("blind-spot oracle bits: expected BitsMismatch, got {other:?}"),
        }
    }
    // BitsMismatch always carries fallback semantics (the node's relay gate
    // falls back to full acceptance on exactly this variant)
    assert!(fallback_required(&RelayError::BitsMismatch { at_height: 31, expected: 4, got: 5 }));
    // empty window: the claim is satisfied at the anchor itself
    let (anchor, _) = honest_window(0, 1, 1);
    let (tip_hash, tip_height) =
        expect_valid(validate_window(&anchor, &[], NOW_S, &Checks::default()), "empty window");
    assert_eq!((tip_hash, tip_height), (anchor.hash, anchor.height));
    // near-u64::MAX heights: the full two-header window validates (the
    // third-header overflow edge is reported separately, not pinned here)
    {
        let anchor = AnchorV03 {
            height: u64::MAX - 2,
            hash: ANCHOR_HASH,
            ts: ANCHOR_TS,
            bits: START_BITS as u8,
        };
        let mut h1 = HeaderV03 {
            height: u64::MAX - 1,
            prev: ANCHOR_HASH,
            ts: ANCHOR_TS + 1,
            bits: START_BITS as u8,
            unit: unit_placeholder(),
            miner: [0; 33],
            tx_count: 0,
            tx_root: [0; 32],
            state_root: None,
            seals_count: 0,
            seals_root: [0; 32],
            vouches_count: 0,
            vouches_root: [0; 32],
            base_fee: 0,
            fee_burned: 0,
        };
        fill_honest_unit(&mut h1);
        let mut h2 = h1.clone();
        h2.height = u64::MAX;
        h2.ts = ANCHOR_TS + 2;
        h2.prev = header_hash(&h1).expect("h1 hash");
        fill_honest_unit(&mut h2);
        let exp_tip = header_hash(&h2).expect("h2 hash");
        let verdict = validate_window(&anchor, &[h1, h2], NOW_S, &Checks::default());
        let (tip_hash, tip_height) = expect_valid(verdict, "near-MAX window");
        assert_eq!(tip_height, u64::MAX);
        assert_eq!(tip_hash, exp_tip);
    }
}

/// The hand-written per-variant table: every RelayError family is produced
/// from a minimal mutation of an otherwise honest window, the exact variant
/// AND its key fields are asserted, and every one of them carries
/// `fallback_required == true` (FetchFailed is asserted false separately).
#[test]
fn c8_relay_error_families_exact() {
    let checks = Checks::default();

    // -- anchor binding (step 2) ------------------------------------------
    {
        let (anchor, mut headers) = honest_window(0, 1, 1);
        headers[0].height = 2; // skip ahead
        let err = expect_reject(
            validate_window(&anchor, &headers, NOW_S, &checks),
            "anchor height skew",
        );
        assert_eq!(
            err,
            RelayError::BadAnchorBinding {
                got_height: 2,
                expected_height: 1,
                prev_hash_matches: true
            }
        );
        assert!(fallback_required(&err));
    }
    {
        let (anchor, mut headers) = honest_window(0, 1, 1);
        headers[0].prev = [0x11; 32];
        let err = expect_reject(
            validate_window(&anchor, &headers, NOW_S, &checks),
            "anchor prev flip",
        );
        assert_eq!(
            err,
            RelayError::BadAnchorBinding {
                got_height: 1,
                expected_height: 1,
                prev_hash_matches: false
            }
        );
        assert!(fallback_required(&err));
    }
    {
        let (anchor, mut headers) = honest_window(0, 1, 1);
        headers[0].height = 5;
        headers[0].prev = [0x11; 32];
        assert_eq!(
            expect_reject(
                validate_window(&anchor, &headers, NOW_S, &checks),
                "anchor both wrong"
            ),
            RelayError::BadAnchorBinding {
                got_height: 5,
                expected_height: 1,
                prev_hash_matches: false
            }
        );
    }

    // -- height monotonicity / linkage (steps 2-3) -------------------------
    {
        let (anchor, mut headers) = honest_window(0, 2, 1);
        headers[1].height = 4; // gap
        let err = expect_reject(
            validate_window(&anchor, &headers, NOW_S, &checks),
            "height gap",
        );
        assert_eq!(err, RelayError::HeightDiscontinuity { expected: 2, got: 4 });
        assert!(fallback_required(&err));
    }
    {
        let (anchor, mut headers) = honest_window(0, 2, 1);
        headers[1].height = 1; // regression
        assert_eq!(
            expect_reject(
                validate_window(&anchor, &headers, NOW_S, &checks),
                "height regression"
            ),
            RelayError::HeightDiscontinuity { expected: 2, got: 1 }
        );
    }
    {
        let (anchor, mut headers) = honest_window(0, 2, 1);
        let h0_hash = header_hash(&headers[0]).expect("h0 hash");
        headers[1].prev = [0x22; 32]; // height right, parent wrong
        let err = expect_reject(
            validate_window(&anchor, &headers, NOW_S, &checks),
            "parent flip",
        );
        match err {
            RelayError::ParentMismatch { at_height, expected_prev, got_prev } => {
                assert_eq!(at_height, 2);
                assert_eq!(expected_prev, h0_hash);
                assert_eq!(got_prev, [0x22; 32]);
            }
            other => panic!("parent flip: expected ParentMismatch, got {other:?}"),
        }
        assert!(fallback_required(&err));
    }

    // -- bits schedule (step 4): +/-1 both directions, first and mid window -
    for (label, len, idx, delta) in
        [("bits+1 first", 1usize, 0usize, 1i32), ("bits-1 mid", 4, 2, -1)]
    {
        let (anchor, mut headers) = honest_window(0, len, 1);
        let expected = scheduled_bits(&anchor, &headers)[idx];
        let got = (expected as i32 + delta) as u32;
        headers[idx].bits = got as u8;
        let err = expect_reject(validate_window(&anchor, &headers, NOW_S, &checks), label);
        assert_eq!(
            err,
            RelayError::BitsMismatch { at_height: headers[idx].height, expected, got },
            "{label}"
        );
        assert!(fallback_required(&err));
    }

    // -- timestamps (step 5): regression and future ------------------------
    {
        let (anchor, mut headers) = honest_window(0, 1, 1);
        headers[0].ts = ANCHOR_TS; // equal to the anchor ts: not strictly increasing
        let err = expect_reject(
            validate_window(&anchor, &headers, NOW_S, &checks),
            "ts equal",
        );
        assert_eq!(
            err,
            RelayError::TsRegression { at_height: 1, got_ts: ANCHOR_TS, prev_ts: ANCHOR_TS }
        );
        assert!(fallback_required(&err));
    }
    {
        let (anchor, mut headers) = honest_window(0, 2, 5);
        headers[1].ts = headers[0].ts - 1; // strictly below the previous header
        assert_eq!(
            expect_reject(
                validate_window(&anchor, &headers, NOW_S, &checks),
                "ts regression"
            ),
            RelayError::TsRegression {
                at_height: 2,
                got_ts: ANCHOR_TS + 4,
                prev_ts: ANCHOR_TS + 5
            }
        );
    }
    {
        let (anchor, mut headers) = honest_window(0, 1, 1);
        headers[0].ts = NOW_S + 601; // > now + TS_FUTURE_SKEW_S (600)
        let err = expect_reject(
            validate_window(&anchor, &headers, NOW_S, &checks),
            "ts future",
        );
        assert_eq!(
            err,
            RelayError::FutureTs { at_height: 1, got_ts: NOW_S + 601, now_s: NOW_S }
        );
        assert!(fallback_required(&err));
    }

    // -- well-formedness (step 1) ------------------------------------------
    type MutCase = (&'static str, fn(&mut HeaderV03));
    let table: [MutCase; 6] = [
        ("tx_count over", |h: &mut HeaderV03| h.tx_count = MAX_TXS as u32 + 1), // cap+1: 33 is legal since 34t (MAX_TXS=44)
        ("seals_count over", |h: &mut HeaderV03| h.seals_count = 5),
        ("vouches_count over", |h: &mut HeaderV03| h.vouches_count = 65),
        ("toks short", |h: &mut HeaderV03| h.unit.toks = vec![0, 0, 0]),
        ("toks long", |h: &mut HeaderV03| h.unit.toks = vec![0, 0, 0, 0, 0]),
        ("tx_count u32 max", |h: &mut HeaderV03| h.tx_count = u32::MAX),
    ];
    for (label, mutate) in table {
        let (anchor, mut headers) = honest_window(0, 1, 1);
        mutate(&mut headers[0]);
        let err = expect_reject(validate_window(&anchor, &headers, NOW_S, &checks), label);
        match err {
            RelayError::Malformed { at_height, ref reason } => {
                assert_eq!(at_height, 1, "{label}");
                assert!(!reason.is_empty(), "{label}: malformed reason must be typed text");
            }
            other => panic!("{label}: expected Malformed, got {other:?}"),
        }
        assert!(fallback_required(&err), "{label}");
    }

    // -- seed binding (step 8) ----------------------------------------------
    {
        let (anchor, mut headers) = honest_window(0, 1, 1);
        headers[0].unit.seed[0] ^= 0x01;
        let err = expect_reject(
            validate_window(&anchor, &headers, NOW_S, &checks),
            "seed xor",
        );
        assert_eq!(err, RelayError::SeedBinding { at_height: 1 });
        assert!(fallback_required(&err));
    }

    // -- PoW surface (step 9) ------------------------------------------------
    {
        let (anchor, mut headers) = honest_window(0, 1, 1);
        headers[0].unit.pow_digest = [0; 32];
        let err = expect_reject(
            validate_window(&anchor, &headers, NOW_S, &checks),
            "zero pow digest",
        );
        assert_eq!(err, RelayError::ZeroPowDigest { at_height: 1 });
        assert!(fallback_required(&err));
    }
    {
        let (anchor, mut headers) = honest_window(0, 1, 1);
        let carried = scheduled_bits(&anchor, &headers)[0];
        headers[0].unit.pow_digest = [0xff; 32];
        assert_eq!(
            expect_reject(
                validate_window(&anchor, &headers, NOW_S, &checks),
                "pow target miss"
            ),
            RelayError::TargetMiss { at_height: 1, bits: carried }
        );
    }

    // -- state-root flag rule (step 6): both directions, no real root needed -
    {
        let anchor =
            AnchorV03 { height: 49, hash: ANCHOR_HASH, ts: ANCHOR_TS, bits: START_BITS as u8 };
        let mut h50 = HeaderV03 {
            height: 50,
            prev: ANCHOR_HASH,
            ts: ANCHOR_TS + 1,
            bits: START_BITS as u8,
            unit: unit_placeholder(),
            miner: [0; 33],
            tx_count: 0,
            tx_root: [0; 32],
            state_root: None, // h=50 requires Some
            seals_count: 0,
            seals_root: [0; 32],
            vouches_count: 0,
            vouches_root: [0; 32],
            base_fee: 0,
            fee_burned: 0,
        };
        fill_honest_unit(&mut h50);
        let err = expect_reject(
            validate_window(&anchor, &[h50], NOW_S, &checks),
            "state_root missing at checkpoint",
        );
        match err {
            RelayError::StateRootRule { at_height, ref reason } => {
                assert_eq!(at_height, 50);
                assert!(reason.contains("requires state_root"), "{reason}");
            }
            other => panic!("checkpoint: expected StateRootRule, got {other:?}"),
        }
        assert!(fallback_required(&err));
    }
    {
        let anchor =
            AnchorV03 { height: 50, hash: ANCHOR_HASH, ts: ANCHOR_TS, bits: START_BITS as u8 };
        let mut h51 = HeaderV03 {
            height: 51,
            prev: ANCHOR_HASH,
            ts: ANCHOR_TS + 1,
            bits: START_BITS as u8,
            unit: unit_placeholder(),
            miner: [0; 33],
            tx_count: 0,
            tx_root: [0; 32],
            state_root: Some([0xaa; 32]), // h=51 must NOT carry one
            seals_count: 0,
            seals_root: [0; 32],
            vouches_count: 0,
            vouches_root: [0; 32],
            base_fee: 0,
            fee_burned: 0,
        };
        fill_honest_unit(&mut h51);
        let err = expect_reject(
            validate_window(&anchor, &[h51], NOW_S, &checks),
            "state_root spurious off-checkpoint",
        );
        match err {
            RelayError::StateRootRule { at_height, ref reason } => {
                assert_eq!(at_height, 51);
                assert!(reason.contains("must not carry"), "{reason}");
            }
            other => panic!("off-checkpoint: expected StateRootRule, got {other:?}"),
        }
        assert!(fallback_required(&err));
    }

    // -- genesis fail-closed fee/vouch surfaces (step 7) ---------------------
    {
        let (anchor, mut headers) = honest_window(0, 1, 1);
        headers[0].base_fee = 1;
        let err = expect_reject(
            validate_window(&anchor, &headers, NOW_S, &checks),
            "fee surface nonzero",
        );
        match err {
            RelayError::Malformed { ref reason, .. } => {
                assert!(reason.contains("fail-closed"), "{reason}");
            }
            other => panic!("fee surface: expected Malformed, got {other:?}"),
        }
        assert!(fallback_required(&err));
    }
    {
        let (anchor, mut headers) = honest_window(0, 1, 1);
        headers[0].vouches_count = 1; // fail-closed vouch surface (inactive fork)
        let err = expect_reject(
            validate_window(&anchor, &headers, NOW_S, &checks),
            "vouch surface nonzero",
        );
        match err {
            RelayError::Malformed { reason, .. } => {
                assert!(reason.contains("vouches are fail-closed"), "{reason}");
            }
            other => panic!("vouch surface: expected Malformed, got {other:?}"),
        }
    }

    // -- response shape + transport (fetch_window / sync_window) -------------
    let policy = WindowPolicy { max_headers: 8, max_tip_gap: 100 };
    let (anchor, headers) = honest_window(0, 3, 1);
    let plan = plan_window(&anchor, 2, &policy).expect("plan h2");
    {
        // oversize: one more header than the planned two (the honest window
        // holds exactly three)
        let extra = headers.clone();
        let err = header_relay::fetch_window(plan, |_, _| Ok(extra))
            .expect_err("oversize must reject");
        assert_eq!(err, RelayError::OversizeResponse { requested: 2, got: 3 });
        assert!(fallback_required(&err));
    }
    {
        // short: one fewer
        let err = header_relay::fetch_window(plan, |_, _| Ok(headers[..1].to_vec()))
            .expect_err("short must reject");
        assert_eq!(err, RelayError::ShortResponse { requested: 2, got: 1 });
        assert!(fallback_required(&err));
    }
    {
        // transport death: typed FetchFailed, the ONLY non-fallback error
        let err = header_relay::fetch_window(plan, |_, _| Err("conn reset".into()))
            .expect_err("fetch failure must reject");
        assert_eq!(err, RelayError::FetchFailed("conn reset".into()));
        assert!(
            !fallback_required(&err),
            "FetchFailed is the only retryable, non-fallback error"
        );
    }
    {
        // sync_window composition with an honest fetch: Valid
        let verdict = sync_window(
            &anchor,
            2,
            &policy,
            |s, e| Ok(headers[(s - 1) as usize..e as usize].to_vec()),
            NOW_S,
            &checks,
        );
        expect_valid(verdict, "sync_window honest");
    }

    // -- plan_window boundaries -----------------------------------------------
    assert_eq!(
        plan_window(&anchor, 0, &policy),
        Err(RelayError::TipBehindAnchor { anchor_height: 0, tip_height: 0 })
    );
    let (a5, _) = honest_window(5, 1, 1);
    assert_eq!(
        plan_window(&a5, 4, &policy),
        Err(RelayError::TipBehindAnchor { anchor_height: 5, tip_height: 4 })
    );
    assert_eq!(
        plan_window(&anchor, 101, &policy),
        Err(RelayError::AbsurdGap { anchor_height: 0, tip_height: 101, max_gap: 100 })
    );
    // exactly at the cap: accepted; one past: refused
    assert!(plan_window(&anchor, 100, &policy).is_ok());
    assert!(plan_window(&anchor, 101, &policy).is_err());
    // production defaults: tip DEFAULT_MAX_TIP_GAP above the anchor is the
    // last legal claim
    let dp = WindowPolicy::default();
    assert!(plan_window(&anchor, DEFAULT_MAX_TIP_GAP, &dp).is_ok());
    assert!(plan_window(&anchor, DEFAULT_MAX_TIP_GAP + 1, &dp).is_err());
}

// ---------------- LCG-guaranteed-fatal mutation sweep ------------------------

#[derive(Clone, Copy, Debug)]
enum Fam {
    HeightSkew,
    PrevFlip,
    BitsPlusOne,
    TsEqual,
    TsFuture,
    ToksShort,
    ToksLong,
    TxCountOver,
    SeedXor,
    PowZero,
    PowFF,
}

const FAMILIES: [Fam; 11] = [
    Fam::HeightSkew,
    Fam::PrevFlip,
    Fam::BitsPlusOne,
    Fam::TsEqual,
    Fam::TsFuture,
    Fam::ToksShort,
    Fam::ToksLong,
    Fam::TxCountOver,
    Fam::SeedXor,
    Fam::PowZero,
    Fam::PowFF,
];

/// Apply family `fam` to `headers[idx]`. Every family is guaranteed fatal:
/// the shallow families (height/prev) fire at steps 2-3, bits/ts at 4-5,
/// toks/counts at 1, and seed/pow at 8-9 — all before any later layer could
/// mask them.
fn apply_family(fam: Fam, headers: &mut [HeaderV03], idx: usize, prev_ts: u64, now_s: u64) {
    let h = &mut headers[idx];
    match fam {
        Fam::HeightSkew => h.height = h.height.wrapping_add(2).max(1),
        Fam::PrevFlip => h.prev[0] ^= 0xff,
        Fam::BitsPlusOne => h.bits = h.bits.wrapping_add(1),
        Fam::TsEqual => h.ts = prev_ts,
        Fam::TsFuture => h.ts = now_s + 601,
        Fam::ToksShort => h.unit.toks = vec![7, 7, 7],
        Fam::ToksLong => h.unit.toks = vec![7; 5],
        Fam::TxCountOver => h.tx_count = MAX_TXS as u32 + 1, // cap+1: 33 is legal since 34t (MAX_TXS=44)
        Fam::SeedXor => h.unit.seed[0] ^= 0x01,
        Fam::PowZero => h.unit.pow_digest = [0; 32],
        Fam::PowFF => h.unit.pow_digest = [0xff; 32],
    }
}

/// Every LCG-drawn case carries ONE guaranteed-fatal mutation; the verdict
/// must be the exact typed error for that family (variant identity plus key
/// fields), must never be Valid, must never panic, and must always carry
/// fallback semantics. Honest controls every 9th case must stay Valid.
#[test]
fn c8_relay_mutation_families_lcg() {
    let checks = Checks::default();
    let mut rng: u64 = 0x00c8_0001u64; // fixed seed, written
    let (mut cases, mut rejected, mut controls, panics) = (0u64, 0u64, 0u64, 0u64);
    for iter in 0..600u64 {
        let len = 1 + (lcg(&mut rng) % 6) as usize;
        let ts_step = 1 + (lcg(&mut rng) % 3);
        let anchor_h = if lcg(&mut rng).is_multiple_of(2) { 0 } else { 25 };
        let (anchor, mut headers) = honest_window(anchor_h, len, ts_step);
        let now_s = NOW_S + iter; // drifting but always honest-bounded

        if iter % 9 == 0 {
            // honest control: the good window is never blocked
            let verdict = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                validate_window(&anchor, &headers, now_s, &checks)
            }));
            match verdict {
                Ok(RelayVerdict::Valid { tip_height, .. }) => {
                    assert_eq!(tip_height, anchor_h + len as u64);
                    controls += 1;
                }
                Ok(other) => panic!(
                    "iter {iter}: honest control rejected: {other:?} \
                     (anchor h={anchor_h}, len={len}, step={ts_step})"
                ),
                Err(_) => panic!("iter {iter}: honest control PANICKED the validator"),
            }
            continue;
        }

        let idx = (lcg(&mut rng) as usize) % len;
        let fam = FAMILIES[(lcg(&mut rng) as usize) % FAMILIES.len()];
        // ts of the mutated header's predecessor (the anchor for idx 0)
        let prev_ts = if idx == 0 { ANCHOR_TS } else { headers[idx - 1].ts };
        apply_family(fam, &mut headers, idx, prev_ts, now_s);
        let at_h = headers[idx].height;

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            validate_window(&anchor, &headers, now_s, &checks)
        }));
        cases += 1;
        let verdict = match result {
            Ok(v) => v,
            Err(_) => panic!(
                "iter {iter}: validator PANICKED on {fam:?} at idx {idx} \
                 (anchor h={anchor_h}, len={len})"
            ),
        };
        let err = match verdict {
            RelayVerdict::Reject { error } => {
                rejected += 1;
                error
            }
            other => panic!("iter {iter}: {fam:?} at idx {idx} must be rejected, got {other:?}"),
        };
        assert!(
            fallback_required(&err),
            "iter {iter}: {fam:?} produced {err:?} without fallback semantics"
        );
        // exact variant per family (key fields, not brittle reason text)
        match (fam, &err) {
            (Fam::HeightSkew, RelayError::HeightDiscontinuity { expected, got }) if idx > 0 => {
                // in an honest window header[idx].height WAS prev+1, so the
                // +2 skew makes got == expected + 2
                assert_eq!(*got, at_h);
                assert_eq!(*expected, got - 2);
            }
            (Fam::HeightSkew, RelayError::BadAnchorBinding { got_height, .. }) if idx == 0 => {
                assert_eq!(*got_height, at_h);
            }
            (Fam::PrevFlip, RelayError::BadAnchorBinding { prev_hash_matches: false, .. })
                if idx == 0 => {}
            (Fam::PrevFlip, RelayError::ParentMismatch { at_height, .. }) if idx > 0 => {
                assert_eq!(*at_height, at_h);
            }
            (Fam::BitsPlusOne, RelayError::BitsMismatch { at_height, got, .. }) => {
                assert_eq!(*at_height, at_h);
                assert_eq!(*got, headers[idx].bits as u32);
            }
            (Fam::TsEqual, RelayError::TsRegression { at_height, got_ts, prev_ts: p }) => {
                assert_eq!(*at_height, at_h);
                assert_eq!(*got_ts, prev_ts);
                assert_eq!(*p, prev_ts);
            }
            (Fam::TsFuture, RelayError::FutureTs { at_height, got_ts, now_s: n }) => {
                assert_eq!(*at_height, at_h);
                assert_eq!(*got_ts, now_s + 601);
                assert_eq!(*n, now_s);
            }
            (Fam::ToksShort, RelayError::Malformed { at_height, reason }) => {
                assert_eq!(*at_height, at_h);
                assert!(reason.contains("exactly 4"), "{reason}");
            }
            (Fam::ToksLong, RelayError::Malformed { at_height, .. }) => {
                assert_eq!(*at_height, at_h);
            }
            (Fam::TxCountOver, RelayError::Malformed { at_height, reason }) => {
                assert_eq!(*at_height, at_h);
                assert!(reason.contains("MAX_TXS"), "{reason}");
            }
            (Fam::SeedXor, RelayError::SeedBinding { at_height }) => {
                assert_eq!(*at_height, at_h);
            }
            (Fam::PowZero, RelayError::ZeroPowDigest { at_height }) => {
                assert_eq!(*at_height, at_h);
            }
            (Fam::PowFF, RelayError::TargetMiss { at_height, .. }) => {
                assert_eq!(*at_height, at_h);
            }
            other => panic!(
                "iter {iter}: family {:?} produced the WRONG error {:?}",
                other.0, other.1
            ),
        }
    }
    assert_eq!(panics, 0, "panic class must be zero");
    println!(
        "==== C8 FUZZ REPORT [relay-mutation-lcg] cases={cases} rejected={rejected} \
         valid_controls={controls} PANICS={panics} ===="
    );
    assert!(cases >= 500, "sweep must actually run: {cases}");
    assert!(controls >= 60, "honest controls must actually run: {controls}");
}

/// Garbage-field sweep: LCG-randomized header fields from hostile-only
/// pools, in three depths so every validation layer gets exercised:
/// shallow (height/prev/ts/bits pools incl. 0 and u64::MAX), mid (toks
/// length, count caps past MAX, spurious state_root), deep (seed corruption,
/// zero/ff pow digest, fail-closed fee surface). Every case is guaranteed to
/// be rejected by SOME typed check; every Reject obeys the fallback
/// doctrine; nothing panics. Every 8th case is a fully honest control that
/// must be Valid — the good man passes through the same validator.
#[test]
fn c8_relay_garbage_fields_lcg() {
    let checks = Checks::default();
    let mut rng: u64 = 0x00c8_0002u64; // fixed seed, written
    let (mut cases, mut rejected, mut controls, panics) = (0u64, 0u64, 0u64, 0u64);
    for iter in 0..400u64 {
        let honest = iter % 8 == 0;
        let (anchor, mut headers) = honest_window(0, 1, 1);
        if !honest {
            let h = &mut headers[0];
            match lcg(&mut rng) % 3 {
                // shallow: guaranteed fatal at steps 2-5
                0 => {
                    pick(&mut h.height, &mut rng, &[0u64, 2, 3, u64::MAX]);
                    if lcg(&mut rng).is_multiple_of(2) {
                        h.prev = lcg_bytes(&mut rng);
                    }
                    pick(
                        &mut h.ts,
                        &mut rng,
                        &[0, ANCHOR_TS - 1, ANCHOR_TS, ANCHOR_TS + 2, NOW_S + 601, u64::MAX],
                    );
                    pick(&mut h.bits, &mut rng, &[0u8, 1, 2, 17, 255]);
                }
                // mid: guaranteed fatal at steps 1/6
                1 => match lcg(&mut rng) % 3 {
                    0 => {
                        // hostile-only lengths: never exactly 4
                        let lens = [0usize, 1, 2, 3, 5, 6, 7, 8];
                        h.unit.toks = vec![1; lens[(lcg(&mut rng) as usize) % lens.len()]];
                    }
                    1 => pick(
                        &mut h.tx_count,
                        &mut rng,
                        // hostile-only since 34t: the cap is MAX_TXS=44, so
                        // 33/34 are legal counts now — over-cap means cap+n.
                        &[
                            MAX_TXS as u32 + 1,
                            MAX_TXS as u32 + 2,
                            u32::MAX,
                            1 << 20,
                        ],
                    ),
                    _ => h.state_root = Some(lcg_bytes(&mut rng)), // h=1 must not carry
                },
                // deep: guaranteed fatal at steps 7-9
                _ => match lcg(&mut rng) % 4 {
                    0 => h.unit.seed = lcg_bytes(&mut rng),
                    1 => h.unit.pow_digest = [0; 32],
                    2 => h.unit.pow_digest = [0xff; 32],
                    _ => h.base_fee = u64::MAX,
                },
            }
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            validate_window(&anchor, &headers, NOW_S, &checks)
        }));
        cases += 1;
        match result {
            Err(_) => panic!("iter {iter}: validator PANICKED on garbage fields (honest={honest})"),
            Ok(RelayVerdict::Valid { .. }) => {
                assert!(
                    honest,
                    "iter {iter}: a hostile-only garbage case validated — pool leak"
                );
                controls += 1;
            }
            Ok(RelayVerdict::Reject { error }) => {
                assert!(
                    fallback_required(&error),
                    "iter {iter}: garbage produced non-fallback {error:?}"
                );
                rejected += 1;
            }
        }
    }
    assert_eq!(panics, 0, "panic class must be zero");
    assert_eq!(cases, rejected + controls, "every case is Valid or typed-Reject");
    println!(
        "==== C8 FUZZ REPORT [relay-garbage-lcg] cases={cases} rejected={rejected} \
         valid_controls={controls} PANICS={panics} ===="
    );
    assert!(controls >= 45, "honest controls must run: {controls}");
    assert!(rejected >= 300, "garbage must mostly reject: {rejected}");

    // plan_window sweep: random tips/policies, extreme u64 corners; the plan
    // is pure (no fetch), so every outcome must be typed and consistent.
    let mut rng: u64 = 0x00c8_0003u64; // fixed seed, written
    let (mut planned, mut refused) = (0u64, 0u64);
    for _ in 0..300u64 {
        let anchor_h = lcg(&mut rng) % 1000;
        let tip = match lcg(&mut rng) % 6 {
            0 => anchor_h,
            1 => anchor_h.saturating_sub(1),
            2 => anchor_h + 1 + lcg(&mut rng) % 100_002,
            3 => u64::MAX,
            4 => anchor_h + 1,
            _ => anchor_h + 1 + lcg(&mut rng) % 50,
        };
        let policy = WindowPolicy {
            max_headers: 1 + lcg(&mut rng) % 600,
            max_tip_gap: match lcg(&mut rng) % 4 {
                0 => 0,
                1 => 100_000,
                2 => u64::MAX,
                _ => 1 + lcg(&mut rng) % 1000,
            },
        };
        let anchor = AnchorV03 {
            height: anchor_h,
            hash: ANCHOR_HASH,
            ts: ANCHOR_TS,
            bits: START_BITS as u8,
        };
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            plan_window(&anchor, tip, &policy)
        }));
        match r {
            Err(_) => panic!("plan_window PANICKED (anchor {anchor_h}, tip {tip})"),
            Ok(Err(e)) => {
                refused += 1;
                match e {
                    RelayError::TipBehindAnchor { .. } => assert!(tip <= anchor_h),
                    RelayError::AbsurdGap { max_gap, .. } => assert!(
                        tip - anchor_h > max_gap,
                        "absurd gap must be strictly past the cap"
                    ),
                    other => panic!("plan_window produced a non-plan error: {other:?}"),
                }
            }
            Ok(Ok(p)) => {
                planned += 1;
                assert!(tip > anchor_h);
                assert!(tip - anchor_h <= policy.max_tip_gap, "plan accepted past the cap");
                assert_eq!(p.start_height, anchor_h + 1);
                assert!(p.len() <= policy.max_headers);
                assert!(p.end_height <= tip);
                assert_eq!(p.reaches_tip, p.end_height == tip);
            }
        }
    }
    println!(
        "==== C8 FUZZ REPORT [plan-window-lcg] planned={planned} refused={refused} panics=0 ===="
    );
    assert!(planned > 0 && refused > 0, "both classes must occur");
}

fn pick<T: Copy>(dst: &mut T, rng: &mut u64, pool: &[T]) {
    *dst = pool[(lcg(rng) as usize) % pool.len()];
}

fn lcg_bytes(rng: &mut u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    for x in b.iter_mut() {
        *x = lcg(rng) as u8;
    }
    b
}

/// Schedule differential: LCG-random monotone ts sequences, genesis anchor,
/// 90-header windows — the carried schedule must equal the tnet-core oracle
/// at EVERY height (full-history observable, nothing skipped), and the
/// blind-spot anchors (1..=30) must carry the anchor bits verbatim across
/// the h=31 boundary while genesis carries the adjusted oracle bits there.
#[test]
fn c8_relay_schedule_oracle_differential() {
    let mut rng: u64 = 0x00c8_0004u64; // fixed seed, written
    for seq in 0..40u64 {
        let step = 1 + lcg(&mut rng) % 4000;
        let skeleton = |height: u64| HeaderV03 {
            height,
            prev: [0; 32],
            ts: ANCHOR_TS + height * step,
            bits: 0,
            unit: unit_placeholder(),
            miner: [0; 33],
            tx_count: 0,
            tx_root: [0; 32],
            state_root: None,
            seals_count: 0,
            seals_root: [0; 32],
            vouches_count: 0,
            vouches_root: [0; 32],
            base_fee: 0,
            fee_burned: 0,
        };
        let anchor = AnchorV03 {
            height: 0,
            hash: ANCHOR_HASH,
            ts: ANCHOR_TS,
            bits: START_BITS as u8,
        };
        let headers: Vec<HeaderV03> = (1..=90u64).map(skeleton).collect();
        let ts_of = |h: u64| ANCHOR_TS + h * step;
        let carried = scheduled_bits(&anchor, &headers);
        for (i, h) in headers.iter().enumerate() {
            assert_eq!(
                carried[i],
                bits_for_height_v03(h.height, ts_of),
                "seq {seq} step {step}: carry diverged from the oracle at h={}",
                h.height
            );
            assert!(
                (1..=BITS_MAX).contains(&carried[i]),
                "carried bits {} out of [1, BITS_MAX] at h={}",
                carried[i],
                h.height
            );
        }
        // blind-spot semantics: an anchor at a in 1..=30 cannot observe the
        // e=30 span [0, 30], so h=31 carries the anchor bits, NOT the
        // oracle's adjusted value (which the genesis anchor above DOES get).
        for a in 1..=30u64 {
            let anchor_a = AnchorV03 {
                height: a,
                hash: ANCHOR_HASH,
                ts: ANCHOR_TS,
                bits: START_BITS as u8,
            };
            let win: Vec<HeaderV03> = (a + 1..=31u64).map(skeleton).collect();
            let carried_a = scheduled_bits(&anchor_a, &win);
            assert_eq!(
                carried_a[(30 - a) as usize],
                START_BITS,
                "step {step} anchor {a}: the unobservable e=30 boundary must carry anchor bits"
            );
        }
    }
    println!(
        "==== C8 FUZZ REPORT [schedule-oracle-differential] seqs=40 windows=90+30x40 panics=0 ===="
    );
}

// ===========================================================================
// Surface 4: peer_score verdict_at / apply over u64 boundaries + floods
// ===========================================================================

/// Consistency gate used by the sweeps: the verdict returned for a peer at
/// `now` must be exactly what the stored state implies (ban active dominates,
/// then the throttle band on the decayed score, else accept).
fn verdict_consistent(ps: &PeerScore, policy: &Policy, p: PeerId, now: u64, got: Verdict) {
    match got {
        Verdict::Ban { until_s } => {
            assert_eq!(
                ps.ban_until_at(p, now),
                Some(until_s),
                "Ban verdict must carry the active ban expiry"
            );
        }
        other => {
            assert!(
                ps.ban_until_at(p, now).is_none(),
                "non-Ban verdict while a ban is active"
            );
            let s = ps
                .score_at(p, now)
                .unwrap_or_else(|| panic!("verdict {other:?} without a tracked score"));
            let want = if s <= policy.throttle_threshold {
                Verdict::Throttle
            } else {
                Verdict::Accept
            };
            assert_eq!(other, want, "verdict must match the score band (score {s})");
        }
    }
}

/// Mixed-event flood over boundary PeerIds (0, 1, 2^32, MAX-1, MAX) with
/// timestamps crossing whole half-lives: every event must return a typed
/// verdict consistent with the stored state, verdict_at must agree with
/// apply at the same instant, the score must stay inside the clamp forever,
/// and ban expiries must only ever move forward. A control peer receives
/// only GoodBlocks and must stay Accept at every step.
#[test]
fn c8_score_peer_boundaries_flood() {
    let policy = Policy::default();
    let mut ps = PeerScore::with_policy(policy);
    let peers = [
        PeerId(0),
        PeerId(1),
        PeerId(1 << 32),
        PeerId(u64::MAX - 1),
        PeerId(u64::MAX),
    ];
    let control = PeerId(0x600d_600du64);
    let events = [
        ScoreEvent::StaleTip,
        ScoreEvent::Timeout,
        ScoreEvent::ContradictedAnnouncements,
        ScoreEvent::GoodBlock,
        ScoreEvent::BadBlock { reason: BadBlockReason::MalformedHeader },
        ScoreEvent::BadBlock { reason: BadBlockReason::StateRootMismatch },
        ScoreEvent::BadBlock { reason: BadBlockReason::PowTargetMiss },
        ScoreEvent::BadBlock { reason: BadBlockReason::SeedBindingMiss },
        ScoreEvent::BadBlock { reason: BadBlockReason::BodyRootMismatch },
        ScoreEvent::BadBlock { reason: BadBlockReason::LinkageBreak },
    ];
    let mut rng: u64 = 0x00c8_0010u64; // fixed seed, written
    let mut last_ban_until = [0u64; 5];
    for iter in 0..2000u64 {
        // timestamps advance 450 s per iteration, so successive events on the
        // same peer cross whole half-lives and lazy decay actually fires
        let now = 1_000 + iter * 450;
        let i = (lcg(&mut rng) as usize) % peers.len();
        let ev = events[(lcg(&mut rng) as usize) % events.len()].clone();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ps.apply(peers[i], ev.clone(), now)
        }));
        match res {
            Err(_) => panic!("iter {iter}: apply PANICKED (peer {:?}, ev {ev:?})", peers[i]),
            Ok(Err(e)) => panic!("iter {iter}: saturated too early: {e:?}"),
            Ok(Ok(v)) => {
                verdict_consistent(&ps, &policy, peers[i], now, v);
                assert_eq!(
                    ps.verdict_at(peers[i], now),
                    v,
                    "iter {iter}: verdict_at must agree with apply at the same instant"
                );
            }
        }
        // clamp invariant at every step
        let s = ps.score_at(peers[i], now).expect("tracked after apply");
        assert!(
            (policy.score_floor..=policy.score_ceil).contains(&s),
            "iter {iter}: score {s} escaped the clamp"
        );
        // ban expiry monotonicity per peer
        if let Some(u) = ps.ban_until_at(peers[i], now) {
            assert!(
                u >= last_ban_until[i],
                "iter {iter}: ban expiry moved backwards for peer {:?}",
                peers[i]
            );
            last_ban_until[i] = u;
        }
        // the good peer: never blocked, climbs to the ceiling and stays
        let cv = ps.apply(control, ScoreEvent::GoodBlock, now).expect("control apply");
        assert_eq!(cv, Verdict::Accept, "iter {iter}: the honest peer was blocked");
    }
    // ceiling control: a GoodBlock flood must saturate at score_ceil, no more
    let mut big = PeerScore::with_policy(Policy { half_life_s: 0, ..policy });
    let p = PeerId(7);
    for _ in 0..40 {
        big.apply(p, ScoreEvent::GoodBlock, 5_000).expect("ok");
    }
    assert_eq!(big.score_at(p, 5_000), Some(policy.score_ceil));
    assert_eq!(big.verdict_at(p, 5_000), Verdict::Accept);
    println!(
        "==== C8 FUZZ REPORT [score-boundaries-flood] iters=2000 peers=5+control panics=0 ===="
    );
}

/// u64::MAX timestamp corner: decay capped at k=62 folds any clamped score
/// to 0, bans saturate their expiry at u64::MAX, the ban expires exactly AT
/// its expiry stamp (until > now), and a clock regression (now < last
/// update) behaves as zero decay. All typed, no panics.
#[test]
fn c8_score_u64_max_stamps_and_decay_extremes() {
    let policy = Policy::default();
    // decay at an infinite horizon folds any clamped score to 0
    let mut ps = PeerScore::with_policy(policy);
    let p = PeerId(42);
    ps.apply(p, ScoreEvent::BadBlock { reason: BadBlockReason::LinkageBreak }, 1_000)
        .expect("ok");
    assert_eq!(ps.score_at(p, 1_000), Some(-50));
    assert_eq!(ps.score_at(p, u64::MAX), Some(0), "the k=62 cap must fold -50 to 0");
    assert_eq!(ps.verdict_at(p, u64::MAX), Verdict::Accept);
    assert_eq!(ps.ban_until_at(p, u64::MAX), None);

    // applying AT u64::MAX: expiry saturates, the walk stays typed; ten
    // timeouts cross the ban threshold and the expiry is u64::MAX itself
    let mut ps2 = PeerScore::with_policy(Policy { half_life_s: 0, ..policy });
    let q = PeerId(u64::MAX);
    for i in 0..10u64 {
        let v = ps2.apply(q, ScoreEvent::Timeout, u64::MAX).expect("typed at MAX");
        let s = ps2.score_at(q, u64::MAX).expect("tracked");
        assert_eq!(s, -10 * (i as i64 + 1));
        // Boundary semantics pinned as observed: a banning event at
        // now == u64::MAX sets the saturated expiry until == u64::MAX, and
        // the exclusive `until > now` contract treats that ban as ALREADY
        // EXPIRED at the same instant — the verdict falls to the score band
        // (Throttle), ban_until_at reads None. Typed, deterministic, no
        // panic; documented here because the timestamp never occurs live.
        let want = if s <= policy.throttle_threshold {
            Verdict::Throttle
        } else {
            Verdict::Accept
        };
        assert_eq!(v, want, "timeout walk step {i}");
        assert_eq!(ps2.ban_until_at(q, u64::MAX), None, "saturated expiry reads expired at MAX");
    }

    // ban boundary in TIME: an expired ban stops at its expiry stamp
    let mut ps3 = PeerScore::with_policy(Policy { half_life_s: 0, ..policy });
    let r = PeerId(9);
    for _ in 0..3 {
        ps3.apply(r, ScoreEvent::BadBlock { reason: BadBlockReason::LinkageBreak }, 10_000)
            .expect("ok");
    }
    assert_eq!(ps3.score_at(r, 10_000), Some(-150));
    let until = match ps3.verdict_at(r, 10_000) {
        Verdict::Ban { until_s } => until_s,
        other => panic!("-150 must be banned, got {other:?}"),
    };
    assert_eq!(until, 10_000 + policy.ban_duration_s);
    assert_eq!(ps3.verdict_at(r, until - 1), Verdict::Ban { until_s: until });
    assert_eq!(
        ps3.verdict_at(r, until),
        Verdict::Throttle,
        "the expiry stamp itself is unbanned (until > now is the contract)"
    );

    // clock regression: an earlier now must not decay (elapsed clamps to 0)
    assert_eq!(ps3.score_at(r, 9_999), Some(-150), "regressed clock: no decay, no panic");
}

/// Clamp/ban boundary arithmetic, exact: -50 per LinkageBreak walks the
/// Throttle band at -50, crosses the ban threshold at -100, saturates at
/// the floor -200; bans never shorten; credit earned while banned never
/// lifts the ban; a further banning fault while banned EXTENDS to the
/// longer expiry.
#[test]
fn c8_score_clamp_and_ban_bounds_exact() {
    let policy = Policy::default();
    let mut ps = PeerScore::with_policy(Policy { half_life_s: 0, ..policy });
    let p = PeerId(100);
    let mut expect_score = 0i64;
    for step in 1..=6u64 {
        let v = ps
            .apply(p, ScoreEvent::BadBlock { reason: BadBlockReason::LinkageBreak }, 1_000 + step)
            .expect("typed");
        expect_score = (expect_score - 50).max(policy.score_floor);
        assert_eq!(ps.score_at(p, 1_000 + step), Some(expect_score), "step {step}");
        if expect_score <= policy.ban_threshold {
            assert!(
                matches!(v, Verdict::Ban { .. }),
                "step {step} score {expect_score}: must be Ban, got {v:?}"
            );
        }
    }
    assert_eq!(expect_score, policy.score_floor, "the floor must be exact");
    // credits while banned: the score climbs back toward neutral but the ban
    // STAYS — and per the module's extension rule a credit that leaves the
    // score at or below the ban threshold is still a banning event, so the
    // expiry can only move FORWARD, never be lifted.
    let until0 = match ps.verdict_at(p, 1_006) {
        Verdict::Ban { until_s } => until_s,
        other => panic!("expected an active ban, got {other:?}"),
    };
    for _ in 0..40 {
        ps.apply(p, ScoreEvent::GoodBlock, 2_000).expect("typed");
    }
    assert_eq!(ps.score_at(p, 2_000), Some(0), "40 credits must climb back to neutral");
    let until_mid = match ps.verdict_at(p, 2_000) {
        Verdict::Ban { until_s } => until_s,
        other => panic!("credit must not lift an active ban, got {other:?}"),
    };
    assert!(until_mid >= until0, "ban expiry must never shorten under credit");
    // a further banning fault while banned EXTENDS to max(old, new)
    for _ in 0..4 {
        ps.apply(p, ScoreEvent::BadBlock { reason: BadBlockReason::LinkageBreak }, 3_000)
            .expect("typed");
    }
    let until1 = match ps.verdict_at(p, 3_000) {
        Verdict::Ban { until_s } => until_s,
        other => panic!("fault while banned must re-ban, got {other:?}"),
    };
    assert_eq!(
        until1,
        until0.max(3_000 + policy.ban_duration_s),
        "ban extension keeps the longer expiry"
    );
    assert!(until1 >= until0, "bans never shorten");
    println!("==== C8 FUZZ REPORT [clamp-ban-bounds] steps=6+40+4 panics=0 ====");
}

/// Table saturation and eviction: banned entries are never evicted (a new
/// peer is refused typed), expiry re-opens eviction LRU-oldest-first with
/// the lowest-id tie-break, and event memory is an exact bounded ring.
#[test]
fn c8_score_saturation_eviction_and_ring() {
    let policy = Policy { half_life_s: 0, max_peers: 3, event_memory: 3, ..Policy::default() };
    let mut ps = PeerScore::with_policy(policy);
    let (a, b, c) = (PeerId(1), PeerId(2), PeerId(3));
    for p in [a, b, c] {
        for _ in 0..3 {
            ps.apply(p, ScoreEvent::BadBlock { reason: BadBlockReason::LinkageBreak }, 1_000)
                .expect("ok");
        }
        assert!(matches!(ps.verdict_at(p, 1_000), Verdict::Ban { .. }));
    }
    // every entry banned: a new peer is refused, typed, fail-closed
    let d = PeerId(4);
    assert_eq!(
        ps.apply(d, ScoreEvent::Timeout, 1_000),
        Err(peer_score::ScoreError::TableSaturated),
        "an all-banned table must refuse a new peer"
    );
    assert_eq!(ps.peer_count(), 3, "the refused peer must not be tracked");
    // expiry re-opens eviction: LRU by last_seen, tie broken by lowest id
    let after = 1_000 + policy.ban_duration_s + 1;
    let v = ps.apply(d, ScoreEvent::Timeout, after).expect("eviction");
    assert_eq!(v, Verdict::Accept, "fresh peer after eviction");
    assert_eq!(ps.score_at(a, after), None, "a (lowest id) evicted on the tie");
    assert!(ps.score_at(b, after).is_some());
    assert!(ps.score_at(c, after).is_some());
    // survivors are unbanned but still deep negative: Throttle
    assert_eq!(ps.verdict_at(b, after), Verdict::Throttle);

    // tie-break determinism: equal last_seen -> lowest id loses its slot
    let mut ps2 =
        PeerScore::with_policy(Policy { half_life_s: 0, max_peers: 2, ..Policy::default() });
    ps2.touch(PeerId(9), 5_000).expect("ok");
    ps2.touch(PeerId(2), 5_000).expect("ok");
    ps2.touch(PeerId(5), 5_000).expect("ok");
    assert_eq!(ps2.score_at(PeerId(2), 5_000), None, "lowest id evicted on ties");
    assert!(ps2.score_at(PeerId(9), 5_000).is_some());
    assert!(ps2.score_at(PeerId(5), 5_000).is_some());

    // event memory: exact bounded ring, oldest dropped first
    let mut ps3 = PeerScore::with_policy(Policy { event_memory: 3, ..Policy::default() });
    let p = PeerId(11);
    for i in 0..7u64 {
        ps3.apply(p, ScoreEvent::Timeout, 100 + i).expect("ok");
    }
    assert_eq!(
        ps3.recent_events(p).expect("tracked"),
        vec![
            (ScoreEvent::Timeout, 104),
            (ScoreEvent::Timeout, 105),
            (ScoreEvent::Timeout, 106),
        ]
    );
    println!(
        "==== C8 FUZZ REPORT [saturation-eviction-ring] refusals=1 evictions=3 ring=3 panics=0 ===="
    );
}

/// Batch 9 M3: a header whose predecessor already sits at height u64::MAX has
/// NO valid successor — the window monotonicity check must answer a typed
/// HeightDiscontinuity instead of overflowing (`prev_height + 1` panicked in
/// debug builds and wrapped in release). The honest window topping out AT
/// u64::MAX is the control: it validates, proving the reject below is the
/// repeat-height, not the tall chain itself.
#[test]
fn u64_max_height_predecessor_yields_typed_discontinuity_never_overflow() {
    let checks = Checks::default();
    let (anchor, mut headers) = honest_window(u64::MAX - 3, 3, 1);

    // sanity control: heights u64::MAX-2 ..= u64::MAX validate honestly
    let verdict = validate_window(&anchor, &headers, NOW_S, &checks);
    match &verdict {
        RelayVerdict::Valid { tip_height, .. } => {
            assert_eq!(*tip_height, u64::MAX, "the honest window tops out at u64::MAX");
        }
        other => panic!("honest u64::MAX-tall window must validate, got {other:?}"),
    }

    // a 4th header repeating height u64::MAX: prev_height.checked_add(1) is
    // None — typed discontinuity with expected = u64::MAX (no valid height
    // exists past it), never an arithmetic panic in any build profile.
    let mut repeat = headers[2].clone();
    repeat.prev = header_hash(&headers[2]).expect("honest header hash");
    repeat.ts = headers[2].ts + 1;
    headers.push(repeat);
    let err = expect_reject(
        validate_window(&anchor, &headers, NOW_S, &checks),
        "u64::MAX height repeat",
    );
    match err {
        RelayError::HeightDiscontinuity { expected, got } => {
            assert_eq!(expected, u64::MAX, "no valid height exists past u64::MAX");
            assert_eq!(got, u64::MAX);
        }
        other => panic!("expected HeightDiscontinuity, got {other:?}"),
    }
}
