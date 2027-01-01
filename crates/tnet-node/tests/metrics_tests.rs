// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Node metrics tests (module-first).
//!
//! tnet-node has no lib target (`autobins = false`), so the module under test
//! is included by path — the standard module-first compile surface.
//!
//! Hermetic and pure like the module itself: no sockets, no files, no clock
//! reads — every latency value is a fixed constant the test passes in, so
//! every count, bucket and watermark is deterministic. The saturation test
//! relies on the module's `saturating_add` policy: under the debug profile
//! overflow checks are on, so a plain `+= 1` regression PANICS here instead
//! of passing silently.

#[path = "../src/metrics.rs"]
mod metrics;

use metrics::{
    NodeMetrics, BlockRejectReason, TxRejectReason, VerifyHistogram,
    VERIFY_BOUNDS_MS, VERIFY_OVERFLOW_BUCKET,
};
use serde_json::json;

// ---------------------------------------------------------------------------
// Histogram bucket placement
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::needless_range_loop)] // keep: the indexed form proves the length bound itself
fn histogram_bucket_placement_at_boundaries_and_overflow() {
    // Bucket 0 is [0, 1): sub-millisecond observations.
    assert_eq!(VerifyHistogram::bucket_of(0), 0);
    // Bucket i (>= 1) is [BOUNDS[i-1], BOUNDS[i]): left-closed at each bound,
    // so a value exactly AT a bound lands in the NEXT bucket.
    for i in 0..VERIFY_BOUNDS_MS.len() {
        assert_eq!(
            VerifyHistogram::bucket_of(VERIFY_BOUNDS_MS[i]),
            i + 1,
            "bound value {} must open the next bucket",
            VERIFY_BOUNDS_MS[i]
        );
        assert_eq!(
            VerifyHistogram::bucket_of(VERIFY_BOUNDS_MS[i] - 1),
            i,
            "value just below bound {} stays in bucket {}",
            VERIFY_BOUNDS_MS[i],
            i
        );
    }
    // Interior spot checks.
    assert_eq!(VerifyHistogram::bucket_of(3), 2); // [2, 4)
    assert_eq!(VerifyHistogram::bucket_of(1000), 10); // [512, 1024)
    assert_eq!(VerifyHistogram::bucket_of(1023), 10);
    // Overflow: at and beyond the last bound.
    assert_eq!(VerifyHistogram::bucket_of(1024), VERIFY_OVERFLOW_BUCKET);
    assert_eq!(VerifyHistogram::bucket_of(u64::MAX), VERIFY_OVERFLOW_BUCKET);
}

#[test]
fn histogram_observe_places_every_bucket_exactly() {
    let mut m = NodeMetrics::new();
    m.observe_verify_ms(0); // bucket 0
    // Each bound value opens bucket i+1: buckets 1..=10 finite, 1024 lands in
    // the overflow bucket.
    for b in VERIFY_BOUNDS_MS {
        m.observe_verify_ms(b);
    }
    m.observe_verify_ms(u64::MAX); // overflow again
    let counts = m.verify_counts();
    assert_eq!(counts[0], 1);
    #[allow(clippy::needless_range_loop)] // keep: an out-of-bounds panic IS the length bound being proven
    for i in 1..VERIFY_BOUNDS_MS.len() {
        assert_eq!(counts[i], 1, "bucket {i} must hold exactly one sample");
    }
    assert_eq!(m.verify_overflow(), 2, "1024 and u64::MAX both overflow");
    assert_eq!(m.verify_total(), 13);
}

// ---------------------------------------------------------------------------
// Saturation
// ---------------------------------------------------------------------------

#[test]
fn counters_saturate_at_u64_max_never_panic_or_wrap() {
    let mut m = NodeMetrics::new();
    m.test_fill_all_counters();

    // One increment at every site; each must saturate, never panic or wrap.
    m.block_accept();
    for reason in BlockRejectReason::ALL {
        m.block_reject(reason);
    }
    m.tx_accept();
    for reason in TxRejectReason::ALL {
        m.tx_reject(reason);
    }
    m.observe_verify_ms(0); // bucket 0
    for b in VERIFY_BOUNDS_MS {
        m.observe_verify_ms(b); // buckets 1..=10 finite, 1024 -> overflow
    }
    m.verify_nominee_dropped(); // saturates like the rest
    m.verify_nominee_malformed(); // same saturation policy
    m.fwd_out_drop(); // same saturation policy
    // S2 verdict relay counters: every bucket of the matrix exercised.
    m.hitrl_verdict_relayed(true);
    m.hitrl_verdict_relayed(false);
    m.hitrl_transport_error();
    m.hitrl_timeout();
    m.set_hitrl_pool_gauges(2, 4);

    assert_eq!(m.block_accept_total(), u64::MAX);
    for reason in BlockRejectReason::ALL {
        assert_eq!(
            m.block_reject_count(reason),
            u64::MAX,
            "reason {} must saturate",
            reason.key()
        );
    }
    assert_eq!(m.block_reject_total(), u64::MAX);
    assert_eq!(m.tx_accept_total(), u64::MAX);
    for reason in TxRejectReason::ALL {
        assert_eq!(
            m.tx_reject_count(reason),
            u64::MAX,
            "reason {} must saturate",
            reason.key()
        );
    }
    assert_eq!(m.tx_reject_total(), u64::MAX);
    assert_eq!(
        m.verify_nominee_dropped_total(),
        u64::MAX,
        "the allowlist drop counter must saturate"
    );
    assert_eq!(
        m.verify_nominee_malformed_total(),
        u64::MAX,
        "the shape-failure counter must saturate"
    );
    assert_eq!(
        m.fwd_out_drops_total(),
        u64::MAX,
        "the follower outbound drop counter must saturate"
    );
    assert_eq!(
        m.hitrl_accepted_total(),
        u64::MAX,
        "the relay accepted counter must saturate"
    );
    assert_eq!(
        m.hitrl_rejected_total(),
        u64::MAX,
        "the relay rejected counter must saturate"
    );
    assert_eq!(
        m.hitrl_transport_errors_total(),
        u64::MAX,
        "the relay transport counter must saturate"
    );
    assert_eq!(
        m.hitrl_timeouts_total(),
        u64::MAX,
        "the relay timeout counter must saturate"
    );
    assert_eq!(m.hitrl_pool_in_use(), 2);
    assert_eq!(m.hitrl_pool_size(), 4);
    for &c in m.verify_counts() {
        assert_eq!(c, u64::MAX);
    }
    assert_eq!(m.verify_total(), u64::MAX);

    // The report renders the saturated numbers unchanged (no wrap to small
    // values, no null/absent fields).
    let r = m.snapshot();
    assert_eq!(r["blocks"]["accept_total"], json!(u64::MAX));
    assert_eq!(r["blocks"]["reject_total"], json!(u64::MAX));
    assert_eq!(r["txs"]["reject_total"], json!(u64::MAX));
    assert_eq!(r["verify_latency_ms"]["overflow"], json!(u64::MAX));
    assert_eq!(r["verify_latency_ms"]["total"], json!(u64::MAX));
    assert_eq!(
        r["verify_delegation"]["nominee_dropped_total"],
        json!(u64::MAX),
        "the saturated drop counter renders unchanged"
    );
    assert_eq!(
        r["verify_delegation"]["nominee_malformed_total"],
        json!(u64::MAX),
        "the saturated malformed counter renders unchanged"
    );
}

// ---------------------------------------------------------------------------
// Watermark
// ---------------------------------------------------------------------------

#[test]
fn mempool_watermark_is_monotonic() {
    let mut m = NodeMetrics::new();
    assert_eq!(m.mempool_watermark(), 0);

    m.set_mempool_size(3);
    assert_eq!(m.mempool_size(), 3);
    assert_eq!(m.mempool_watermark(), 3);

    m.set_mempool_size(7);
    assert_eq!(m.mempool_watermark(), 7);

    m.set_mempool_size(2);
    assert_eq!(m.mempool_size(), 2, "size follows the caller");
    assert_eq!(m.mempool_watermark(), 7, "a drop must not lower the watermark");

    m.set_mempool_size(9);
    m.set_mempool_size(5);
    assert_eq!(m.mempool_watermark(), 9, "rise to 9 is kept over the drop to 5");

    m.set_mempool_size(0);
    assert_eq!(m.mempool_size(), 0);
    assert_eq!(m.mempool_watermark(), 9, "a full drain keeps the peak");

    // u64::MAX edge, then back down: the watermark stays at MAX.
    m.set_mempool_size(u64::MAX);
    assert_eq!(m.mempool_watermark(), u64::MAX);
    m.set_mempool_size(1);
    assert_eq!(m.mempool_size(), 1);
    assert_eq!(m.mempool_watermark(), u64::MAX);

    // Gauges are independent: peer/connection writes do not touch the pool.
    m.set_peer_count(4);
    m.set_live_connections(9);
    assert_eq!(m.peer_count(), 4);
    assert_eq!(m.live_connections(), 9);
    assert_eq!(m.mempool_size(), 1);
    assert_eq!(m.mempool_watermark(), u64::MAX);
}

// ---------------------------------------------------------------------------
// Report completeness
// ---------------------------------------------------------------------------

#[test]
fn report_is_complete_and_keys_are_stable() {
    let m = NodeMetrics::new();
    let r = m.snapshot();

    // Enum hygiene first: ALL is ordered by discriminant, COUNT matches, and
    // every report key is unique — this pins the enum, the arrays and the
    // key() match arms in lockstep.
    assert_eq!(BlockRejectReason::ALL.len(), BlockRejectReason::COUNT);
    assert_eq!(TxRejectReason::ALL.len(), TxRejectReason::COUNT);
    for (i, reason) in BlockRejectReason::ALL.iter().enumerate() {
        assert_eq!(reason.index(), i, "ALL order must match discriminants");
    }
    for (i, reason) in TxRejectReason::ALL.iter().enumerate() {
        assert_eq!(reason.index(), i, "ALL order must match discriminants");
    }
    let mut keys: Vec<&str> = BlockRejectReason::ALL.iter().map(|x| x.key()).collect();
    let distinct = keys.len();
    keys.sort_unstable();
    keys.dedup();
    assert_eq!(keys.len(), distinct, "block reason keys must be unique");
    let mut keys: Vec<&str> = TxRejectReason::ALL.iter().map(|x| x.key()).collect();
    let distinct = keys.len();
    keys.sort_unstable();
    keys.dedup();
    assert_eq!(keys.len(), distinct, "tx reason keys must be unique");

    // Blocks: exactly every reason key, all zero on a fresh node.
    let blocks = &r["blocks"];
    assert_eq!(blocks["accept_total"], json!(0));
    assert_eq!(blocks["reject_total"], json!(0));
    let by = blocks["reject_by_reason"]
        .as_object()
        .expect("reject_by_reason is an object");
    assert_eq!(by.len(), BlockRejectReason::COUNT);
    for reason in BlockRejectReason::ALL {
        assert_eq!(
            by.get(reason.key()),
            Some(&json!(0)),
            "block reason key {} missing or nonzero",
            reason.key()
        );
    }

    // Txs: same shape.
    let txs = &r["txs"];
    assert_eq!(txs["accept_total"], json!(0));
    assert_eq!(txs["reject_total"], json!(0));
    let by = txs["reject_by_reason"]
        .as_object()
        .expect("reject_by_reason is an object");
    assert_eq!(by.len(), TxRejectReason::COUNT);
    for reason in TxRejectReason::ALL {
        assert_eq!(
            by.get(reason.key()),
            Some(&json!(0)),
            "tx reason key {} missing or nonzero",
            reason.key()
        );
    }

    // Histogram: fixed bounds echoed, one finite bucket per bound, overflow
    // and total present at zero.
    let hist = &r["verify_latency_ms"];
    assert_eq!(hist["bounds_ms"], json!(VERIFY_BOUNDS_MS));
    let buckets = hist["buckets"].as_array().expect("buckets is an array");
    assert_eq!(buckets.len(), VERIFY_BOUNDS_MS.len());
    assert_eq!(hist["overflow"], json!(0));
    assert_eq!(hist["total"], json!(0));

    // Gauges: all four present at zero.
    for k in ["peer_count", "live_connections", "mempool_size", "mempool_watermark"] {
        assert_eq!(r["gauges"][k], json!(0), "gauge {} missing", k);
    }

    // Follower outbound forward face: always present at zero (zero =
    // healthy baseline; a non-zero reading is an ordering-stall signature).
    let fo = r["fwd_out"]
        .as_object()
        .expect("fwd_out segment must always be present");
    assert_eq!(fo.len(), 1, "fwd_out carries exactly one key");
    assert_eq!(fo.get("drops_total"), Some(&json!(0)));

    // S2 verdict-relay face: always present at zero, five keys (four
    // counters + the pool gauge pair).
    let hr = r["hitrl"]
        .as_object()
        .expect("hitrl segment must always be present");
    assert_eq!(hr.len(), 5, "hitrl carries exactly five keys");
    assert_eq!(hr.get("accepted_total"), Some(&json!(0)));
    assert_eq!(hr.get("rejected_total"), Some(&json!(0)));
    assert_eq!(hr.get("transport_errors_total"), Some(&json!(0)));
    assert_eq!(hr.get("timeouts_total"), Some(&json!(0)));
    let pool = hr["pool"].as_object().expect("pool gauges present");
    assert_eq!(pool.get("in_use"), Some(&json!(0)));
    assert_eq!(pool.get("size"), Some(&json!(0)));

    // Verify delegation: the top-level segment is
    // ALWAYS present, even at zero, with exactly eight keys (the three
    // legacy counters plus the dynamic-registry trio: registry_size gauge,
    // promotions_total, promote_timeouts_total, the drawn-regime seat
    // counter, and the seat-watchdog's forced-release counter) — zero is
    // rendered, never omitted, so consumers can diff reports without
    // key-set churn. The pin is an EXACT key-set equality, never a
    // containment check: a key added or removed here is a contract change.
    let vd = r["verify_delegation"]
        .as_object()
        .expect("verify_delegation segment must always be present");
    let vd_keys: std::collections::BTreeSet<&str> = vd.keys().map(String::as_str).collect();
    assert_eq!(
        vd_keys,
        [
            "nominee_dropped_total",
            "nominee_malformed_total",
            "liveness_degraded_total",
            "registry_size",
            "promotions_total",
            "promote_timeouts_total",
            "drawn_seat_unresolved_total",
            // seat leases force-released by the watchdog (hotfix 8)
            "seat_forced_release_total",
        ]
        .into_iter()
        .collect(),
        "verify_delegation carries exactly these eight keys"
    );
    assert_eq!(
        vd.get("nominee_dropped_total"),
        Some(&json!(0)),
        "fresh node: nominee_dropped_total present at zero"
    );
    assert_eq!(
        vd.get("nominee_malformed_total"),
        Some(&json!(0)),
        "fresh node: nominee_malformed_total present at zero"
    );
    assert_eq!(
        vd.get("liveness_degraded_total"),
        Some(&json!(0)),
        "fresh node: liveness_degraded_total present at zero"
    );
}

// ---------------------------------------------------------------------------
// Realistic mixed sequence
// ---------------------------------------------------------------------------

#[test]
fn mixed_sequence_ends_at_exact_numbers() {
    let mut m = NodeMetrics::new();

    // Peers and connections come up; the mempool fills toward the first block.
    m.set_peer_count(3);
    m.set_live_connections(5);
    m.set_mempool_size(10); // watermark 10

    // Block 1: a normal GPU verify (~37 ms), accepted with two txs.
    m.observe_verify_ms(37); // bucket [32, 64) = index 6
    m.block_accept();
    m.tx_accept();
    m.tx_accept();
    m.set_mempool_size(12); // watermark 12

    // A burst of bad traffic, one reject per typed reason.
    m.block_reject(BlockRejectReason::DecodeFailed); // undecodable gossip bytes
    m.block_reject(BlockRejectReason::HeightMismatch); // h = tip, not tip + 1
    m.block_reject(BlockRejectReason::PrevMismatch); // wrong parent hash
    m.block_reject(BlockRejectReason::SealFailure); // bad seal in a shaped block
    m.tx_reject(TxRejectReason::Duplicate); // tx_id already pooled
    m.tx_reject(TxRejectReason::PoolCap); // pool at cap
    // two hits arrive with foreign-nominee verify_rpc strings; the
    // allowlist gate drops both (the blocks themselves are adjudicated
    // normally — the drop is not a rejection). One more hit
    // carries a shape-broken nominee; the malformed counter moves instead.
    m.verify_nominee_dropped();
    m.verify_nominee_dropped();
    m.verify_nominee_malformed();

    // Block 2: sub-millisecond re-verify, accepted.
    m.observe_verify_ms(0); // bucket 0
    m.block_accept();

    // Block 3: CPU-fallback verify well past the table (2 s), accepted.
    m.observe_verify_ms(2048); // overflow
    m.block_accept();

    // The committed block drains the pool; one peer drops.
    m.set_mempool_size(4); // watermark stays 12
    m.set_peer_count(2);
    m.set_live_connections(4);

    // Typed reads.
    assert_eq!(m.block_accept_total(), 3);
    assert_eq!(m.block_reject_total(), 4);
    assert_eq!(m.block_reject_count(BlockRejectReason::DecodeFailed), 1);
    assert_eq!(m.block_reject_count(BlockRejectReason::HeightMismatch), 1);
    assert_eq!(m.block_reject_count(BlockRejectReason::PrevMismatch), 1);
    assert_eq!(m.block_reject_count(BlockRejectReason::SealFailure), 1);
    assert_eq!(m.block_reject_count(BlockRejectReason::TsRule), 0);
    assert_eq!(m.tx_accept_total(), 2);
    assert_eq!(m.tx_reject_total(), 2);
    assert_eq!(m.tx_reject_count(TxRejectReason::PoolCap), 1);
    assert_eq!(m.verify_nominee_dropped_total(), 2);
    assert_eq!(m.verify_nominee_malformed_total(), 1);
    assert_eq!(m.verify_total(), 3);
    assert_eq!(m.verify_counts()[0], 1);
    assert_eq!(m.verify_counts()[6], 1);
    assert_eq!(m.verify_overflow(), 1);
    assert_eq!(m.peer_count(), 2);
    assert_eq!(m.live_connections(), 4);
    assert_eq!(m.mempool_size(), 4);
    assert_eq!(m.mempool_watermark(), 12);

    // Full report: exact, complete, deep-equal.
    let expected = json!({
        "blocks": {
            "accept_total": 3,
            "reject_total": 4,
            "reject_by_reason": {
                "decode_failed": 1,
                "snapshot_guard": 0,
                "height_mismatch": 1,
                "prev_mismatch": 1,
                "ts_rule": 0,
                "bits_mismatch": 0,
                "state_root_rule": 0,
                "body_root_mismatch": 0,
                "shape_cap": 0,
                "target_miss": 0,
                "seed_binding": 0,
                "fail_closed_surface": 0,
                "duplicate_tx": 0,
                "seal_failure": 1,
                "state_failure": 0,
                "gpu_verify_reject": 0,
                "gpu_transport": 0,
                "chain_advanced": 0,
                "other": 0
            }
        },
        "txs": {
            "accept_total": 2,
            "reject_total": 2,
            "reject_by_reason": {
                "decode_failed": 0,
                "pool_cap": 1,
                "duplicate": 1,
                "state_failure": 0,
                "other": 0
            }
        },
        "vouch_rx": {
            "inactive_total": 0,
            "dropped_total": 0,
            "buffered_total": 0
        },
        "fwd_out": {
            "drops_total": 0
        },
        "hitrl": {
            "accepted_total": 0,
            "rejected_total": 0,
            "transport_errors_total": 0,
            "timeouts_total": 0,
            "pool": {
                "in_use": 0,
                "size": 0
            }
        },
        "verify_latency_ms": {
            "bounds_ms": [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024],
            "buckets": [1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0],
            "overflow": 1,
            "total": 3
        },
        "gauges": {
            "peer_count": 2,
            "live_connections": 4,
            "mempool_size": 4,
            "mempool_watermark": 12
        },
        "verify_delegation": {
            "nominee_dropped_total": 2,
            "nominee_malformed_total": 1,
            "liveness_degraded_total": 0,
            "registry_size": 0,
            "promotions_total": 0,
            "promote_timeouts_total": 0,
            "drawn_seat_unresolved_total": 0,
            "seat_forced_release_total": 0
        },
        "verify_receipt": {
            "received_total": 0,
            "missing_total": 0,
            "last_digest": null
        },
        // I-38 chain-actor face: additive segment, always present (zero is
        // the healthy baseline — no refusals, no drops, the writer idle).
        "actor": {
            "queue_full_total": 0,
            "deadline_dropped_total": 0,
            "busy_ratio_pct": 0
        }
    });
    assert_eq!(m.snapshot(), expected, "report must match exactly");
}

// ---------------------------------------------------------------------------
// Verify delegation counter: presence, isolation, saturation
// ---------------------------------------------------------------------------

#[test]
fn verify_delegation_segment_always_present_and_bump_is_isolated() {
    // (1) Fresh node: the top-level segment is present with exactly eight
    // keys at zero — zero is rendered, never omitted (key-set stability for
    // report diffing). The key set grew to seven when
    // drawn_seat_unresolved_total landed and to eight when the seat
    // watchdog's forced-release counter landed (hotfix 8); the pin is an
    // EXACT key-set equality, never a containment check.
    let fresh = NodeMetrics::new().snapshot();
    let vd = fresh["verify_delegation"]
        .as_object()
        .expect("verify_delegation segment must always be present");
    let vd_keys: std::collections::BTreeSet<&str> = vd.keys().map(String::as_str).collect();
    assert_eq!(
        vd_keys,
        [
            "nominee_dropped_total",
            "nominee_malformed_total",
            "liveness_degraded_total",
            "registry_size",
            "promotions_total",
            "promote_timeouts_total",
            "drawn_seat_unresolved_total",
            // seat leases force-released by the watchdog (hotfix 8)
            "seat_forced_release_total",
        ]
        .into_iter()
        .collect(),
        "verify_delegation carries exactly these eight keys"
    );
    assert_eq!(vd.get("nominee_dropped_total"), Some(&json!(0)));
    assert_eq!(vd.get("nominee_malformed_total"), Some(&json!(0)));
    assert_eq!(vd.get("liveness_degraded_total"), Some(&json!(0)));
    assert_eq!(vd.get("registry_size"), Some(&json!(0)));
    assert_eq!(vd.get("promotions_total"), Some(&json!(0)));
    assert_eq!(vd.get("promote_timeouts_total"), Some(&json!(0)));
    assert_eq!(vd.get("drawn_seat_unresolved_total"), Some(&json!(0)));
    assert_eq!(
        vd.get("seat_forced_release_total"),
        Some(&json!(0)),
        "fresh node: seat_forced_release_total present at zero"
    );

    // (2) Each increment moves ONLY its own key: every pre-existing
    // segment is unchanged, the drop counter moves 0 -> 1 while the
    // malformed counter stays put, and vice versa on the next bump.
    let mut m = NodeMetrics::new();
    let before = m.snapshot();
    m.verify_nominee_dropped();
    assert_eq!(m.verify_nominee_dropped_total(), 1);
    let after = m.snapshot();
    assert_eq!(after["blocks"], before["blocks"], "blocks untouched");
    assert_eq!(after["txs"], before["txs"], "txs untouched");
    assert_eq!(
        after["verify_latency_ms"], before["verify_latency_ms"],
        "histogram untouched"
    );
    assert_eq!(after["gauges"], before["gauges"], "gauges untouched");
    assert_eq!(
        after["verify_delegation"]["nominee_dropped_total"],
        json!(1),
        "the drop key moved"
    );
    assert_eq!(
        after["verify_delegation"]["nominee_malformed_total"],
        json!(0),
        "the malformed key must not move with a drop bump"
    );
    m.verify_nominee_malformed();
    let after2 = m.snapshot();
    assert_eq!(
        after2["verify_delegation"]["nominee_malformed_total"],
        json!(1),
        "the malformed key moves on its own bump"
    );
    assert_eq!(
        after2["verify_delegation"]["nominee_dropped_total"],
        json!(1),
        "the drop key must not move with a malformed bump"
    );
    assert_eq!(
        after2["verify_delegation"]["liveness_degraded_total"],
        json!(0),
        "the liveness key must not move with a nomination bump"
    );

    // (2b) The liveness counter owns its key too: bump it, everything else
    // stays put.
    m.verify_liveness_degraded();
    assert_eq!(m.verify_liveness_degraded_total(), 1);
    let after3 = m.snapshot();
    assert_eq!(
        after3["verify_delegation"]["liveness_degraded_total"],
        json!(1),
        "the liveness key moves on its own bump"
    );
    assert_eq!(
        after3["verify_delegation"]["nominee_dropped_total"],
        json!(1),
        "the drop key must not move with a liveness bump"
    );
    assert_eq!(
        after3["verify_delegation"]["nominee_malformed_total"],
        json!(1),
        "the malformed key must not move with a liveness bump"
    );

    // (3) After test_fill_all_counters both increment sites still read
    // u64::MAX — the fill helper covers EVERY increment site, so a bump on
    // a saturated counter stays pinned instead of wrapping or panicking.
    let mut s = NodeMetrics::new();
    s.test_fill_all_counters();
    s.verify_nominee_dropped();
    s.verify_nominee_malformed();
    s.verify_liveness_degraded();
    assert_eq!(
        s.verify_nominee_dropped_total(),
        u64::MAX,
        "saturated bump stays at u64::MAX"
    );
    assert_eq!(
        s.verify_nominee_malformed_total(),
        u64::MAX,
        "saturated malformed bump stays at u64::MAX"
    );
    let saturated = &s.snapshot()["verify_delegation"];
    assert_eq!(saturated["nominee_dropped_total"], json!(u64::MAX));
    assert_eq!(saturated["nominee_malformed_total"], json!(u64::MAX));
    assert_eq!(saturated["liveness_degraded_total"], json!(u64::MAX));
}

// ---------------------------------------------------------------------------
// Follower outbound drop counter: presence, isolation, saturation
// ---------------------------------------------------------------------------

#[test]
fn fwd_out_segment_always_present_and_bump_is_isolated() {
    // (1) Fresh node: the segment is present with exactly one key at zero —
    // zero is rendered, never omitted (key-set stability for report diffing).
    let fresh = NodeMetrics::new().snapshot();
    let fo = fresh["fwd_out"]
        .as_object()
        .expect("fwd_out segment must always be present");
    assert_eq!(fo.len(), 1, "fwd_out carries exactly one key");
    assert_eq!(fo.get("drops_total"), Some(&json!(0)));

    // (2) The bump owns its key: drops_total moves 0 -> 1 while every
    // pre-existing segment stays byte-identical.
    let mut m = NodeMetrics::new();
    let before = m.snapshot();
    m.fwd_out_drop();
    assert_eq!(m.fwd_out_drops_total(), 1);
    let after = m.snapshot();
    assert_eq!(after["blocks"], before["blocks"], "blocks untouched");
    assert_eq!(after["txs"], before["txs"], "txs untouched");
    assert_eq!(
        after["verify_latency_ms"], before["verify_latency_ms"],
        "histogram untouched"
    );
    assert_eq!(after["gauges"], before["gauges"], "gauges untouched");
    assert_eq!(
        after["vouch_rx"], before["vouch_rx"],
        "vouch_rx untouched"
    );
    assert_eq!(
        after["verify_delegation"], before["verify_delegation"],
        "verify_delegation untouched"
    );
    assert_eq!(after["fwd_out"]["drops_total"], json!(1));

    // (3) A saturated counter stays pinned (no wrap, no panic).
    let mut s = NodeMetrics::new();
    s.test_fill_all_counters();
    s.fwd_out_drop();
    assert_eq!(
        s.fwd_out_drops_total(),
        u64::MAX,
        "saturated bump stays at u64::MAX"
    );
    assert_eq!(s.snapshot()["fwd_out"]["drops_total"], json!(u64::MAX));
}

// ---------------------------------------------------------------------------
// Boundary reinforcement
// ---------------------------------------------------------------------------

#[test]
fn histogram_first_and_last_bucket_edges_exact() {
    let last = VERIFY_BOUNDS_MS[VERIFY_BOUNDS_MS.len() - 1]; // 1024
    // First edge: bucket 0 is [0, bounds[0]) and the left-closed rule puts a
    // value exactly AT bounds[0] into bucket 1, never bucket 0.
    assert_eq!(VerifyHistogram::bucket_of(0), 0);
    assert_eq!(
        VerifyHistogram::bucket_of(VERIFY_BOUNDS_MS[0]),
        1,
        "exactly {} ms must open bucket 1 (left-closed buckets)",
        VERIFY_BOUNDS_MS[0]
    );
    // Last edge: bounds[last] - 1 closes the last finite bucket; everything
    // at or above bounds[last] overflows.
    assert_eq!(
        VerifyHistogram::bucket_of(last - 1),
        VERIFY_BOUNDS_MS.len() - 1
    );
    assert_eq!(VerifyHistogram::bucket_of(last), VERIFY_OVERFLOW_BUCKET);
    assert_eq!(VerifyHistogram::bucket_of(u64::MAX), VERIFY_OVERFLOW_BUCKET);

    // The same edges through observe() on a standalone histogram: exactly one
    // count in bucket 0, one in bucket 1, one in the last finite bucket, and
    // two overflows (overflow is counted, never lost, never an error).
    let mut h = VerifyHistogram::new();
    h.observe(0);
    h.observe(VERIFY_BOUNDS_MS[0]);
    h.observe(last - 1);
    h.observe(last);
    h.observe(u64::MAX);
    let counts = h.counts();
    assert_eq!(counts[0], 1, "0 ms alone occupies bucket 0");
    assert_eq!(counts[1], 1, "exactly bounds[0] ms lands in bucket 1");
    #[allow(clippy::needless_range_loop)] // keep: an out-of-bounds panic IS the length bound being proven
    for i in 2..VERIFY_BOUNDS_MS.len() - 1 {
        assert_eq!(counts[i], 0, "untouched finite bucket {i}");
    }
    assert_eq!(
        counts[VERIFY_BOUNDS_MS.len() - 1],
        1,
        "bounds[last]-1 ms occupies the last finite bucket"
    );
    assert_eq!(h.overflow(), 2);
    assert_eq!(h.total(), 5);
}

#[test]
fn reject_by_reason_lockstep_every_variant_touched() {
    let mut m = NodeMetrics::new();

    // Touch EVERY variant of both reject enums with a count equal to its
    // array position + 1, so a counter array shifted against the enum
    // (index off by one) fails the reads below.
    for (i, reason) in BlockRejectReason::ALL.iter().enumerate() {
        for _ in 0..(i + 1) {
            m.block_reject(*reason);
        }
    }
    for (i, reason) in TxRejectReason::ALL.iter().enumerate() {
        for _ in 0..(i + 1) {
            m.tx_reject(*reason);
        }
    }

    // Typed per-reason reads match position + 1 exactly.
    for (i, reason) in BlockRejectReason::ALL.iter().enumerate() {
        assert_eq!(
            m.block_reject_count(*reason),
            (i + 1) as u64,
            "block reason {} must carry exactly {}",
            reason.key(),
            i + 1
        );
    }
    for (i, reason) in TxRejectReason::ALL.iter().enumerate() {
        assert_eq!(m.tx_reject_count(*reason), (i + 1) as u64);
    }

    // Totals are the exact arithmetic sums in the unsaturated range.
    let block_sum: u64 = (1..=BlockRejectReason::COUNT as u64).sum();
    let tx_sum: u64 = (1..=TxRejectReason::COUNT as u64).sum();
    assert_eq!(m.block_reject_total(), block_sum);
    assert_eq!(m.tx_reject_total(), tx_sum);

    // The snapshot carries every touched key with its exact value and the
    // matching totals — no dropped, renamed or shifted reasons.
    let r = m.snapshot();
    assert_eq!(r["blocks"]["reject_total"], json!(block_sum));
    assert_eq!(r["txs"]["reject_total"], json!(tx_sum));
    let by = r["blocks"]["reject_by_reason"].as_object().expect("object");
    assert_eq!(by.len(), BlockRejectReason::COUNT);
    for (i, reason) in BlockRejectReason::ALL.iter().enumerate() {
        assert_eq!(
            by.get(reason.key()),
            Some(&json!((i + 1) as u64)),
            "block key {} must map to its own counter",
            reason.key()
        );
    }
    let by = r["txs"]["reject_by_reason"].as_object().expect("object");
    assert_eq!(by.len(), TxRejectReason::COUNT);
    for (i, reason) in TxRejectReason::ALL.iter().enumerate() {
        assert_eq!(by.get(reason.key()), Some(&json!((i + 1) as u64)));
    }
}

#[test]
fn watermark_survives_full_gauge_resets() {
    let mut m = NodeMetrics::new();
    // Peak load: pool at 500 with full peer/connection gauges alongside.
    m.set_mempool_size(500);
    m.set_peer_count(32);
    m.set_live_connections(64);
    assert_eq!(m.mempool_watermark(), 500);

    // Everything drains to zero — gauges reset wholesale.
    m.set_peer_count(0);
    m.set_live_connections(0);
    m.set_mempool_size(0);
    assert_eq!(m.peer_count(), 0);
    assert_eq!(m.live_connections(), 0);
    assert_eq!(m.mempool_size(), 0);
    assert_eq!(
        m.mempool_watermark(),
        500,
        "a full gauge reset must not erase the observed peak"
    );

    // The reset survives into the rendered report: size 0, watermark 500.
    let r = m.snapshot();
    assert_eq!(r["gauges"]["mempool_size"], json!(0));
    assert_eq!(r["gauges"]["mempool_watermark"], json!(500));

    // The watermark only moves upward: a post-reset peak of 501 raises it,
    // and draining again keeps the new peak.
    m.set_mempool_size(501);
    assert_eq!(m.mempool_watermark(), 501);
    m.set_mempool_size(0);
    assert_eq!(m.mempool_watermark(), 501);

    // Gauge writes never bleed into the mempool pair, even at the u64::MAX
    // edge of the other gauges.
    m.set_peer_count(u64::MAX);
    m.set_live_connections(u64::MAX);
    assert_eq!(m.mempool_size(), 0);
    assert_eq!(m.mempool_watermark(), 501);
}

#[test]
fn saturated_totals_match_saturating_fold_not_wrapped_sum() {
    let mut m = NodeMetrics::new();
    m.test_fill_all_counters();

    // Further increments at every reject site stay pinned at u64::MAX.
    for reason in BlockRejectReason::ALL {
        m.block_reject(reason);
    }
    for reason in TxRejectReason::ALL {
        m.tx_reject(reason);
    }
    for reason in BlockRejectReason::ALL {
        assert_eq!(m.block_reject_count(reason), u64::MAX);
    }
    for reason in TxRejectReason::ALL {
        assert_eq!(m.tx_reject_count(reason), u64::MAX);
    }

    // DOCUMENTED BEHAVIOR: `reject_total` is the SATURATING fold over the
    // per-reason counters, so at saturation it reads u64::MAX — the same
    // value as each individual counter. The true arithmetic total (19x and
    // 5x u64::MAX) is not representable in u64; a WRAPPING fold would
    // silently report u64::MAX - 18 and u64::MAX - 4, i.e. numbers that look
    // like a healthy almost-complete count. The module must never do that,
    // and this test pins the saturating choice.
    assert_eq!(m.block_reject_total(), u64::MAX);
    assert_eq!(m.tx_reject_total(), u64::MAX);
    assert_ne!(
        m.block_reject_total(),
        19u64.wrapping_mul(u64::MAX),
        "a wrapping fold would report u64::MAX - 18"
    );
    assert_ne!(
        m.tx_reject_total(),
        5u64.wrapping_mul(u64::MAX),
        "a wrapping fold would report u64::MAX - 4"
    );

    // The recomputation from the public per-reason reads agrees with the
    // totals under the same saturating fold semantics.
    let fold: u64 = BlockRejectReason::ALL
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(m.block_reject_count(*r)));
    assert_eq!(m.block_reject_total(), fold);
    let fold: u64 = TxRejectReason::ALL
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(m.tx_reject_count(*r)));
    assert_eq!(m.tx_reject_total(), fold);

    // The report carries the saturated totals unchanged.
    let r = m.snapshot();
    assert_eq!(r["blocks"]["reject_total"], json!(u64::MAX));
    assert_eq!(r["txs"]["reject_total"], json!(u64::MAX));
}
