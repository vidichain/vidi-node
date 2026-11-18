// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! E5 node metrics tests (module-first).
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
        }
    });
    assert_eq!(m.snapshot(), expected, "report must match exactly");
}
