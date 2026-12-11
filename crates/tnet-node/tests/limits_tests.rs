// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.

//! Limits unit tests: pure, deterministic, injected time, no sleeps, no
//! sockets, no locks. `tnet-node` has no lib target, so the module comes in
//! by path; neither bin is compiled here.

#[path = "../src/limits.rs"]
mod limits;

use limits::{
    clock_verdict, conn_admit, size_admit, ConnectionLimits, DenyReason, RateLimiter, Skew,
    DEFAULT_MAX_CONNECTIONS_PER_ADDR, DEFAULT_MAX_SKEW_SECS, DEFAULT_MAX_TOTAL_CONNECTIONS,
    GOSSIP_FRAME_MAX_BYTES, RPC_LINE_MAX_BYTES, SNAPSHOT_CHUNK_COUNT_MAX, SNAPSHOT_CHUNK_MAX_BYTES,
    SNAPSHOT_PARTS_QUOTA_BYTES, SNAPSHOT_PARTS_TTL_SECS, TX_MAX_BYTES,
};

// ---------------------------------------------------------------------------
// 1. conn_admit — at-cap pass / over-cap deny, per-addr vs total
// ---------------------------------------------------------------------------

#[test]
fn conn_admit_passes_below_and_rejects_at_total_cap() {
    let lim = ConnectionLimits::new(16, 4);
    // below cap passes
    assert_eq!(conn_admit(15, 0, &lim), Ok(()));
    // at cap denies
    assert_eq!(conn_admit(16, 0, &lim), Err(DenyReason::Total));
    // over cap denies too
    assert_eq!(conn_admit(17, 0, &lim), Err(DenyReason::Total));
}

#[test]
fn conn_admit_passes_below_and_rejects_at_per_addr_cap() {
    let lim = ConnectionLimits::new(16, 4);
    // total has headroom, per-addr below cap passes
    assert_eq!(conn_admit(10, 3, &lim), Ok(()));
    // total headroom but per-addr at cap denies with the PER-ADDR reason
    assert_eq!(conn_admit(10, 4, &lim), Err(DenyReason::PerAddr));
    assert_eq!(conn_admit(10, 9, &lim), Err(DenyReason::PerAddr));
}

#[test]
fn conn_admit_total_gate_wins_when_both_saturated() {
    let lim = ConnectionLimits::new(16, 4);
    // documented order: total first (same order as the shipped single gate)
    assert_eq!(conn_admit(16, 4, &lim), Err(DenyReason::Total));
}

#[test]
fn conn_admit_zero_caps_deny_everything() {
    let lim = ConnectionLimits::new(0, 4);
    assert_eq!(conn_admit(0, 0, &lim), Err(DenyReason::Total));
    let lim = ConnectionLimits::new(16, 0);
    assert_eq!(conn_admit(0, 0, &lim), Err(DenyReason::PerAddr));
}

#[test]
#[allow(clippy::assertions_on_constants)] // keep: the docs pin these constants; asserting them is the point (the lint fires inside macro expansion)
fn conn_admit_default_constants_match_the_shipped_total() {
    // the total default must stay 16: that is the live MAX_CONNECTIONS
    // (genesis.rs:67) — a drift here would silently change the shipped face
    assert_eq!(DEFAULT_MAX_TOTAL_CONNECTIONS, 16);
    // per-addr is a proposal; the test only pins that it is strictly inside
    // the total so both gates are reachable
     
     // keep: the docs pin this constant; asserting it is the point
    assert!(DEFAULT_MAX_CONNECTIONS_PER_ADDR > 0);
     
     // keep: the docs pin this constant; asserting it is the point
    assert!(DEFAULT_MAX_CONNECTIONS_PER_ADDR < DEFAULT_MAX_TOTAL_CONNECTIONS);
}

#[test]
fn fact_constants_pin_the_shipped_faces() {
    // gossip frame cap = tnet-core MAX_FRAME (wire_bin.rs:385)
    assert_eq!(GOSSIP_FRAME_MAX_BYTES, 16 * 1024 * 1024);
    // single-tx cap = tnet-core TX_MAX_BYTES (v03.rs:86)
    assert_eq!(TX_MAX_BYTES, 32 * 1024);
    // skew tolerance is a proposal (60s nominal pace, tnet-core v03.rs:1296);
    // changing the wired value is the main session's call
    assert_eq!(DEFAULT_MAX_SKEW_SECS, 5);
}

// ---------------------------------------------------------------------------
// 2. size_admit — strict-greater boundary, byte-identical to genesis.rs:2116
// ---------------------------------------------------------------------------

#[test]
fn size_admit_boundary_is_strict_greater() {
    // len == max passes (the live check is `line.len() > 1_048_576`)
    assert_eq!(size_admit(RPC_LINE_MAX_BYTES, RPC_LINE_MAX_BYTES), Ok(()));
    // len + 1 denies
    assert_eq!(
        size_admit(RPC_LINE_MAX_BYTES + 1, RPC_LINE_MAX_BYTES),
        Err(DenyReason::Size)
    );
    // zero-byte payload under a zero cap passes
    assert_eq!(size_admit(0, 0), Ok(()));
    // any payload over a zero cap denies
    assert_eq!(size_admit(1, 0), Err(DenyReason::Size));
}

#[test]
fn size_admit_matches_the_shipped_rpc_and_gossip_caps() {
    // FACT pins: the rpc line cap is 1 MiB and the gossip frame cap is 16 MiB
    assert_eq!(RPC_LINE_MAX_BYTES, 1_048_576);
    // a 1 MiB rpc line passes its own cap; a 16 MiB frame passes MAX_FRAME
    assert_eq!(size_admit(1_048_576, RPC_LINE_MAX_BYTES), Ok(()));
    assert_eq!(size_admit(16 * 1024 * 1024, 16 * 1024 * 1024), Ok(()));
    assert_eq!(size_admit(16 * 1024 * 1024 + 1, 16 * 1024 * 1024), Err(DenyReason::Size));
}

// ---------------------------------------------------------------------------
// 3. RateLimiter — sliding window, eviction, cross-key independence
// ---------------------------------------------------------------------------

#[test]
fn rate_limiter_fills_then_denies_inside_the_window() {
    let mut rl = RateLimiter::new(3, 5);
    assert_eq!(rl.max_events(), 3);
    assert_eq!(rl.window_secs(), 5);
    // window fills at t=10
    assert!(rl.admit(10, b"a"));
    assert!(rl.admit(10, b"a"));
    assert!(rl.admit(10, b"a"));
    // at cap denies
    assert!(!rl.admit(10, b"a"));
    // still denied one second before the window slides out (10+5=15)
    assert!(!rl.admit(14, b"a"));
}

#[test]
fn rate_limiter_evicts_oldest_when_window_slides_out() {
    // literal t / t+1 case: window of 1s slides at t+1
    let mut rl = RateLimiter::new(2, 1);
    assert!(rl.admit(5, b"k"));
    assert!(rl.admit(5, b"k"));
    assert!(!rl.admit(5, b"k"));
    // now = ts + window: the stamped events have aged out exactly
    assert!(rl.admit(6, b"k"));
    assert!(rl.admit(6, b"k"));
    assert!(!rl.admit(6, b"k"));

    // partial (sliding, not tumbling) eviction: window 5, cap 3,
    // events stamped 10, 11, 12
    let mut rl = RateLimiter::new(3, 5);
    assert!(rl.admit(10, b"s"));
    assert!(rl.admit(11, b"s"));
    assert!(rl.admit(12, b"s"));
    assert!(!rl.admit(13, b"s"));
    // t=16: 10 and 11 slid out (10+5<=16, 11+5<=16), 12 stays (12+5=17>16)
    assert!(rl.admit(16, b"s"));
    assert!(rl.admit(16, b"s"));
    assert!(!rl.admit(16, b"s"));
}

#[test]
fn rate_limiter_keys_are_independent() {
    let mut rl = RateLimiter::new(1, 10);
    assert!(rl.admit(0, b"1.2.3.4:9000"));
    assert!(rl.admit(0, b"5.6.7.8:9000"));
    assert!(rl.admit(0, b"5.6.7.8:9001"));
    // each of the three keys is now individually capped
    assert!(!rl.admit(0, b"1.2.3.4:9000"));
    assert!(!rl.admit(0, b"5.6.7.8:9000"));
    assert!(!rl.admit(0, b"5.6.7.8:9001"));
    // and an untouched key admits freely
    assert!(rl.admit(0, b"9.9.9.9:1"));
    assert_eq!(rl.tracked_keys(), 4);
}

#[test]
fn rate_limiter_denied_events_are_not_recorded() {
    let mut rl = RateLimiter::new(2, 10);
    assert!(rl.admit(0, b"k"));
    assert!(rl.admit(0, b"k"));
    // nine denials inside the window must not extend the lockout
    for t in 1..=9 {
        assert!(!rl.admit(t, b"k"));
    }
    // t=10: both stamped events (ts=0) slid out (0+10<=10) — a fresh admit
    // passes even though denials kept arriving. Had the denials been
    // recorded, the window at t=10 would still hold nine of them and deny.
    assert!(rl.admit(10, b"k"));
}

#[test]
fn rate_limiter_drops_drained_keys_and_zero_cap_denies_all() {
    let mut rl = RateLimiter::new(1, 2);
    assert!(rl.admit(0, b"x"));
    assert_eq!(rl.tracked_keys(), 1);
    // fresh key untouched until its own admit — state stays
    assert!(rl.admit(0, b"y"));
    assert_eq!(rl.tracked_keys(), 2);
    // t=2: x slid out (0+2<=2) and its entry is dropped entirely
    assert!(rl.admit(2, b"x"));
    assert_eq!(rl.tracked_keys(), 2);

    // zero cap denies everything, records nothing
    let mut rl = RateLimiter::new(0, 5);
    assert!(!rl.admit(0, b"k"));
    assert!(!rl.admit(9, b"k"));
    assert_eq!(rl.tracked_keys(), 0);
}

// ---------------------------------------------------------------------------
// 4. clock_verdict — ±skew boundaries: exactly at threshold passes, +1 denies
// ---------------------------------------------------------------------------

#[test]
fn clock_verdict_exactly_at_threshold_passes() {
    assert_eq!(clock_verdict(1_000, 1_005, 5), Skew::Within);
    assert_eq!(clock_verdict(1_000, 995, 5), Skew::Within);
    // equal clocks always within
    assert_eq!(clock_verdict(1_000, 1_000, 5), Skew::Within);
    assert_eq!(clock_verdict(1_000, 1_000, 0), Skew::Within);
}

#[test]
fn clock_verdict_one_second_past_the_threshold_rejects() {
    assert_eq!(clock_verdict(1_000, 1_006, 5), Skew::Ahead);
    assert_eq!(clock_verdict(1_000, 994, 5), Skew::Behind);
}

#[test]
fn clock_verdict_zero_tolerance_accepts_only_equal_clocks() {
    assert_eq!(clock_verdict(50_000, 50_000, 0), Skew::Within);
    assert_eq!(clock_verdict(50_000, 50_001, 0), Skew::Ahead);
    assert_eq!(clock_verdict(50_000, 49_999, 0), Skew::Behind);
}

#[test]
fn clock_verdict_helpers_and_display() {
    assert!(clock_verdict(10, 10, 2).accepted());
    assert!(!clock_verdict(10, 13, 2).accepted());
    assert!(!clock_verdict(10, 7, 2).accepted());
    assert_eq!(Skew::Within.to_string(), "within skew");
    assert_eq!(Skew::Ahead.to_string(), "peer clock ahead");
    assert_eq!(Skew::Behind.to_string(), "peer clock behind");
    // Display distinguishes the three deny reasons (log-line contract)
    assert_eq!(DenyReason::Total.to_string(), "connection refused: total cap");
    assert_eq!(
        DenyReason::PerAddr.to_string(),
        "connection refused: per-address cap"
    );
    assert_eq!(DenyReason::Size.to_string(), "payload rejected: over size cap");
}

// ---------------------------------------------------------------------------
// 5. snapshot chunking constants (batch 34a) — design-rationale self-checks
// ---------------------------------------------------------------------------

#[test]
fn snapshot_chunk_hex_rides_inside_the_rpc_line_cap() {
    // A chunk request line = JSON wrapper + hex(chunk) = 2x binary + keys
    // (one 64-char chunk_root hex among them). 4 KiB headroom is generous;
    // if this goes red the chunk size no longer rides the batch-13 line cap
    // and the red line is being widened — stop and re-adjudicate.
    let hex_chunk = SNAPSHOT_CHUNK_MAX_BYTES * 2;
    assert!(
        hex_chunk + 4096 <= RPC_LINE_MAX_BYTES,
        "chunk {}B hex {}B + 4096 wrapper must fit the {}B line cap",
        SNAPSHOT_CHUNK_MAX_BYTES,
        hex_chunk,
        RPC_LINE_MAX_BYTES
    );
}

#[test]
fn snapshot_chunked_face_carries_the_single_shot_face() {
    // Any envelope the single-shot apply face can install (up to 512 KiB
    // binary = the 1 MiB hex input cap / 2, tnet-core tx.rs HEX_MAX_INPUT)
    // must fit the declared chunk face: ceil(512 KiB / chunk size) chunks,
    // inside the count cap. Chunking is additive transport — it never makes
    // a servable state untransferable. (A "one chunk >= the single-shot
    // face" pin would be WRONG here: chunking exists precisely to split
    // what one line cannot carry — T0 first draft, corrected per ruling.)
    let single_shot_max: usize = 512 * 1024;
    let chunks = single_shot_max.div_ceil(SNAPSHOT_CHUNK_MAX_BYTES);
    assert!(
        chunks <= SNAPSHOT_CHUNK_COUNT_MAX,
        "a 512 KiB single-shot envelope needs {chunks} chunks; count cap is {}",
        SNAPSHOT_CHUNK_COUNT_MAX
    );
    assert_eq!(chunks, 2, "512 KiB / 256 KiB = 2 chunks at the ratified value");
}

#[test]
fn snapshot_chunk_capacity_covers_the_projected_envelope() {
    // Batch 14C measured the 10^5-leaf envelope at 7.05 MiB and linearly
    // extrapolates the 10^6-leaf envelope to ~64 MiB (INFERRED, batch 33d
    // §1.4 — not a chain-achieved number). The declared chunk face must
    // carry that projection with margin.
    let capacity = SNAPSHOT_CHUNK_COUNT_MAX as u64 * SNAPSHOT_CHUNK_MAX_BYTES as u64;
    assert!(
        capacity >= 64 * 1024 * 1024,
        "chunk face capacity {capacity}B must cover the ~64MiB 10^6-leaf projection"
    );
}

#[test]
#[allow(clippy::assertions_on_constants)] // keep: the docs pin these constants; asserting them is the point (the lint fires inside macro expansion)
fn snapshot_parts_quota_holds_one_projected_envelope() {
    // Staging quota = one in-flight projected envelope (~64 MiB, inferred
    // projection as above) plus margin; below that an honest 10^6-leaf
    // transfer could not stage at all. USER-APPROVED value: 128 MiB.
     
     // keep: the docs pin this constant; asserting it is the point
    assert!(SNAPSHOT_PARTS_QUOTA_BYTES >= 64 * 1024 * 1024);
    assert_eq!(SNAPSHOT_PARTS_QUOTA_BYTES, 128 * 1024 * 1024);
    // TTL must outlast any honest slow transfer (an hour is the floor;
    // approved value is 24h).
     
     // keep: the docs pin this constant; asserting it is the point
    assert!(SNAPSHOT_PARTS_TTL_SECS >= 3_600);
    assert_eq!(SNAPSHOT_PARTS_TTL_SECS, 86_400);
}
