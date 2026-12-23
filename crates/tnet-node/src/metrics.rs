// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Node metrics.
//!
//! Plain integer bookkeeping a node can hold behind its existing
//! `Arc<Mutex<...>>` pattern: counters for block/tx accept and reject (rejects
//! broken out BY REASON through typed enums), a fixed-bucket latency histogram
//! for block verification, gauges for peers / live connections / mempool with
//! a mempool high-water mark, and one snapshot function that renders the whole
//! state as a `serde_json::Value` for a future RPC verb.
//!
//! SATURATION POLICY (explicit, load-bearing): every counter increments via
//! `saturating_add(1)`. At `u64::MAX` it stays at `u64::MAX`. It never panics
//! (a plain `+= 1` aborts the node's thread under debug overflow checks) and
//! never wraps (a wrap would silently report absurd numbers). Metrics must
//! never be able to kill or corrupt the node; losing the distinction between
//! 2^64 events and 2^64 + 1 events is the harmless failure mode.
//!
//! VERIFY LATENCY BUCKETS (fixed, documented): `VERIFY_BOUNDS_MS` =
//! [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024] milliseconds — powers of
//! two doubling from 1 ms through 1 s. Bucket 0 covers [0, 1) ms (sub-
//! millisecond verifies land there once the caller truncates to whole ms);
//! bucket i >= 1 covers [BOUNDS[i-1], BOUNDS[i]); the overflow bucket covers
//! >= 1024 ms. Rationale: verification on this chain is an int8 LLM forward
//! > recompute, normally tens to hundreds of ms on a discrete GPU; the doubling
//! > layout gives one-bucket resolution across that whole scale with a small,
//! > frozen table, so snapshots stay comparable across releases. Overflow is
//! > NOT an error — a verify slower than ~1 s (e.g. a CPU fallback) is counted
//! > in the overflow bucket, never lost. The bounds are a one-line constant if
//! > real traffic ever demands a reshape.
//!
//! REJECT VOCABULARY: variant names mirror the node's acceptance path in
//! order of checking (`accept_phase1` + `state_transition` +
//! `gpu_recompute` + commit continuity re-check, and the tx pool /
//! template faces). `Other`
//! exists on both enums so the wiring can count an unforeseen reason instead
//! of dropping it — every rejection should land in SOME bucket.
//!
//! PURITY CONTRACT: no I/O, no locks, no wall-clock reads anywhere in this
//! module. Every observation value is passed in by the caller (latency in
//! whole ms, gauge readings, counts). `snapshot()` is a pure read, so it can
//! run under the caller's lock or on a clone.
//!
//! Compile surface note: tnet-node has no lib target (`autobins = false`), so
//! this module is exercised via
//! `#[path = "../src/metrics.rs"] mod metrics;` in `tests/metrics_tests.rs`
//! and compiles identically under a future `mod metrics;` in the node binary.
//! Only extern-crate absolute paths (`serde_json`) and std are used — never
//! `crate::` — so both compile surfaces see the same item graph.

#![allow(dead_code)]

use serde_json::{json, Map, Value};

// ---------------------------------------------------------------------------
// Verify latency histogram
// ---------------------------------------------------------------------------

/// Bucket upper bounds in whole milliseconds, ascending; the last finite
/// bucket's upper edge is followed by the overflow bucket. See the module
/// docs for the rationale.
pub const VERIFY_BOUNDS_MS: [u64; 11] = [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024];

/// Total bucket count: one finite bucket per bound range plus one overflow
/// bucket (`VERIFY_BOUNDS_MS.len() + 1`).
pub const VERIFY_BUCKETS: usize = VERIFY_BOUNDS_MS.len() + 1;

/// Index of the overflow bucket (everything at or above the last bound).
pub const VERIFY_OVERFLOW_BUCKET: usize = VERIFY_BUCKETS - 1;

/// Fixed-bucket latency histogram for block verification. Counts saturate
/// like every other counter here. No clock reads: `observe` takes whole
/// milliseconds from the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyHistogram {
    counts: [u64; VERIFY_BUCKETS],
}

impl Default for VerifyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl VerifyHistogram {
    pub fn new() -> Self {
        VerifyHistogram {
            counts: [0u64; VERIFY_BUCKETS],
        }
    }

    /// Bucket index for an observation of `ms` whole milliseconds: the first
    /// bound that is strictly greater than `ms` (left-closed buckets — a
    /// value exactly AT a bound belongs to the NEXT bucket). Values at or
    /// beyond the last bound land in the overflow bucket.
    pub fn bucket_of(ms: u64) -> usize {
        let mut i = 0;
        while i < VERIFY_BOUNDS_MS.len() && ms >= VERIFY_BOUNDS_MS[i] {
            i += 1;
        }
        i
    }

    /// Record one observation. Saturating: a full bucket stays full.
    pub fn observe(&mut self, ms: u64) {
        let b = Self::bucket_of(ms);
        self.counts[b] = self.counts[b].saturating_add(1);
    }

    /// All bucket counts, finite buckets first, overflow last.
    pub fn counts(&self) -> &[u64; VERIFY_BUCKETS] {
        &self.counts
    }

    /// Count in the overflow bucket.
    pub fn overflow(&self) -> u64 {
        self.counts[VERIFY_OVERFLOW_BUCKET]
    }

    /// Total observations recorded (sum of all buckets, saturating fold).
    pub fn total(&self) -> u64 {
        let mut t = 0u64;
        for c in &self.counts {
            t = t.saturating_add(*c);
        }
        t
    }
}

// ---------------------------------------------------------------------------
// Typed reject reasons
// ---------------------------------------------------------------------------

/// Why a block was rejected. Variant order mirrors the node's checking order
/// (cheap continuity layers first, expensive GPU recompute last, commit-time
/// race re-check after that). Renumbering discipline: insert new reasons just
/// before `Other` and give them the next free discriminant — `ALL`, `COUNT`
/// and the report key set must stay in lockstep (tests pin this).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BlockRejectReason {
    /// The wire bytes did not decode into a block.
    DecodeFailed = 0,
    /// Snapshot fast-sync state is installed; block acceptance is disabled
    /// until header-relay block catch-up lands (the node refuses loudly
    /// rather than building on a prefix it does not hold).
    SnapshotGuard = 1,
    /// Height is not tip + 1.
    HeightMismatch = 2,
    /// `prev` is not the current tip hash.
    PrevMismatch = 3,
    /// Timestamp rule violation (regression or excessive future skew).
    TsRule = 4,
    /// Bits deviate from the retarget schedule.
    BitsMismatch = 5,
    /// state_root flag rule violation (Some iff checkpoint height).
    StateRootRule = 6,
    /// A recomputed body root (tx / seals / vouches) disagrees with the header.
    BodyRootMismatch = 7,
    /// Count or shape violation: over MAX_TXS, body/header count mismatch,
    /// empty body with a non-zero tx_root.
    ShapeCap = 8,
    /// `pow_digest` misses the header's bits target (cheap layer).
    TargetMiss = 9,
    /// `unit.seed` does not recompute from the header envelope.
    SeedBinding = 10,
    /// Fee or vouch surfaces non-zero while fork constants say inactive
    /// (fail-closed).
    FailClosedSurface = 11,
    /// Duplicate tx_id inside one block.
    DuplicateTx = 12,
    /// A seal failed validation (not a double-seal: offenders ride along).
    SealFailure = 13,
    /// The state transition failed (tx signatures, advance, state_root value).
    StateFailure = 14,
    /// GPU recompute finished but diverged (toks / logits_digest / verify err).
    GpuVerifyReject = 15,
    /// GPU verify delegation failed on every endpoint (transport).
    GpuTransport = 16,
    /// The chain advanced during verification; the commit-time continuity
    /// re-check lost the race.
    ChainAdvanced = 17,
    /// The acceptance gate could not take a resource inside its budget —
    /// the bounded chain-lock wait at the acceptance entry (hotfix 8).
    /// Not a judgment about the block: the miner is answered busy and may
    /// resubmit.
    Busy = 18,
    /// Reserved for reasons this version does not type; the wiring counts
    /// them here rather than dropping them.
    Other = 19,
}

impl BlockRejectReason {
    /// Every reason, ordered by discriminant (the report's key order).
    pub const ALL: [BlockRejectReason; Self::COUNT] = [
        BlockRejectReason::DecodeFailed,
        BlockRejectReason::SnapshotGuard,
        BlockRejectReason::HeightMismatch,
        BlockRejectReason::PrevMismatch,
        BlockRejectReason::TsRule,
        BlockRejectReason::BitsMismatch,
        BlockRejectReason::StateRootRule,
        BlockRejectReason::BodyRootMismatch,
        BlockRejectReason::ShapeCap,
        BlockRejectReason::TargetMiss,
        BlockRejectReason::SeedBinding,
        BlockRejectReason::FailClosedSurface,
        BlockRejectReason::DuplicateTx,
        BlockRejectReason::SealFailure,
        BlockRejectReason::StateFailure,
        BlockRejectReason::GpuVerifyReject,
        BlockRejectReason::GpuTransport,
        BlockRejectReason::ChainAdvanced,
        BlockRejectReason::Busy,
        BlockRejectReason::Other,
    ];

    /// Number of distinct reasons.
    pub const COUNT: usize = 20;

    /// Stable array index backing the per-reason counter.
    pub fn index(self) -> usize {
        self as usize
    }

    /// Stable snake_case report key.
    pub fn key(self) -> &'static str {
        match self {
            BlockRejectReason::DecodeFailed => "decode_failed",
            BlockRejectReason::SnapshotGuard => "snapshot_guard",
            BlockRejectReason::HeightMismatch => "height_mismatch",
            BlockRejectReason::PrevMismatch => "prev_mismatch",
            BlockRejectReason::TsRule => "ts_rule",
            BlockRejectReason::BitsMismatch => "bits_mismatch",
            BlockRejectReason::StateRootRule => "state_root_rule",
            BlockRejectReason::BodyRootMismatch => "body_root_mismatch",
            BlockRejectReason::ShapeCap => "shape_cap",
            BlockRejectReason::TargetMiss => "target_miss",
            BlockRejectReason::SeedBinding => "seed_binding",
            BlockRejectReason::FailClosedSurface => "fail_closed_surface",
            BlockRejectReason::DuplicateTx => "duplicate_tx",
            BlockRejectReason::SealFailure => "seal_failure",
            BlockRejectReason::StateFailure => "state_failure",
            BlockRejectReason::GpuVerifyReject => "gpu_verify_reject",
            BlockRejectReason::GpuTransport => "gpu_transport",
            BlockRejectReason::ChainAdvanced => "chain_advanced",
            BlockRejectReason::Busy => "busy",
            BlockRejectReason::Other => "other",
        }
    }
}

/// Why a transaction was rejected (pool admission and template faces).
/// Same renumbering discipline as `BlockRejectReason`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TxRejectReason {
    /// The wire bytes did not decode into a transaction.
    DecodeFailed = 0,
    /// The mempool/pool is at its cap; the tx is refused.
    PoolCap = 1,
    /// The tx_id is already in the pool.
    Duplicate = 2,
    /// The acceptance transition rejected the tx (e.g. template eviction).
    StateFailure = 3,
    /// Reserved for reasons this version does not type.
    Other = 4,
}

impl TxRejectReason {
    /// Every reason, ordered by discriminant (the report's key order).
    pub const ALL: [TxRejectReason; Self::COUNT] = [
        TxRejectReason::DecodeFailed,
        TxRejectReason::PoolCap,
        TxRejectReason::Duplicate,
        TxRejectReason::StateFailure,
        TxRejectReason::Other,
    ];

    /// Number of distinct reasons.
    pub const COUNT: usize = 5;

    /// Stable array index backing the per-reason counter.
    pub fn index(self) -> usize {
        self as usize
    }

    /// Stable snake_case report key.
    pub fn key(self) -> &'static str {
        match self {
            TxRejectReason::DecodeFailed => "decode_failed",
            TxRejectReason::PoolCap => "pool_cap",
            TxRejectReason::Duplicate => "duplicate",
            TxRejectReason::StateFailure => "state_failure",
            TxRejectReason::Other => "other",
        }
    }
}

// ---------------------------------------------------------------------------
// Node metrics
// ---------------------------------------------------------------------------

/// All node counters, gauges and the verify histogram. Plain integers, no
/// locks or clocks inside — the node holds this behind its existing
/// `Arc<Mutex<...>>` pattern and the caller passes every value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeMetrics {
    block_accept_total: u64,
    block_rejects: [u64; BlockRejectReason::COUNT],
    tx_accept_total: u64,
    tx_rejects: [u64; TxRejectReason::COUNT],
    /// Hit-carried verify nominees dropped by the self-nomination
    /// allowlist gate (status-readable, no stderr grep).
    verify_nominee_dropped_total: u64,
    /// Hit-carried verify nominees refused by the SHAPE
    /// check (malformed host:port) — kept distinct from allowlist drops so
    /// ops can tell broken shapes from foreign-endpoint nominations.
    verify_nominee_malformed_total: u64,
    /// Inbound MSG_VOUCH frames dropped because the carrying
    /// height (tip+1) is not activated — dropped BEFORE any parse.
    vouch_rx_inactive_total: u64,
    /// Inbound MSG_VOUCH frames that failed verify/resolve/decode
    /// (bad face, unknown/too-old target, unregistered signer, bad
    /// signature). Rate excess is a peer-score event, not counted here.
    vouch_rx_dropped_total: u64,
    /// Inbound MSG_VOUCH frames verified INTO the buffer (duplicate
    /// re-delivery counts too — idempotent, so the count tracks frames, not
    /// entries; `buffered` in the RPC answer tracks entries).
    vouch_rx_buffered_total: u64,
    /// Follower outbound hit forwards abandoned as AGING DROP CANDIDATES:
    /// the outbound gate stayed saturated past the wait cap (the ordering
    /// stalled), so the frame was dropped loudly instead of departing
    /// minutes late and burning the ordering's accept slot. Zero is the
    /// healthy baseline.
    fwd_out_drops_total: u64,
    /// S2 verdict relay (follower, rpc mode): verdict lines relayed to the
    /// miner with ok:true — an ordering ACCEPT reached the miner verbatim.
    /// Zero on gossip-mode nodes (the counter only moves on the rpc path).
    hitrl_accepted_total: u64,
    /// S2 verdict relay: verdict lines relayed with ok:false (the
    /// ordering's real refusal reached the miner instead of a fake ack).
    hitrl_rejected_total: u64,
    /// S2 verdict relay: pre-verdict transport failures (pool checkout
    /// timeout, dial/handshake/write failure after the one redial).
    hitrl_transport_errors_total: u64,
    /// S2 verdict relay: the ordering never answered a verdict inside the
    /// total wait budget (B3). A non-zero reading means walks outlast the
    /// shipped 240s budget — sizing signal for the fleet.
    hitrl_timeouts_total: u64,
    /// S2 pool gauges (replace-on-transition): connections currently
    /// checked out of the verdict-relay pool, and the pool depth cap.
    hitrl_pool_in_use: u64,
    hitrl_pool_size: u64,
    /// Delegated recomputes that arrived WITH a signed receipt
    /// (additive observation; an older endpoint omits the receipt and counts as
    /// missing, never as an error).
    verify_receipt_received_total: u64,
    /// Delegated recomputes that arrived WITHOUT a receipt
    /// (legacy endpoints; graceful, wire-compat — never an accept error).
    verify_receipt_missing_total: u64,
    /// Committee runs where EVERY configured verifier endpoint
    /// was unreachable while the quorum was short — the loud degraded mode.
    /// A non-zero reading means no independent vote could arrive.
    verify_liveness_degraded_total: u64,
    /// Dynamic verify registry (pin-era selection): registered legs on
    /// file (gauge — replace on every change).
    verify_registry_size: u64,
    /// Queue legs promoted into the active slate during the pinned
    /// committee walk (timeout drops and fast-fail refills).
    verify_promotions_total: u64,
    /// Slate legs dropped for producing no verdict inside the promote
    /// window (TN_VERIFY_PROMOTE_SECS).
    verify_promote_timeouts_total: u64,
    /// Drawn-regime seats that could NOT be polled (forensics fix ①'s
    /// loud-failure face): a drawn address with no registered endpoint, or
    /// a registered pk that derives to a foreign address. The walk shrinks
    /// to the resolved seats and stalls honestly short of the quorum — a
    /// non-zero reading means the registry and the chain's drawn roster
    /// have drifted apart.
    drawn_seat_unresolved_total: u64,
    /// Verify accept seats force-released by the lease watchdog (hotfix 8):
    /// a holder that outlived the lease budget (the verify walk's own total
    /// budget + 60s) is evicted so queued acceptances can proceed. The
    /// forced release is benign for consensus (the seat is a concurrency
    /// cap, not a gate; commit-time tip checks still judge late commits) —
    /// a non-zero reading means a holder wedged past its own budget.
    seat_forced_release_total: u64,
    /// Chain-actor requests refused by the saturated slot gate (I-38):
    /// fast-fail busy answers, counted at the gate. Non-zero readings mean
    /// the single writer fell behind the request rate.
    actor_queue_full_total: u64,
    /// Chain-actor requests dropped at dequeue for an expired deadline
    /// (never executed). Distinct from queue-full: the request was admitted
    /// but the single writer could not reach it in time.
    actor_deadline_dropped_total: u64,
    /// Chain-actor busy ratio over the last 1s window, percent 0-100
    /// (gauge — replaced on every window tick). The lock-saturation drill
    /// reads this instead of a chain-lock occupancy face; a persistently
    /// high reading is the template-cache (batch C) justification.
    actor_busy_ratio_pct: u64,
    /// sha256(sig)[:16] of the most recent received receipt, for
    /// the status face. None until the first receipt.
    verify_receipt_last_digest: Option<String>,
    verify: VerifyHistogram,
    peer_count: u64,
    live_connections: u64,
    mempool_size: u64,
    mempool_watermark: u64,
}

impl Default for NodeMetrics {
    fn default() -> Self {
        Self::new()
    }
}

/// One saturating increment. Kept in one place so the saturation policy is
/// impossible to bypass by accident at a call site.
fn bump(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

impl NodeMetrics {
    /// All-zero metrics.
    pub fn new() -> Self {
        NodeMetrics {
            block_accept_total: 0,
            block_rejects: [0u64; BlockRejectReason::COUNT],
            tx_accept_total: 0,
            tx_rejects: [0u64; TxRejectReason::COUNT],
            verify_nominee_dropped_total: 0,
            verify_nominee_malformed_total: 0,
            vouch_rx_inactive_total: 0,
            vouch_rx_dropped_total: 0,
            vouch_rx_buffered_total: 0,
            fwd_out_drops_total: 0,
            hitrl_accepted_total: 0,
            hitrl_rejected_total: 0,
            hitrl_transport_errors_total: 0,
            hitrl_timeouts_total: 0,
            hitrl_pool_in_use: 0,
            hitrl_pool_size: 0,
            verify_receipt_received_total: 0,
            verify_receipt_missing_total: 0,
            verify_liveness_degraded_total: 0,
            verify_registry_size: 0,
            verify_promotions_total: 0,
            verify_promote_timeouts_total: 0,
            drawn_seat_unresolved_total: 0,
            seat_forced_release_total: 0,
            actor_queue_full_total: 0,
            actor_deadline_dropped_total: 0,
            actor_busy_ratio_pct: 0,
            verify_receipt_last_digest: None,
            verify: VerifyHistogram::new(),
            peer_count: 0,
            live_connections: 0,
            mempool_size: 0,
            mempool_watermark: 0,
        }
    }

    // -- counters: writes ---------------------------------------------------

    /// One block accepted into the chain.
    pub fn block_accept(&mut self) {
        bump(&mut self.block_accept_total);
    }

    /// One block rejected, by reason.
    pub fn block_reject(&mut self, reason: BlockRejectReason) {
        let i = reason.index();
        bump(&mut self.block_rejects[i]);
    }

    /// One transaction accepted (into the pool / onto the chain).
    pub fn tx_accept(&mut self) {
        bump(&mut self.tx_accept_total);
    }

    /// One transaction rejected, by reason.
    pub fn tx_reject(&mut self, reason: TxRejectReason) {
        let i = reason.index();
        bump(&mut self.tx_rejects[i]);
    }

    /// One chain-actor request refused by the saturated slot gate (fast-fail).
    pub fn actor_queue_full(&mut self) {
        bump(&mut self.actor_queue_full_total);
    }

    /// One chain-actor request dropped at dequeue for an expired deadline.
    pub fn actor_deadline_dropped(&mut self) {
        bump(&mut self.actor_deadline_dropped_total);
    }

    /// Replace the actor busy-ratio gauge (percent 0-100, 1s window).
    pub fn set_actor_busy_ratio(&mut self, pct: u64) {
        self.actor_busy_ratio_pct = pct.min(100);
    }

    pub fn actor_queue_full_total(&self) -> u64 {
        self.actor_queue_full_total
    }

    pub fn actor_deadline_dropped_total(&self) -> u64 {
        self.actor_deadline_dropped_total
    }

    pub fn actor_busy_ratio_pct(&self) -> u64 {
        self.actor_busy_ratio_pct
    }

    /// One block-verification latency observation, in whole milliseconds.
    /// The caller owns the timing; this module never reads a clock.
    pub fn observe_verify_ms(&mut self, ms: u64) {
        self.verify.observe(ms);
    }

    /// One hit-carried verify nominee dropped by the self-nomination
    /// allowlist gate. Saturates like every
    /// counter here via `bump` — the policy is not bypassable at a call site.
    pub fn verify_nominee_dropped(&mut self) {
        bump(&mut self.verify_nominee_dropped_total);
    }

    /// One follower outbound hit forward abandoned as an aging drop
    /// candidate (outbound gate saturated past the wait cap). Saturates
    /// like every counter here via `bump` — the policy is not bypassable
    /// at a call site.
    pub fn fwd_out_drop(&mut self) {
        bump(&mut self.fwd_out_drops_total);
    }

    /// S2 verdict relay: one ordering verdict relayed to the miner
    /// verbatim. `accepted` = the verdict line carried ok:true (a real
    /// chain accept reached the miner); false = the ordering's real
    /// refusal. Saturates like every counter here via `bump`.
    pub fn hitrl_verdict_relayed(&mut self, accepted: bool) {
        if accepted {
            bump(&mut self.hitrl_accepted_total);
        } else {
            bump(&mut self.hitrl_rejected_total);
        }
    }

    /// S2 verdict relay: one pre-verdict transport failure (checkout
    /// timeout / dial / handshake / write, after the one redial).
    pub fn hitrl_transport_error(&mut self) {
        bump(&mut self.hitrl_transport_errors_total);
    }

    /// S2 verdict relay: the ordering produced no verdict inside the
    /// total wait budget.
    pub fn hitrl_timeout(&mut self) {
        bump(&mut self.hitrl_timeouts_total);
    }

    /// S2 pool gauges (replace-on-transition, same discipline as the
    /// verify-registry gauge): connections currently checked out and the
    /// pool depth cap.
    pub fn set_hitrl_pool_gauges(&mut self, in_use: u64, size: u64) {
        self.hitrl_pool_in_use = in_use;
        self.hitrl_pool_size = size;
    }

    /// One hit-carried verify nominee refused by the shape check — a
    /// malformed host:port. Saturates like every counter
    /// here via `bump` — the policy is not bypassable at a call site.
    pub fn verify_nominee_malformed(&mut self) {
        bump(&mut self.verify_nominee_malformed_total);
    }

    /// One inbound MSG_VOUCH frame dropped by the activation gate — before
    /// any parse. Saturates like every counter here via `bump`.
    pub fn vouch_rx_inactive(&mut self) {
        bump(&mut self.vouch_rx_inactive_total);
    }

    /// One inbound MSG_VOUCH frame that failed decode/resolve/verify.
    /// Saturates like every counter here via `bump`.
    pub fn vouch_rx_dropped(&mut self) {
        bump(&mut self.vouch_rx_dropped_total);
    }

    /// One inbound MSG_VOUCH frame verified into the buffer
    /// (idempotent re-delivery counts — frames, not entries). Saturates like
    /// every counter here via `bump`.
    pub fn vouch_rx_buffered(&mut self) {
        bump(&mut self.vouch_rx_buffered_total);
    }

    /// One delegated recompute that carried a signed receipt.
    /// `attested_digest` is the receipt's bound logits digest (64 hex) — the
    /// recompute output the receipt attests; kept as the status "last receipt"
    /// marker. Saturates like every counter here via `bump`.
    pub fn verify_receipt_received(&mut self, attested_digest: String) {
        bump(&mut self.verify_receipt_received_total);
        self.verify_receipt_last_digest = Some(attested_digest);
    }

    /// One delegated recompute that carried NO receipt (a legacy
    /// endpoint; graceful, never an accept error). Saturates via `bump`.
    pub fn verify_receipt_missing(&mut self) {
        bump(&mut self.verify_receipt_missing_total);
    }

    /// A committee run ended quorum-short with every configured
    /// verifier endpoint unreachable — the loud degraded mode is now on the
    /// status face, not only in the log.
    pub fn verify_liveness_degraded(&mut self) {
        bump(&mut self.verify_liveness_degraded_total);
    }

    pub fn verify_liveness_degraded_total(&self) -> u64 {
        self.verify_liveness_degraded_total
    }

    /// Current registered verify-leg count (gauge — replace on every
    /// registry change).
    pub fn set_verify_registry_size(&mut self, n: u64) {
        self.verify_registry_size = n;
    }

    pub fn verify_registry_size(&self) -> u64 {
        self.verify_registry_size
    }

    /// One queue leg promoted into the active slate.
    pub fn verify_promotion(&mut self) {
        bump(&mut self.verify_promotions_total);
    }

    /// One slate leg dropped for no verdict inside the promote window.
    pub fn verify_promote_timeout(&mut self) {
        bump(&mut self.verify_promote_timeouts_total);
    }

    pub fn verify_promotions_total(&self) -> u64 {
        self.verify_promotions_total
    }

    pub fn verify_promote_timeouts_total(&self) -> u64 {
        self.verify_promote_timeouts_total
    }

    /// One drawn seat that could not be resolved to a pollable endpoint
    /// (no registration, or a registered pk deriving to a foreign address).
    pub fn drawn_seat_unresolved(&mut self) {
        bump(&mut self.drawn_seat_unresolved_total);
    }

    pub fn drawn_seat_unresolved_total(&self) -> u64 {
        self.drawn_seat_unresolved_total
    }

    /// Mirror the process-wide seat-watchdog counter (hotfix 8). The
    /// watchdog thread has no metrics handle — it bumps a global atomic and
    /// the gauge refresh folds the reading in here.
    pub fn set_seat_forced_release_total(&mut self, v: u64) {
        self.seat_forced_release_total = v;
    }

    pub fn seat_forced_release_total(&self) -> u64 {
        self.seat_forced_release_total
    }

    // -- counters: reads ----------------------------------------------------

    pub fn block_accept_total(&self) -> u64 {
        self.block_accept_total
    }

    /// Sum over all per-reason block reject counters (saturating fold).
    pub fn block_reject_total(&self) -> u64 {
        let mut t = 0u64;
        for c in &self.block_rejects {
            t = t.saturating_add(*c);
        }
        t
    }

    pub fn block_reject_count(&self, reason: BlockRejectReason) -> u64 {
        self.block_rejects[reason.index()]
    }

    pub fn tx_accept_total(&self) -> u64 {
        self.tx_accept_total
    }

    /// Sum over all per-reason tx reject counters (saturating fold).
    pub fn tx_reject_total(&self) -> u64 {
        let mut t = 0u64;
        for c in &self.tx_rejects {
            t = t.saturating_add(*c);
        }
        t
    }

    pub fn tx_reject_count(&self, reason: TxRejectReason) -> u64 {
        self.tx_rejects[reason.index()]
    }

    /// Total hit-carried verify nominees dropped by the allowlist gate.
    /// Zero is the healthy baseline.
    pub fn verify_nominee_dropped_total(&self) -> u64 {
        self.verify_nominee_dropped_total
    }

    /// Total hit-carried verify nominees refused by the shape check.
    /// Zero is the healthy baseline.
    pub fn verify_nominee_malformed_total(&self) -> u64 {
        self.verify_nominee_malformed_total
    }

    /// Total follower outbound hit forwards abandoned as aging drop
    /// candidates. Zero is the healthy baseline; a non-zero reading means
    /// an ordering uplink stalled long enough for the outbound gate to
    /// saturate.
    pub fn fwd_out_drops_total(&self) -> u64 {
        self.fwd_out_drops_total
    }

    pub fn hitrl_accepted_total(&self) -> u64 {
        self.hitrl_accepted_total
    }

    pub fn hitrl_rejected_total(&self) -> u64 {
        self.hitrl_rejected_total
    }

    pub fn hitrl_transport_errors_total(&self) -> u64 {
        self.hitrl_transport_errors_total
    }

    pub fn hitrl_timeouts_total(&self) -> u64 {
        self.hitrl_timeouts_total
    }

    pub fn hitrl_pool_in_use(&self) -> u64 {
        self.hitrl_pool_in_use
    }

    pub fn hitrl_pool_size(&self) -> u64 {
        self.hitrl_pool_size
    }

    // -- histogram reads ----------------------------------------------------

    /// All histogram bucket counts (finite buckets, then overflow).
    pub fn verify_counts(&self) -> &[u64; VERIFY_BUCKETS] {
        self.verify.counts()
    }

    /// Total verification observations recorded.
    pub fn verify_total(&self) -> u64 {
        self.verify.total()
    }

    /// Count in the histogram's overflow bucket.
    pub fn verify_overflow(&self) -> u64 {
        self.verify.overflow()
    }

    // -- gauges -------------------------------------------------------------

    /// Current connected-peer count (replace on every change; plain set —
    /// peer counts go down as well as up).
    pub fn set_peer_count(&mut self, n: u64) {
        self.peer_count = n;
    }

    pub fn peer_count(&self) -> u64 {
        self.peer_count
    }

    /// Current live-connection count (rpc + gossip faces).
    pub fn set_live_connections(&mut self, n: u64) {
        self.live_connections = n;
    }

    pub fn live_connections(&self) -> u64 {
        self.live_connections
    }

    /// Current mempool size, and the high-water mark: the watermark is
    /// MONOTONIC — a smaller `n` updates the size but never lowers the
    /// watermark, so the peak load observed since process start survives
    /// mempool drains.
    pub fn set_mempool_size(&mut self, n: u64) {
        self.mempool_size = n;
        if n > self.mempool_watermark {
            self.mempool_watermark = n;
        }
    }

    pub fn mempool_size(&self) -> u64 {
        self.mempool_size
    }

    pub fn mempool_watermark(&self) -> u64 {
        self.mempool_watermark
    }

    // -- report -------------------------------------------------------------

    /// Render everything as one JSON snapshot for the future RPC verb.
    /// Shape (stable keys, snake_case):
    ///
    /// ```text
    /// {
    ///   "blocks":  { "accept_total", "reject_total", "reject_by_reason": {...} },
    ///   "txs":     { "accept_total", "reject_total", "reject_by_reason": {...} },
    ///   "vouch_rx": { "inactive_total", "dropped_total", "buffered_total" },
    ///   "fwd_out": { "drops_total" },
    ///   "verify_latency_ms": { "bounds_ms", "buckets", "overflow", "total" },
    ///   "gauges":  { "peer_count", "live_connections", "mempool_size",
    ///                "mempool_watermark" },
    ///   "verify_delegation": { "nominee_dropped_total", "nominee_malformed_total",
    ///                          "liveness_degraded_total" }
    /// }
    /// ```
    ///
    /// `reject_by_reason` always carries EVERY reason key (zeros included),
    /// and the `verify_delegation` segment is ALWAYS present —
    /// zero rendered, never omitted — so consumers can diff reports without
    /// key-set churn. The segment exists at top level so future delegation
    /// counters extend it in place without reshaping the report
    /// (`nominee_malformed_total` sits beside the drop counter, and
    /// `liveness_degraded_total` is the all-configured-verifiers-down flag).
    pub fn snapshot(&self) -> Value {
        let mut block_rejects = Map::new();
        for r in BlockRejectReason::ALL {
            block_rejects.insert(
                r.key().to_string(),
                json!(self.block_rejects[r.index()]),
            );
        }
        let mut tx_rejects = Map::new();
        for r in TxRejectReason::ALL {
            tx_rejects.insert(
                r.key().to_string(),
                json!(self.tx_rejects[r.index()]),
            );
        }
        let finite: Vec<Value> = self.verify.counts()
            [..VERIFY_BOUNDS_MS.len()]
            .iter()
            .map(|c| json!(c))
            .collect();
        json!({
            "blocks": {
                "accept_total": self.block_accept_total,
                "reject_total": self.block_reject_total(),
                "reject_by_reason": block_rejects,
            },
            "txs": {
                "accept_total": self.tx_accept_total,
                "reject_total": self.tx_reject_total(),
                "reject_by_reason": tx_rejects,
            },
            "vouch_rx": {
                "inactive_total": self.vouch_rx_inactive_total,
                "dropped_total": self.vouch_rx_dropped_total,
                "buffered_total": self.vouch_rx_buffered_total,
            },
            // Follower outbound hit-forward backlog face. Always present,
            // even at zero (zero = healthy baseline): drops_total counts
            // forwards abandoned as aging drop candidates by the outbound
            // gate (an ordering stall signature). Added with the
            // relay-forward batch (snapshot segment fixed in-batch).
            "fwd_out": {
                "drops_total": self.fwd_out_drops_total,
            },
            // S2 verdict-relay face. Always present, even at zero (zero =
            // healthy baseline): counters move only on the follower rpc
            // relay path; accepted/rejected split the relayed verdicts,
            // transport/timeouts count the pre-verdict failure rows of the
            // fail-closed matrix. Gauges carry the pool's live shape.
            "hitrl": {
                "accepted_total": self.hitrl_accepted_total,
                "rejected_total": self.hitrl_rejected_total,
                "transport_errors_total": self.hitrl_transport_errors_total,
                "timeouts_total": self.hitrl_timeouts_total,
                "pool": {
                    "in_use": self.hitrl_pool_in_use,
                    "size": self.hitrl_pool_size,
                },
            },
            "verify_latency_ms": {
                "bounds_ms": VERIFY_BOUNDS_MS,
                "buckets": finite,
                "overflow": self.verify.overflow(),
                "total": self.verify.total(),
            },
            "gauges": {
                "peer_count": self.peer_count,
                "live_connections": self.live_connections,
                "mempool_size": self.mempool_size,
                "mempool_watermark": self.mempool_watermark,
            },
            // Always present, even at zero (zero = healthy
            // baseline for the allowlist gate); the shape-failure counter
            // sits beside the drop counter.
            "verify_delegation": {
                "nominee_dropped_total": self.verify_nominee_dropped_total,
                "nominee_malformed_total": self.verify_nominee_malformed_total,
                // Loud degraded mode — all configured verifiers dead.
                "liveness_degraded_total": self.verify_liveness_degraded_total,
                // Dynamic-registry selection (additive, pin-era face).
                "registry_size": self.verify_registry_size,
                "promotions_total": self.verify_promotions_total,
                "promote_timeouts_total": self.verify_promote_timeouts_total,
                // Drawn-regime seats with no pollable endpoint binding
                // (additive, always present — zero is the healthy baseline).
                "drawn_seat_unresolved_total": self.drawn_seat_unresolved_total,
                // Seat leases force-released by the watchdog (hotfix 8,
                // additive, always present — zero is the healthy baseline).
                "seat_forced_release_total": self.seat_forced_release_total,
            },
            // Recompute-receipt coverage. Additive, always present
            // (zero/None rendered, never omitted). Pure observation.
            "verify_receipt": {
                "received_total": self.verify_receipt_received_total,
                "missing_total": self.verify_receipt_missing_total,
                "last_digest": self.verify_receipt_last_digest,
            },
            // Chain-actor face (I-38): the single writer's backpressure and
            // occupancy. Additive segment, always present — zero is the
            // healthy baseline (no refusals, no drops, the writer idle).
            "actor": {
                "queue_full_total": self.actor_queue_full_total,
                "deadline_dropped_total": self.actor_deadline_dropped_total,
                "busy_ratio_pct": self.actor_busy_ratio_pct,
            },
        })
    }

    // -- test-only hooks ------------------------------------------------------

    /// Test-only: force every counter and every histogram bucket to u64::MAX
    /// so the saturation tests can exercise each increment site. Compiled
    /// away outside test builds (cfg(test) never holds in the binary).
    #[cfg(test)]
    pub fn test_fill_all_counters(&mut self) {
        self.block_accept_total = u64::MAX;
        self.block_rejects = [u64::MAX; BlockRejectReason::COUNT];
        self.tx_accept_total = u64::MAX;
        self.tx_rejects = [u64::MAX; TxRejectReason::COUNT];
        self.verify_nominee_dropped_total = u64::MAX;
        self.verify_nominee_malformed_total = u64::MAX;
        self.verify_receipt_received_total = u64::MAX;
        self.verify_receipt_missing_total = u64::MAX;
        self.verify_liveness_degraded_total = u64::MAX;
        self.drawn_seat_unresolved_total = u64::MAX;
        self.actor_queue_full_total = u64::MAX;
        self.actor_deadline_dropped_total = u64::MAX;
        self.actor_busy_ratio_pct = 100;
        self.fwd_out_drops_total = u64::MAX;
        self.hitrl_accepted_total = u64::MAX;
        self.hitrl_rejected_total = u64::MAX;
        self.hitrl_transport_errors_total = u64::MAX;
        self.hitrl_timeouts_total = u64::MAX;
        self.hitrl_pool_in_use = u64::MAX;
        self.hitrl_pool_size = u64::MAX;
        self.verify_receipt_last_digest = Some("ff".repeat(32));
        self.verify = VerifyHistogram {
            counts: [u64::MAX; VERIFY_BUCKETS],
        };
    }
}
