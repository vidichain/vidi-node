// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.

//! Resource limits and clock-skew verdicts for the node faces.
//!
//! WIRING STATUS (2026-11-18): wired — conn_admit (rpc accept),
//! size_admit (rpc line cap + tx face pre-gate), RateLimiter::admit (submit
//! verb, per peer IP), clock_verdict (hit header ts observation). Remaining
//! items are reference constants / introspection accessors (the gossip frame
//! cap shares wire_bin::MAX_FRAME's value today).

#![allow(dead_code)]

//!
//! Pure-function library — every function takes its time as a parameter, so
//! nothing here reads a clock, opens a socket, takes a lock or touches disk.
//! `tnet-node` has no lib target, so the unit face compiles through
//! `tests/limits_tests.rs` via `#[path = "../src/limits.rs"] mod limits;`;
//! neither bin is touched. Wiring into `vidid-genesis` is documented —
//! each item below carries a "WIRING POINT" note with
//! the insertion site in `src/bin/genesis.rs`.
//!
//! Boundary conventions, chosen to be byte-compatible with the live faces:
//! - connection caps and size caps use "at cap = refuse" (`current >= cap`),
//!   matching the shipped conn_admit call sites (rpc `genesis.rs:3864`,
//!   gossip `genesis.rs:2456`);
//! - size uses a strict-greater reject, so `len == max_bytes` passes —
//!   identical to the existing rpc line check (`genesis.rs:3929`/:3937);
//! - clock skew passes when the offset is exactly at the threshold and
//!   rejects only past it.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::IpAddr;

// ---------------------------------------------------------------------------
// Suggested defaults
// ---------------------------------------------------------------------------

/// rpc request-line cap: the live rpc drops any line over exactly this
/// bound (`genesis.rs:3937`; the read itself is bounded at cap+1,
/// `genesis.rs:3929`). FACT — matches the shipped behavior.
pub const RPC_LINE_MAX_BYTES: usize = 1_048_576;

/// gossip frame cap: `tnet-core::wire_bin::MAX_FRAME` (wire_bin.rs:385),
/// enforced on the declared length at receive (`genesis.rs:1835`). FACT.
pub const GOSSIP_FRAME_MAX_BYTES: usize = 16 * 1024 * 1024;

/// single-tx cap: `tnet-core::v03::TX_MAX_BYTES` (v03.rs:86; one tx is at
/// most 18,544 B on the wire, 32 KiB leaves ~1.7x headroom). FACT.
pub const TX_MAX_BYTES: usize = 32 * 1024;

/// total-connection cap: `MAX_CONNECTIONS` (genesis.rs:214), enforced via
/// conn_admit at the rpc accept loop (genesis.rs:3864) and the gossip
/// accept loop (genesis.rs:2456). FACT.
pub const DEFAULT_MAX_TOTAL_CONNECTIONS: usize = 16;

/// per-address connection cap. WIRED: both accept faces run conn_admit with
/// this cap (rpc
/// genesis.rs:3864, gossip genesis.rs:2456 — per-address tables beside the
/// totals). 4-of-16 leaves headroom for a legit peer holding a few sockets
/// while capping a one-address flood.
pub const DEFAULT_MAX_CONNECTIONS_PER_ADDR: usize = 4;

/// clock-skew tolerance. The nominal
/// retarget pace is 60s (tnet-core v03.rs:1296), so a 5s tolerance
/// is well under one block while absorbing coarse NTP corrections.
pub const DEFAULT_MAX_SKEW_SECS: u64 = 5;

// ---------------------------------------------------------------------------
// Deny reasons
// ---------------------------------------------------------------------------

/// Why a connection or a payload was denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    /// Total live-connection count is at the cap.
    Total,
    /// Live connections from this one peer address are at the cap.
    PerAddr,
    /// Payload is over the size cap.
    Size,
}

impl fmt::Display for DenyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DenyReason::Total => write!(f, "connection refused: total cap"),
            DenyReason::PerAddr => write!(f, "connection refused: per-address cap"),
            DenyReason::Size => write!(f, "payload rejected: over size cap"),
        }
    }
}

// ---------------------------------------------------------------------------
// 1. Connection admission
// ---------------------------------------------------------------------------

/// Caps for incoming connections: one for the whole node, one per peer
/// address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionLimits {
    /// Maximum live connections across all peers (today: `MAX_CONNECTIONS`,
    /// genesis.rs:214, counted by the rpc `conns` AtomicUsize at
    /// genesis.rs:3837 / the gossip `gossip_conns` at genesis.rs:5202).
    pub max_total: usize,
    /// Maximum live connections from any single peer address. Not tracked on
    /// the node today — the wiring must add a per-address counter beside
    /// `conns` (see the WIRING POINT below).
    pub max_per_addr: usize,
}

impl ConnectionLimits {
    pub fn new(max_total: usize, max_per_addr: usize) -> Self {
        Self {
            max_total,
            max_per_addr,
        }
    }
}

/// Gate one incoming connection.
///
/// `current_total` is the node-wide live count (rpc: the `conns`
/// AtomicUsize; gossip: `gossip_conns` — both loaded at the conn_admit call
/// sites, `genesis.rs:3864` rpc / `genesis.rs:2456` gossip);
/// `current_from_addr` is the live count already accepted from the SAME
/// peer address. Cap semantics are "at cap = refuse": admission requires
/// `current < cap`. The total gate is evaluated first so the outer cap wins
/// when both are saturated.
///
/// WIRING STATUS: wired on BOTH faces — rpc accept loop `genesis.rs:3864` with the per-connection Drop
/// guard `G` (`genesis.rs:3891`); gossip accept loop `run_gossip_listener`
/// (`genesis.rs:2412`) admits under one per-addr lock hold at
/// `genesis.rs:2453-2469` with `GossipConnGuard` returning the slot
/// (`genesis.rs:2474`). Deny path is the loud eprintln + drop
/// (`genesis.rs:3881` rpc / `genesis.rs:2471` gossip).
pub fn conn_admit(
    current_total: usize,
    current_from_addr: usize,
    limits: &ConnectionLimits,
) -> Result<(), DenyReason> {
    if current_total >= limits.max_total {
        return Err(DenyReason::Total);
    }
    if current_from_addr >= limits.max_per_addr {
        return Err(DenyReason::PerAddr);
    }
    Ok(())
}

/// Resolve one connection-cap value from an env-var payload, falling back
/// to `default` when the variable is unset or unparseable. `raw` is the
/// ALREADY-READ env value (`std::env::var(NAME).ok()` at the boot site) —
/// nothing here touches the process environment, keeping the module pure.
/// The chain mirrors the rpc-face env parse verbatim (`TN_RPC_MAX_CONNS` /
/// `TN_RPC_MAX_CONNS_PER_IP`, genesis.rs:11042-11049): same
/// `.ok().and_then(|v| v.parse().ok()).unwrap_or(default)` shape, same
/// read-once-at-boot contract.
///
/// WIRING STATUS: wired — the gossip accept loop consumes this once at
/// boot; tests pin the parse face (env payload -> cap value).
pub fn parse_cap_from_env(raw: Option<String>, default: usize) -> usize {
    raw.and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// Build the loud deny line both accept faces print. Preserves the shipped
/// `"{face}: connection refused ({reason})"` prefix (existing log greps
/// stay valid) and appends ` from {ip}`; a face that cannot map the peer
/// address (rpc `peer_ip == None`, rare on a bound TCP stream) prints
/// `unknown` in its place. Pure formatting — no I/O, no locks.
///
/// WIRING STATUS: wired — both deny sites (gossip accept loop, rpc accept
/// loop) print through this; tests pin the shape.
pub fn conn_refused_line(face: &str, reason: DenyReason, ip: Option<IpAddr>) -> String {
    let peer = ip
        .map(|i| i.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    format!("{face}: connection refused ({reason}) from {peer}")
}

// ---------------------------------------------------------------------------
// 2. Request size admission
// ---------------------------------------------------------------------------

/// Gate one payload of `len` bytes against `max_bytes`.
///
/// Boundary is strict-greater: `len == max_bytes` passes, `len + 1` is
/// denied — byte-identical to the live rpc line check
/// (`size_admit(line.len(), RPC_LINE_MAX_BYTES)`, genesis.rs:3937, fed by
/// the bounded read at genesis.rs:3929).
///
/// WIRING STATUS: wired — the live rpc line check at genesis.rs:3937 IS
/// `size_admit(line.len(), limits::RPC_LINE_MAX_BYTES)` (a
/// zero-behavior-change refactor, shipped). The gossip frame face is already
/// bounded against `MAX_FRAME` at receive (genesis.rs:1835) and single txs are
/// already bounded by `TX_MAX_BYTES` at decode (tnet-core v03.rs:86); leave
/// both as they are.
pub fn size_admit(len: usize, max_bytes: usize) -> Result<(), DenyReason> {
    if len > max_bytes {
        Err(DenyReason::Size)
    } else {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 3. Sliding-window rate limiting
// ---------------------------------------------------------------------------

/// Sliding-window rate limiter: per key, an event is admitted while fewer
/// than `max_events` events were admitted inside the trailing `window_secs`.
///
/// Determinism contract: the caller feeds `now_secs` (unix seconds); nothing
/// here reads a clock. Feed `now_secs` monotonically non-decreasing across
/// calls — node uptime and `now_s()` (genesis.rs:79-83) both satisfy this;
/// behavior on a time regression is unspecified but never panics.
///
/// Semantics:
/// - an event stamped `ts` stays in the window while `ts + window_secs >
///   now_secs`; at `now == ts + window_secs` it has slid out (oldest-first
///   eviction, one second of window age = expired);
/// - only ADMITTED events are recorded — a denied event consumes nothing,
///   so a burst can never extend its own lockout;
/// - keys are independent: arbitrary byte strings (peer `SocketAddr` octets,
///   `verb|addr` concatenations, ...).
///
/// Memory hygiene: a key whose window drains is removed entirely; keys
/// still inside their window stay until touched. A long-running face that
/// sees unbounded distinct peers should pair this with a periodic sweep of
/// `tracked_keys()` — that policy lives at the wiring, not here.
///
/// WIRING POINT: one shared
/// `Arc<Mutex<RateLimiter>>` consulted at the per-verb entry of the rpc
/// match (genesis.rs:2124) — `hit` (genesis.rs:2134), `submit`, `template`
/// (genesis.rs:2298) — keyed by the peer address bytes, with
/// `now_s()` (genesis.rs:79) as the clock. Cheap verbs (`tip`, `status`)
/// may stay ungated.
#[derive(Debug)]
pub struct RateLimiter {
    max_events: usize,
    window_secs: u64,
    events: HashMap<Vec<u8>, VecDeque<u64>>,
}

impl RateLimiter {
    /// `max_events` admissions per sliding `window_secs`, per key.
    /// `max_events == 0` denies everything.
    pub fn new(max_events: usize, window_secs: u64) -> Self {
        Self {
            max_events,
            window_secs,
            events: HashMap::new(),
        }
    }

    pub fn max_events(&self) -> usize {
        self.max_events
    }

    pub fn window_secs(&self) -> u64 {
        self.window_secs
    }

    /// Number of keys currently holding window state (sweep-policy hook).
    pub fn tracked_keys(&self) -> usize {
        self.events.len()
    }

    /// Memory-hygiene sweep (S3 batch): drop every key whose NEWEST
    /// admitted event is older than `max_idle_windows * window_secs` —
    /// a key that has not been touched (admitted OR denied-and-tracked)
    /// for that long can never influence a future admit (its whole window
    /// slid out), so dropping it changes no verdict while bounding the
    /// table under per-identity keying (`m:`/`t:` domains grow with
    /// distinct miner pks, not just distinct IPs). Keys touched within
    /// the idle bound keep their full window state; admit counts inside
    /// the window are untouched by construction (only long-idle keys —
    /// whose windows are already empty-in-effect — are removed).
    ///
    /// The wiring calls this periodically (300s cadence, idle > 2 windows
    /// shipped); the policy lives at the wiring, the mechanism here.
    pub fn sweep(&mut self, now_secs: u64, max_idle_windows: usize) {
        let idle_bound = self
            .window_secs
            .saturating_mul(max_idle_windows as u64);
        self.events.retain(|_key, q| match q.back() {
            // newest event still inside the idle bound -> keep
            Some(&newest) => match newest.checked_add(idle_bound) {
                Some(limit) => limit > now_secs,
                // timestamp near u64::MAX: never expires, keep (safe direction)
                None => true,
            },
            // empty window: admit() removes such keys eagerly; keep-none is
            // the safe reading if one is ever observed here
            None => false,
        });
    }

    /// True = admitted (and recorded); false = denied (nothing recorded).
    pub fn admit(&mut self, now_secs: u64, key: &[u8]) -> bool {
        let q = self.events.entry(key.to_vec()).or_default();
        // Evict everything that slid out of the trailing window.
        // `ts + window <= now` = expired; checked_add so a timestamp near
        // u64::MAX can never overflow (it would stay fresh forever, the
        // safe direction).
        while let Some(&ts) = q.front() {
            match ts.checked_add(self.window_secs) {
                Some(limit) if limit <= now_secs => {
                    q.pop_front();
                }
                _ => break,
            }
        }
        if q.is_empty() {
            self.events.remove(key);
        }
        let tracked = match self.events.get(key) {
            Some(q) => q.len(),
            None => 0,
        };
        if tracked >= self.max_events {
            return false;
        }
        self.events
            .entry(key.to_vec())
            .or_default()
            .push_back(now_secs);
        true
    }
}

// ---------------------------------------------------------------------------
// 4. Clock-skew verdict
// ---------------------------------------------------------------------------

/// How a peer clock sits relative to the local clock under `max_skew_secs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skew {
    /// |offset| <= max_skew_secs: accept.
    Within,
    /// Peer claims a time more than max_skew_secs in the future: reject.
    Ahead,
    /// Peer claims a time more than max_skew_secs in the past: reject.
    Behind,
}

impl fmt::Display for Skew {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Skew::Within => write!(f, "within skew"),
            Skew::Ahead => write!(f, "peer clock ahead"),
            Skew::Behind => write!(f, "peer clock behind"),
        }
    }
}

impl Skew {
    /// Convenience for accept gates: only `Within` passes.
    pub fn accepted(&self) -> bool {
        matches!(self, Skew::Within)
    }
}

/// Verdict on a peer timestamp against the local clock.
///
/// Passing boundary: an offset of exactly `max_skew_secs` is `Within`
/// (accepted); `max_skew_secs + 1` rejects. Unsigned-safe by construction —
/// the difference is taken on the ordered branch, no wrap.
///
/// WIRING POINT: the cheap layers of hit
/// acceptance — the decoded face carries `header.ts` (stamped with
/// `now_s()` at assemble, genesis.rs:1270 and genesis.rs:2814); compare it
/// against the local `now_s()` (genesis.rs:79) BEFORE any verify delegation,
/// so a badly skewed face is rejected without spending a recompute. The
/// template face exposes `prev_ts` (genesis.rs:1429), giving the miner-side
/// assertion the same gate at submission time. `DEFAULT_MAX_SKEW_SECS` above
/// is the wired value.
pub fn clock_verdict(local_unix: u64, peer_unix: u64, max_skew_secs: u64) -> Skew {
    if peer_unix >= local_unix {
        let offset = peer_unix - local_unix;
        if offset <= max_skew_secs {
            Skew::Within
        } else {
            Skew::Ahead
        }
    } else {
        let offset = local_unix - peer_unix;
        if offset <= max_skew_secs {
            Skew::Within
        } else {
            Skew::Behind
        }
    }
}

// ---------------------------------------------------------------------------
// Snapshot chunking (user-approved 2026-11-20)
// ---------------------------------------------------------------------------

/// Transport-layer chunk size for snapshot envelopes: one
/// chunk is at most this many BINARY bytes, so its hex encoding (2x) plus
/// the JSON wrapper stays well inside the 1 MiB RPC line cap
/// ([`RPC_LINE_MAX_BYTES`]). MEASURED (2026-11-20): 512 KiB is NOT
/// feasible — its hex is exactly 1,048,576 B, equal to the cap with zero
/// wrapper room, so newline + JSON wrapper push every full-size chunk line
/// over and the rpc drops it (genesis.rs:3929/:3937); the value is
/// therefore 256 KiB (~2x line-cap headroom). The line cap itself is NOT
/// widened (DoS bound); chunking rides inside it. The VSNAP1 envelope format is
/// untouched — chunking is transport-only; a reassembled transfer must
/// byte-match the single-shot face (install path shared). Value
/// ratified 2026-11-20.
pub const SNAPSHOT_CHUNK_MAX_BYTES: usize = 256 * 1024;

/// Maximum chunk count one snapshot transfer may declare. Pure
/// self-imposed cap: a lying manifest cannot inflate `total` past this
/// (each declared chunk costs one staging slot, and staging is quota-bound
/// below). Approved value (1024).
pub const SNAPSHOT_CHUNK_COUNT_MAX: usize = 1024;

/// Replica-side chunk staging TTL: part files older than this are swept at
/// boot and after each commit (lazy in-process sweep, no background
/// thread). Approved value (24h).
pub const SNAPSHOT_PARTS_TTL_SECS: u64 = 86_400;

/// Replica-side staging quota across ALL chunk directories combined: an
/// over-quota transfer is cleared and refused (typed). Sized as one
/// ~10^6-leaf envelope (~64 MiB, linear extrapolation — inferred) plus
/// margin. Approved value (128 MiB).
pub const SNAPSHOT_PARTS_QUOTA_BYTES: u64 = 128 * 1024 * 1024;
