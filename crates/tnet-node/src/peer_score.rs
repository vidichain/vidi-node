// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! E4: peer scoring and ban decision core (module-first).
//!
//! Pure, deterministic ledger of per-peer behavior evidence plus the verdict
//! rules layered on top. The node's network wiring feeds scored events in and
//! consults verdicts before spending request slots on a peer; detection of
//! the underlying facts (a header failing validation, an announcement
//! contradicting a previous one, a response that never arrived) lives with
//! the caller — it needs chain state and message correlation, which this
//! module deliberately does not have.
//!
//! Determinism contract: the module NEVER reads a wall clock, a socket, a
//! lock, or a file. Every entry point takes the timestamp it needs (`now_s`,
//! unix seconds supplied by the caller) and derives all elapsed times from
//! stored timestamps and that parameter. Same call sequence with same
//! timestamps yields the same verdicts — replayable in tests and audits.
//!
//! Score model: one i64 per peer, neutral 0, clamped to
//! `[score_floor, score_ceil]`. Events move the score by fixed documented
//! weights (see `ScoreEvent::delta` and `BadBlockReason::weight`). Between
//! events the score decays toward neutral by exact power-of-two exponential
//! decay: after `k = elapsed / half_life_s` whole half-lives the deviation is
//! divided by `2^k` (integer division truncating toward zero). Exponential
//! was chosen over a linear floor because it is exactly computable in integer
//! math (consensus discipline: no floats anywhere in the decision path),
//! needs no per-tick maintenance (decay is applied lazily from timestamps at
//! each interaction), and forgets proportionally — a peer at -100 is at -50
//! after one half-life regardless of how long ago the faults happened. The
//! truncation toward zero rounds in the peer's favor by less than one point
//! per step; that rounding is deterministic and documented, not drift.
//!
//! Ban model: a peer whose (decayed) score crosses `ban_threshold` (at or
//! below) on an event is banned until `now_s + ban_duration_s`. The ban is a
//! timestamp, not a timer: it stays in force until its expiry regardless of
//! later good behavior (credits recorded during a ban do NOT lift it), and a
//! further banning event while banned extends the ban to
//! `max(old_until, event_time + ban_duration_s)`. After expiry the peer is
//! admissible again but its score is NOT reset — it is still deeply negative
//! (only decayed), so fresh faults re-cross the threshold quickly. Verdicts:
//!
//! - `Ban`    — peer is inside an unexpired ban (or just triggered one);
//! - `Throttle` — no ban, decayed score at/below `throttle_threshold`;
//! - `Accept` — everything else (unknown peers are neutral and accepted).
//!
//! Bounded state: the table caps at `max_peers` entries. When a NEW peer
//! arrives at capacity, the least-recently-seen entry that is NOT currently
//! banned is evicted (LRU by `last_seen`, tie broken by ascending peer id
//! for determinism). Currently-banned entries are never evicted — dropping a
//! ban record would silently re-admit a banned peer with a fresh neutral
//! score, so if every entry is banned the new peer is refused with
//! `ScoreError::TableSaturated` (fail-closed: the caller treats it as
//! "do not track, do not serve"). Per-peer event memory is a bounded ring of
//! the last `event_memory` scored events (oldest dropped first).
//!
//! Compile surface note: tnet-node has no lib target (`autobins = false`),
//! so this module is exercised via
//! `#[path = "../src/peer_score.rs"] mod peer_score;` in
//! `tests/peer_score_tests.rs` and compiles identically under a future
//! `mod peer_score;` in the node binary (only std paths are used — no
//! `crate::` paths, no external crates at all).

#![allow(dead_code)]

use std::collections::HashMap;
use std::collections::VecDeque;

// ---------------- event weights (documented) ----------------

/// Verified useful contribution (valid block/headers served on request).
/// Small positive: honest peers sit comfortably above the throttle band but
/// cannot bank credit anywhere near fault magnitude.
pub const WEIGHT_GOOD_BLOCK: i64 = 5;
/// Stale tip announcement. Cheap noise, plausibly honest lag; only volume
/// makes it matter (20 of these reach the throttle band).
pub const WEIGHT_STALE_TIP: i64 = -5;
/// Missed expected response (timeout). Wastes a request slot; one order of
/// magnitude below proof faults (10 reach the throttle band).
pub const WEIGHT_TIMEOUT: i64 = -10;
/// Contradicting announcements (two different tips claimed for the same
/// parent, or a retraction of a claim the peer still serves). Actively
/// misleading at near-zero cost to the liar; one order below proof faults.
pub const WEIGHT_CONTRADICTION: i64 = -35;

/// Gossip MSG_TXS over the per-peer-ip window cap (P1-3, batch 13). A rate
/// fault, not a content lie: the frames were individually admissible, only
/// their volume was not — the Timeout band, where volume is what matters
/// (the default policy bans at the 10th over-cap frame within a half-life).
pub const WEIGHT_TX_RATE_EXCESS: i64 = -10;

/// Typed reason a served block/header failed validation. The weight is part
/// of the type so callers cannot invent ad-hoc penalties; see `weight`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadBlockReason {
    /// Structurally invalid header (field caps, unit shape, timestamp rule).
    /// Cheapest fault class: an honest buggy client can produce it.
    MalformedHeader,
    /// Claimed state root disagrees with the rule/recompute.
    StateRootMismatch,
    /// `unit.pow_digest` misses the header's own target. Not producible by
    /// accident at rate; the work claim itself is false.
    PowTargetMiss,
    /// `unit.seed` does not recompute from the header's own fields (proof
    /// transplanted onto a foreign envelope).
    SeedBindingMiss,
    /// Body content contradicts the header's Merkle roots (the headers lied
    /// about what the bodies contain).
    BodyRootMismatch,
    /// Parent hash / anchor binding failure — chain-aware lying about where
    /// the block attaches. Heaviest class: requires intent.
    LinkageBreak,
}

impl BadBlockReason {
    /// Fault weight for this class (the WHY is at each variant above and the
    /// banding rationale here: structural/honest-possible faults are lightest
    /// (-30/-35), false-work and false-envelope faults are mid (-40), and
    /// content/linkage lies are heaviest (-45/-50) — three to five of the
    /// heavy classes reach the ban threshold, matching "one deliberate lie
    /// outweighs many honest mistakes").
    pub fn weight(self) -> i64 {
        match self {
            BadBlockReason::MalformedHeader => -30,
            BadBlockReason::StateRootMismatch => -35,
            BadBlockReason::PowTargetMiss => -40,
            BadBlockReason::SeedBindingMiss => -40,
            BadBlockReason::BodyRootMismatch => -45,
            BadBlockReason::LinkageBreak => -50,
        }
    }
}

// ---------------- events ----------------

/// One scored observation about a peer. Evidence classification belongs to
/// the caller; this module only applies the documented weight.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScoreEvent {
    /// A served block/header failed validation for the typed reason.
    BadBlock { reason: BadBlockReason },
    /// Peer announced a tip that turned out stale (already superseded).
    StaleTip,
    /// Peer missed an expected response (timeout).
    Timeout,
    /// Peer issued contradicting announcements (collusion-flavored signal).
    ContradictedAnnouncements,
    /// Peer exceeded the gossip MSG_TXS rate cap (per peer ip, per window;
    /// P1-3, batch 13). Volume fault — see WEIGHT_TX_RATE_EXCESS.
    TxRateExcess,
    /// Peer exceeded the gossip MSG_VOUCH rate cap (per peer ip, per window;
    /// 34u-2b-i). Same volume-fault magnitude as the TXS backstop — see
    /// WEIGHT_TX_RATE_EXCESS.
    VouchRateExcess,
    /// Peer served a verified useful contribution.
    GoodBlock,
}

impl ScoreEvent {
    /// Documented delta applied to the peer's score.
    pub fn delta(&self) -> i64 {
        match self {
            ScoreEvent::BadBlock { reason } => reason.weight(),
            ScoreEvent::StaleTip => WEIGHT_STALE_TIP,
            ScoreEvent::Timeout => WEIGHT_TIMEOUT,
            ScoreEvent::TxRateExcess => WEIGHT_TX_RATE_EXCESS,
            ScoreEvent::VouchRateExcess => WEIGHT_TX_RATE_EXCESS,
            ScoreEvent::ContradictedAnnouncements => WEIGHT_CONTRADICTION,
            ScoreEvent::GoodBlock => WEIGHT_GOOD_BLOCK,
        }
    }
}

// ---------------- identity, verdicts, errors ----------------

/// Opaque peer identifier assigned by the caller (e.g. a connection tag or a
/// digest of the peer's public key). Fully ordered so eviction tie-breaks are
/// deterministic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(pub u64);

/// Decision handed back after every event and every query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Peer is within an unexpired ban; do not serve, do not request.
    Ban {
        /// Ban expiry (unix seconds, caller-supplied time base).
        until_s: u64,
    },
    /// No active ban but the decayed score is in the distrust band; serve
    /// only what is cheap to verify, and deprioritize requests.
    Throttle,
    /// Neutral or trusted; normal treatment.
    Accept,
}

/// Fail-closed refusals. The only way an event is dropped is a saturated
/// table with no evictable (unbanned) entry — the alternative (silently
/// discarding a ban record) would re-admit a banned peer with fresh score.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScoreError {
    /// Table at `max_peers`, every entry currently banned, new peer refused.
    TableSaturated,
}

impl std::fmt::Display for ScoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScoreError::TableSaturated => {
                write!(f, "peer table saturated with unexpired bans")
            }
        }
    }
}

impl std::error::Error for ScoreError {}

// ---------------- policy ----------------

/// Tunable policy with production defaults. All time values are in the
/// caller's timestamp base (unix seconds).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Decay half-life in seconds. Default 900 (15 min): old sins fade over
    /// hours — a restarted honest client recovers within a session, while a
    /// steady abuser re-crosses thresholds faster than they decay away.
    pub half_life_s: u64,
    /// Score at/below which an event triggers (or extends) a ban.
    /// Default -100: two linkage-class lies, or ten timeouts, or any mix on
    /// the documented weights that sums here, means the peer crossed from
    /// "noisy" into "hostile".
    pub ban_threshold: i64,
    /// Score at/below which the verdict is Throttle. Default -50: one heavy
    /// fault (or several light ones) earns distrust-but-not-exile.
    pub throttle_threshold: i64,
    /// Ban duration in seconds. Default 3600 (1 h): long enough that a
    /// flood of reconnections cannot spin the table, short enough that a
    /// rebooted honest node comes back within an hour.
    pub ban_duration_s: u64,
    /// Maximum tracked peers. Default 256: comfortably above a testnet's
    /// honest peer fan-in, small enough that the table is trivially bounded.
    pub max_peers: usize,
    /// Per-peer ring memory of last scored events. Default 16: enough to
    /// audit a ban decision after the fact, bounded per peer.
    pub event_memory: usize,
    /// Score clamp floor. Default -200: four heavy-fault steps past the ban
    /// threshold saturate; deeper debt is meaningless since decay halves it
    /// back quickly.
    pub score_floor: i64,
    /// Score clamp ceiling. Default 100: credit cannot be banked into a
    /// license to misbehave.
    pub score_ceil: i64,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            half_life_s: 900,
            ban_threshold: -100,
            throttle_threshold: -50,
            ban_duration_s: 3_600,
            max_peers: 256,
            event_memory: 16,
            score_floor: -200,
            score_ceil: 100,
        }
    }
}

// ---------------- internal state ----------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    /// Stored score as of `last_update` (decay is lazy from this stamp).
    score: i64,
    /// Timestamp the score was last written (decay base).
    last_update: u64,
    /// Timestamp the peer was last observed (eviction base).
    last_seen: u64,
    /// Ban expiry; 0 means never banned (expired bans compare naturally).
    ban_until: u64,
    /// Bounded ring of the last scored events, oldest first.
    events: VecDeque<(ScoreEvent, u64)>,
}

impl Entry {
    fn fresh(now_s: u64) -> Entry {
        Entry {
            score: 0,
            last_update: now_s,
            last_seen: now_s,
            ban_until: 0,
            events: VecDeque::new(),
        }
    }
}

/// Pure peer scoring and ban decision table. See the module docs for the
/// score/decay/ban/eviction model. Deterministic: all time comes in as
/// parameters; there is no clock, network, lock, or I/O in this type.
#[derive(Clone, Debug)]
pub struct PeerScore {
    policy: Policy,
    table: HashMap<PeerId, Entry>,
}

impl PeerScore {
    /// Table with the default policy.
    pub fn new() -> PeerScore {
        PeerScore::with_policy(Policy::default())
    }

    /// Table with an explicit policy. A `half_life_s` of 0 disables decay
    /// entirely (documented testing/audit mode; scores then persist verbatim).
    pub fn with_policy(policy: Policy) -> PeerScore {
        PeerScore {
            policy,
            table: HashMap::new(),
        }
    }

    /// Number of tracked peers (bounded by `Policy::max_peers`).
    pub fn peer_count(&self) -> usize {
        self.table.len()
    }

    /// True when nothing is tracked.
    pub fn is_empty(&self) -> bool {
        self.table.is_empty()
    }

    /// Record one scored event and return the resulting verdict. This is the
    /// only way scores change (plus `touch` for presence). `now_s` is the
    /// caller's timestamp for the event.
    pub fn apply(
        &mut self,
        peer: PeerId,
        event: ScoreEvent,
        now_s: u64,
    ) -> Result<Verdict, ScoreError> {
        let delta = event.delta();
        self.ensure_slot(peer, now_s)?;
        // Field-disjoint borrows from here on: `entry` mutably borrows the
        // table entry, policy reads touch the (disjoint) policy field.
        let entry = self.table.get_mut(&peer).expect("slot ensured");
        // Lazy decay to `now_s`, then apply the delta and clamp.
        let elapsed = now_s.saturating_sub(entry.last_update);
        let score = decayed_score(entry.score, elapsed, self.policy.half_life_s);
        entry.score = (score + delta).clamp(self.policy.score_floor, self.policy.score_ceil);
        entry.last_update = now_s;
        entry.last_seen = now_s;
        // Crossing (or sitting below) the ban threshold triggers or extends
        // the ban. Extension keeps the LONGER of the old and new expiries,
        // so faults inside a ban can only push it out, never pull it in.
        if entry.score <= self.policy.ban_threshold {
            let until = now_s.saturating_add(self.policy.ban_duration_s);
            entry.ban_until = entry.ban_until.max(until);
        }
        // Bounded event memory: drop the oldest beyond the cap.
        entry.events.push_back((event, now_s));
        while entry.events.len() > self.policy.event_memory {
            entry.events.pop_front();
        }
        Ok(verdict_of(&self.policy, entry, now_s))
    }

    /// Record bare presence (no score change beyond lazy decay). Refreshes
    /// the eviction clock (`last_seen`) and returns the current verdict.
    pub fn touch(&mut self, peer: PeerId, now_s: u64) -> Result<Verdict, ScoreError> {
        self.ensure_slot(peer, now_s)?;
        let entry = self.table.get_mut(&peer).expect("slot ensured");
        let elapsed = now_s.saturating_sub(entry.last_update);
        entry.score = decayed_score(entry.score, elapsed, self.policy.half_life_s);
        entry.last_update = now_s;
        entry.last_seen = now_s;
        Ok(verdict_of(&self.policy, entry, now_s))
    }

    /// Current verdict for `peer` at `now_s` without recording anything.
    /// Unknown peers are neutral: `Verdict::Accept`.
    pub fn verdict_at(&self, peer: PeerId, now_s: u64) -> Verdict {
        match self.table.get(&peer) {
            Some(entry) => verdict_of(&self.policy, entry, now_s),
            None => Verdict::Accept,
        }
    }

    /// Decayed score at `now_s` without recording anything. `None` for an
    /// unknown peer (distinguishes "never seen" from "decayed to zero").
    pub fn score_at(&self, peer: PeerId, now_s: u64) -> Option<i64> {
        let entry = self.table.get(&peer)?;
        let elapsed = now_s.saturating_sub(entry.last_update);
        Some(decayed_score(entry.score, elapsed, self.policy.half_life_s))
    }

    /// Active ban expiry at `now_s`: `Some(until)` while the ban is
    /// unexpired, `None` once expired or never banned.
    pub fn ban_until_at(&self, peer: PeerId, now_s: u64) -> Option<u64> {
        let until = self.table.get(&peer)?.ban_until;
        (until > now_s).then_some(until)
    }

    /// Copy of the bounded event ring for `peer`, oldest first, as
    /// `(event, timestamp)`. `None` for an unknown peer.
    pub fn recent_events(&self, peer: PeerId) -> Option<Vec<(ScoreEvent, u64)>> {
        Some(self.table.get(&peer)?.events.iter().cloned().collect())
    }

    // ---------------- internals ----------------

    /// Ensure an entry exists for `peer`, evicting on capacity per the
    /// documented rule: least-recently-seen entry that is NOT currently
    /// banned wins; if no such entry exists the request is refused
    /// (`TableSaturated`). The mutable borrow ends when this returns.
    fn ensure_slot(&mut self, peer: PeerId, now_s: u64) -> Result<(), ScoreError> {
        if !self.table.contains_key(&peer) && self.table.len() >= self.policy.max_peers {
            let victim = self
                .table
                .iter()
                .filter(|(_, e)| e.ban_until <= now_s)
                .min_by_key(|(id, e)| (e.last_seen, **id))
                .map(|(id, _)| *id);
            match victim {
                Some(v) => {
                    self.table.remove(&v);
                }
                None => return Err(ScoreError::TableSaturated),
            }
        }
        self.table.entry(peer).or_insert_with(|| Entry::fresh(now_s));
        Ok(())
    }
}

/// Verdict for a stored entry at `now_s`: active ban dominates, then the
/// throttle band on the lazily decayed score, else accept. A free function
/// over `&Policy` so callers can hold a `&mut Entry` alongside policy reads.
fn verdict_of(policy: &Policy, entry: &Entry, now_s: u64) -> Verdict {
    if entry.ban_until > now_s {
        return Verdict::Ban {
            until_s: entry.ban_until,
        };
    }
    let elapsed = now_s.saturating_sub(entry.last_update);
    let score = decayed_score(entry.score, elapsed, policy.half_life_s);
    if score <= policy.throttle_threshold {
        Verdict::Throttle
    } else {
        Verdict::Accept
    }
}

impl Default for PeerScore {
    fn default() -> Self {
        PeerScore::new()
    }
}

/// Exact power-of-two exponential decay toward neutral (0). After
/// `k = elapsed / half_life` whole half-lives the deviation is `score / 2^k`
/// (integer division truncating toward zero, i.e. rounding toward neutral by
/// less than one point per step). `k` is capped at 62 — at that point any
/// clamped score divides to 0 anyway. `half_life == 0` disables decay
/// (scores persist verbatim); a clock regression (`elapsed == 0`) is treated
/// as no decay rather than a negative or panicked computation.
fn decayed_score(score: i64, elapsed_s: u64, half_life_s: u64) -> i64 {
    if score == 0 || half_life_s == 0 {
        return score;
    }
    let k = (elapsed_s / half_life_s).min(62) as u32;
    score / (1i64 << k)
}
