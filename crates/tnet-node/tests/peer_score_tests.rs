// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! E4 peer scoring/ban decision core tests (module-first).
//!
//! tnet-node has no lib target (`autobins = false`), so the module under test
//! is included by path — the standard module-first compile surface, identical
//! to how the node binary will wire it later.
//!
//! Hermetic and deterministic: no sockets, no files, no clock reads. Every
//! scenario drives fixed unix-second timestamps through the API and asserts
//! exact scores, verdicts and ban expiries (the decay math is exact integer
//! division, so every number below is hand-computable).

#[path = "../src/peer_score.rs"]
mod peer_score;

use peer_score::{
    BadBlockReason, PeerId, PeerScore, Policy, ScoreError, ScoreEvent, Verdict,
    WEIGHT_CONTRADICTION, WEIGHT_GOOD_BLOCK, WEIGHT_STALE_TIP, WEIGHT_TIMEOUT,
};

// ---------------- helpers ----------------

/// Default policy with the two sizing knobs exposed; all other knobs stay at
/// production defaults (half-life 900 s, ban at -100, throttle at -50, ban
/// for 3600 s, clamp [-200, 100]).
fn policy(max_peers: usize, event_memory: usize) -> Policy {
    Policy {
        max_peers,
        event_memory,
        ..Policy::default()
    }
}

fn bad(reason: BadBlockReason) -> ScoreEvent {
    ScoreEvent::BadBlock { reason }
}

/// Fixed base timestamp for most scenarios (unix seconds).
const T0: u64 = 1_000;

// ---------------- score arithmetic ----------------

#[test]
fn score_rise_and_fall_exact() {
    let mut ps = PeerScore::new();
    let p = PeerId(1);
    // Two timeouts then two good blocks, all at the same instant (no decay).
    assert_eq!(ps.apply(p, ScoreEvent::Timeout, T0), Ok(Verdict::Accept));
    assert_eq!(ps.score_at(p, T0), Some(-10));
    assert_eq!(ps.apply(p, ScoreEvent::Timeout, T0), Ok(Verdict::Accept));
    assert_eq!(ps.score_at(p, T0), Some(-20));
    assert_eq!(ps.apply(p, ScoreEvent::GoodBlock, T0), Ok(Verdict::Accept));
    assert_eq!(ps.score_at(p, T0), Some(-15));
    assert_eq!(ps.apply(p, ScoreEvent::GoodBlock, T0), Ok(Verdict::Accept));
    assert_eq!(ps.score_at(p, T0), Some(-10));
    // One documented weight each: re-derive from the constants.
    assert_eq!(
        2 * WEIGHT_TIMEOUT + 2 * WEIGHT_GOOD_BLOCK,
        ps.score_at(p, T0).expect("tracked")
    );
    // Two more good blocks climb back to exactly neutral.
    ps.apply(p, ScoreEvent::GoodBlock, T0).expect("ok");
    assert_eq!(ps.apply(p, ScoreEvent::GoodBlock, T0), Ok(Verdict::Accept));
    assert_eq!(ps.score_at(p, T0), Some(0));
}

#[test]
fn event_weights_exact() {
    let mut ps = PeerScore::new();
    let a = PeerId(10);
    let b = PeerId(11);
    let c = PeerId(12);
    let d = PeerId(13);
    let e = PeerId(14);
    // One peer per signal class, all at T0; each score equals its weight.
    ps.apply(a, ScoreEvent::StaleTip, T0).expect("ok");
    ps.apply(b, ScoreEvent::Timeout, T0).expect("ok");
    ps.apply(c, ScoreEvent::ContradictedAnnouncements, T0)
        .expect("ok");
    ps.apply(d, ScoreEvent::GoodBlock, T0).expect("ok");
    ps.apply(e, bad(BadBlockReason::BodyRootMismatch), T0)
        .expect("ok");
    assert_eq!(ps.score_at(a, T0), Some(WEIGHT_STALE_TIP));
    assert_eq!(ps.score_at(b, T0), Some(WEIGHT_TIMEOUT));
    assert_eq!(ps.score_at(c, T0), Some(WEIGHT_CONTRADICTION));
    assert_eq!(ps.score_at(d, T0), Some(WEIGHT_GOOD_BLOCK));
    assert_eq!(ps.score_at(e, T0), Some(-45));
    // Bad-block classes carry their typed weights.
    let f = PeerId(15);
    ps.apply(f, bad(BadBlockReason::MalformedHeader), T0).expect("ok");
    assert_eq!(ps.score_at(f, T0), Some(-30));
    ps.apply(f, bad(BadBlockReason::LinkageBreak), T0).expect("ok");
    assert_eq!(ps.score_at(f, T0), Some(-80));
}

// ---------------- decay math ----------------

#[test]
fn decay_math_exact_at_known_elapsed() {
    let mut ps = PeerScore::new();
    let p = PeerId(1);
    // -40 at T0; half-life 900 s so each whole half-life halves the deviation.
    ps.apply(p, bad(BadBlockReason::PowTargetMiss), T0).expect("ok");
    assert_eq!(ps.score_at(p, T0), Some(-40));
    assert_eq!(ps.score_at(p, T0 + 900), Some(-20)); // k=1
    assert_eq!(ps.score_at(p, T0 + 1800), Some(-10)); // k=2
    assert_eq!(ps.score_at(p, T0 + 2700), Some(-5)); // k=3
    // Partial half-life rounds DOWN to the whole half-life below it.
    assert_eq!(ps.score_at(p, T0 + 2699), Some(-10)); // k=2 still
    // Positive deviation decays identically (truncation toward zero).
    let q = PeerId(2);
    for _ in 0..8 {
        ps.apply(q, ScoreEvent::GoodBlock, T0).expect("ok");
    }
    assert_eq!(ps.score_at(q, T0), Some(40));
    assert_eq!(ps.score_at(q, T0 + 900), Some(20)); // k=1
    assert_eq!(ps.score_at(q, T0 + 1800), Some(10)); // k=2
    // Deep floor decays to neutral: -200 after 62 half-lives is 0.
    let r = PeerId(3);
    for _ in 0..5 {
        ps.apply(r, bad(BadBlockReason::LinkageBreak), T0).expect("ok");
    }
    assert_eq!(ps.score_at(r, T0), Some(-200)); // clamped floor
    assert_eq!(ps.score_at(r, T0 + 62 * 900), Some(0));
}

#[test]
fn zero_half_life_disables_decay() {
    let mut ps = PeerScore::with_policy(Policy {
        half_life_s: 0,
        ..Policy::default()
    });
    let p = PeerId(1);
    ps.apply(p, bad(BadBlockReason::PowTargetMiss), T0).expect("ok");
    // Auditing mode: the score persists verbatim no matter the elapsed time.
    assert_eq!(ps.score_at(p, T0 + 100_000), Some(-40));
}

// ---------------- ban: crossing, expiry, re-ban ----------------

#[test]
fn ban_threshold_crossing_and_expiry() {
    let mut ps = PeerScore::new();
    let p = PeerId(1);
    // One linkage break is -50: throttle band, no ban.
    assert_eq!(
        ps.apply(p, bad(BadBlockReason::LinkageBreak), T0),
        Ok(Verdict::Throttle)
    );
    // Second one lands exactly on -100: ban for the default 3600 s.
    assert_eq!(
        ps.apply(p, bad(BadBlockReason::LinkageBreak), T0),
        Ok(Verdict::Ban {
            until_s: T0 + 3_600
        })
    );
    // One second before expiry the ban still dominates.
    assert_eq!(
        ps.verdict_at(p, T0 + 3_599),
        Verdict::Ban {
            until_s: T0 + 3_600
        }
    );
    assert_eq!(ps.ban_until_at(p, T0 + 3_599), Some(T0 + 3_600));
    // At the expiry timestamp (strictly `until > now`) the peer is admissible
    // again: -100 decayed for 4 half-lives is -100/16 = -6, above throttle.
    assert_eq!(ps.verdict_at(p, T0 + 3_600), Verdict::Accept);
    assert_eq!(ps.ban_until_at(p, T0 + 3_600), None);
    assert_eq!(ps.score_at(p, T0 + 3_600), Some(-6));
}

#[test]
fn reban_extends_while_banned() {
    let mut ps = PeerScore::new();
    let p = PeerId(1);
    ps.apply(p, bad(BadBlockReason::LinkageBreak), T0).expect("ok");
    assert_eq!(
        ps.apply(p, bad(BadBlockReason::LinkageBreak), T0),
        Ok(Verdict::Ban {
            until_s: T0 + 3_600
        })
    );
    // A further fault one half-life in: score -50 -50 = -100 re-crosses the
    // threshold; the new expiry (T0+1000+3600 = 5600) beats the old (4600),
    // so the ban is EXTENDED, never shortened.
    assert_eq!(
        ps.apply(p, bad(BadBlockReason::LinkageBreak), T0 + 1_000),
        Ok(Verdict::Ban {
            until_s: T0 + 1_000 + 3_600
        })
    );
    // Still banned one second before the extended expiry; at the expiry
    // timestamp itself the ban is over (strict `until > now`).
    assert_eq!(
        ps.verdict_at(p, T0 + 4_599),
        Verdict::Ban {
            until_s: T0 + 4_600
        }
    );
    assert_eq!(ps.verdict_at(p, T0 + 4_600), Verdict::Accept);
}

#[test]
fn reban_after_expiry_needs_fresh_faults() {
    let mut ps = PeerScore::new();
    let p = PeerId(1);
    ps.apply(p, bad(BadBlockReason::LinkageBreak), T0).expect("ok");
    ps.apply(p, bad(BadBlockReason::LinkageBreak), T0).expect("ok"); // ban to 4600
    // After expiry the score is only decayed (-6), not reset. One more heavy
    // fault at 4700: -6 -50 = -56 -> throttle, NOT a ban.
    assert_eq!(
        ps.apply(p, bad(BadBlockReason::LinkageBreak), T0 + 3_700),
        Ok(Verdict::Throttle)
    );
    assert_eq!(ps.score_at(p, T0 + 3_700), Some(-56));
    // A second one crosses the threshold again: -106 <= -100 -> fresh ban.
    assert_eq!(
        ps.apply(p, bad(BadBlockReason::LinkageBreak), T0 + 3_700),
        Ok(Verdict::Ban {
            until_s: T0 + 3_700 + 3_600
        })
    );
}

// ---------------- bounded state ----------------

#[test]
fn table_cap_evicts_least_recently_seen_in_order() {
    let mut ps = PeerScore::with_policy(policy(3, 16));
    ps.touch(PeerId(1), 100).expect("ok");
    ps.touch(PeerId(2), 200).expect("ok");
    ps.touch(PeerId(3), 300).expect("ok");
    // Fourth peer at capacity: peer 1 (last seen at 100) is evicted.
    ps.touch(PeerId(4), 400).expect("ok");
    assert_eq!(ps.peer_count(), 3);
    assert_eq!(ps.score_at(PeerId(1), 400), None);
    assert_eq!(ps.score_at(PeerId(2), 400), Some(0));
    assert_eq!(ps.score_at(PeerId(3), 400), Some(0));
    assert_eq!(ps.score_at(PeerId(4), 400), Some(0));
    // Refreshing peer 2 makes peer 3 the least recently seen.
    ps.touch(PeerId(2), 500).expect("ok");
    ps.touch(PeerId(5), 600).expect("ok");
    assert_eq!(ps.score_at(PeerId(3), 600), None);
    assert_eq!(ps.score_at(PeerId(2), 600), Some(0));
    // Exact last_seen tie breaks to the LOWER peer id (deterministic).
    let mut ps = PeerScore::with_policy(policy(3, 16));
    ps.touch(PeerId(9), 100).expect("ok");
    ps.touch(PeerId(4), 100).expect("ok");
    ps.touch(PeerId(7), 300).expect("ok");
    ps.touch(PeerId(8), 400).expect("ok");
    assert_eq!(ps.score_at(PeerId(4), 400), None);
    assert_eq!(ps.score_at(PeerId(9), 400), Some(0));
}

#[test]
fn banned_peer_survives_eviction_until_expiry() {
    let mut ps = PeerScore::with_policy(policy(2, 16));
    ps.apply(PeerId(1), bad(BadBlockReason::LinkageBreak), 1_000)
        .expect("ok");
    ps.apply(PeerId(1), bad(BadBlockReason::LinkageBreak), 1_000)
        .expect("ok"); // banned until 4600
    ps.touch(PeerId(2), 2_000).expect("ok");
    // Peer 3 arrives while peer 1 is banned: peer 2 is the only evictable
    // (unbanned) entry, so the ban record must survive. The stored -100 is
    // reported decayed lazily: 2000 s elapsed = 2 half-lives = -25.
    ps.touch(PeerId(3), 3_000).expect("ok");
    assert_eq!(ps.score_at(PeerId(2), 3_000), None);
    assert_eq!(ps.score_at(PeerId(1), 3_000), Some(-25));
    assert_eq!(
        ps.verdict_at(PeerId(1), 3_000),
        Verdict::Ban {
            until_s: 4_600
        }
    );
    // Peer 4: peer 1 is still banned, so peer 3 goes. The debt is now 3
    // half-lives deep: -100/8 = -12.
    ps.touch(PeerId(4), 4_000).expect("ok");
    assert_eq!(ps.score_at(PeerId(3), 4_000), None);
    assert_eq!(ps.score_at(PeerId(1), 4_000), Some(-12));
    // After expiry the ban no longer shields the entry: peer 5 evicts the
    // long-unseen (now unbanned) peer 1.
    ps.touch(PeerId(5), 4_601).expect("ok");
    assert_eq!(ps.score_at(PeerId(1), 4_601), None);
}

#[test]
fn saturated_table_refuses_new_peer_fail_closed() {
    let mut ps = PeerScore::with_policy(policy(2, 16));
    ps.apply(PeerId(1), bad(BadBlockReason::LinkageBreak), 1_000)
        .expect("ok");
    ps.apply(PeerId(1), bad(BadBlockReason::LinkageBreak), 1_000)
        .expect("ok"); // ban until 4600
    ps.apply(PeerId(2), bad(BadBlockReason::LinkageBreak), 1_100)
        .expect("ok");
    ps.apply(PeerId(2), bad(BadBlockReason::LinkageBreak), 1_100)
        .expect("ok"); // ban until 4700
    // Table full and every entry banned: a new peer is REFUSED, not admitted
    // by discarding a ban record.
    assert_eq!(
        ps.apply(PeerId(3), ScoreEvent::GoodBlock, 1_200),
        Err(ScoreError::TableSaturated)
    );
    assert_eq!(ps.peer_count(), 2);
    assert_eq!(
        ps.verdict_at(PeerId(1), 1_200),
        Verdict::Ban {
            until_s: 4_600
        }
    );
    // Once the earlier ban expires there is an evictable slot again.
    assert!(ps.touch(PeerId(3), 4_601).is_ok());
    assert_eq!(ps.score_at(PeerId(1), 4_601), None);
}

#[test]
fn event_memory_is_bounded_ring() {
    let mut ps = PeerScore::with_policy(policy(256, 4));
    let p = PeerId(1);
    for ts in [100u64, 110, 120, 130, 140, 150] {
        ps.apply(p, ScoreEvent::Timeout, ts).expect("ok");
    }
    // Only the LAST four events are retained, oldest first, with timestamps.
    assert_eq!(
        ps.recent_events(p),
        Some(vec![
            (ScoreEvent::Timeout, 120),
            (ScoreEvent::Timeout, 130),
            (ScoreEvent::Timeout, 140),
            (ScoreEvent::Timeout, 150),
        ])
    );
    // Six timeouts = -60, inside the throttle band.
    assert_eq!(ps.verdict_at(p, 150), Verdict::Throttle);
    assert_eq!(ps.recent_events(PeerId(2)), None);
}

// ---------------- adversarial isolation ----------------

#[test]
fn repeated_bad_blocks_ban_one_peer_and_not_another() {
    let mut ps = PeerScore::new();
    let bad_peer = PeerId(66);
    let good_peer = PeerId(67);
    // The hostile peer hammers false-work blocks; verdicts escalate
    // Accept -> Accept (-40) -> Throttle (-80) -> Ban (-120).
    assert_eq!(
        ps.apply(bad_peer, bad(BadBlockReason::PowTargetMiss), 1_000),
        Ok(Verdict::Accept)
    );
    assert_eq!(
        ps.apply(bad_peer, bad(BadBlockReason::PowTargetMiss), 1_010),
        Ok(Verdict::Throttle)
    );
    assert_eq!(
        ps.apply(bad_peer, bad(BadBlockReason::PowTargetMiss), 1_020),
        Ok(Verdict::Ban {
            until_s: 4_620
        })
    );
    assert_eq!(ps.score_at(bad_peer, 1_020), Some(-120));
    // The honest peer is untouched: three good blocks, always accepted.
    for ts in [1_000u64, 1_010, 1_020] {
        assert_eq!(
            ps.apply(good_peer, ScoreEvent::GoodBlock, ts),
            Ok(Verdict::Accept)
        );
    }
    assert_eq!(ps.score_at(good_peer, 1_020), Some(15));
    // Long after the ban expired: the hostile peer's debt decayed to
    // -120/16 = -7 (elapsed 3980 s, 4 whole half-lives) so it is admissible
    // but on notice; the good peer's credit decayed 15/16 -> 0 (documented
    // truncation toward zero on the positive side too).
    assert_eq!(ps.verdict_at(bad_peer, 5_000), Verdict::Accept);
    assert_eq!(ps.score_at(bad_peer, 5_000), Some(-7));
    assert_eq!(ps.verdict_at(good_peer, 5_000), Verdict::Accept);
    assert_eq!(ps.score_at(good_peer, 5_000), Some(0));
}

#[test]
fn unknown_peer_is_neutral_and_queries_fail_soft() {
    let ps = PeerScore::new();
    let ghost = PeerId(999);
    assert_eq!(ps.verdict_at(ghost, T0), Verdict::Accept);
    assert_eq!(ps.score_at(ghost, T0), None);
    assert_eq!(ps.ban_until_at(ghost, T0), None);
    assert_eq!(ps.recent_events(ghost), None);
    assert!(ps.is_empty());
    assert_eq!(ps.peer_count(), 0);
}
