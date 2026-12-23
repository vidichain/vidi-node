// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.

//! B-prune hotfix pins (owner-approved option C, 2026-12-23): the
//! cold-start seal-vote alive filter over the verifier draw plan and the
//! amended anti-collapse valve.
//!
//! Semantics under test:
//! 1. `alive(addr)` = the address cast a VALID (`ok`) seal vote carried by
//!    some committed block with height in `[h - K, h)`,
//!    `K = SEAL_VOTE_ALIVE_WINDOW = 128` (code constant, no env).
//! 2. The draw plan prunes its candidate table to the alive set (the
//!    prune valve only ever TIGHTENS the table, never widens it back).
//! 3. A filtered pool below `GATE1_POOL_FLOOR_MIN` (= 2) takes the
//!    WHOLESALE fallback exit — the same legacy arm the eligible<3
//!    trigger shares — never a full-pool draw.
//! 4. Below the draw pin the whole filter is inert: plans stay
//!    byte-identical with and without a wired window.
//! 5. PERMANENT NEW-LEG LOCKOUT (accepted for tonight's emergency): a leg
//!    with no window vote is never drawn, so it can never vote — an
//!    offline leg (> K blocks) is culled with no automatic path back; a
//!    brand-new validator can never join the draw. Revival / admission is
//!    a tracked follow-up design item.

use std::collections::BTreeSet;

use tnet_core::state_v03::{StateV03, VerifierDraw};
use tnet_core::v03::{
    addr_bytes_of_pk, committee_size_for, gate1_pool_floor_ok, quorum_for,
    seal_vote_alive_set, BlockV03, BodyV03, GATE1_POOL_FLOOR_MIN, HeaderV03, SealVoteV03,
    SEAL_VOTE_ALIVE_WINDOW, VERIFY_DRAW_HEIGHT, VERIFY_SEAL_QUORUM, VERIFIER_MIN_LOCK,
};

/// Armed world: strictly above the shipped draw pin.
const DRAW_PIN: u64 = match VERIFY_DRAW_HEIGHT {
    Some(v) => v,
    None => 0,
};
const H_ARMED: u64 = DRAW_PIN + 10;
/// Pre-pin world: strictly below the draw pin.
const H_BELOW: u64 = DRAW_PIN - 1;
const FLOOR: u128 = VERIFIER_MIN_LOCK as u128;
const DUMMY_PREV: [u8; 32] = [0xA5; 32];

/// Fixture legs are REAL keypairs: the alive predicate's signer identity
/// is the pure `addr_bytes_of_pk(pk)` rule, so every leg's chain address
/// is derived from its own key (one impl with the node).
fn leg_keys(tag: u32) -> (Vec<u8>, Vec<u8>) {
    tnet_core::keys::keypair_from_seed(&[tag as u8; 32])
}

fn leg_addr(tag: u32) -> [u8; 33] {
    let (_, pk) = leg_keys(tag);
    addr_bytes_of_pk(&pk)
}

/// A locked fixture: every actor holds `VERIFIER_MIN_LOCK`, aged past
/// `LOCK_AGE_MIN` via `locked_since = 0` — the age arm passes for every
/// fixture leg. The duty log stays EMPTY (the h=6000 activation reality:
/// the gate-1 duty face arms over no history, `d = 0` keeps every leg,
/// so the B-prune alive filter is the only armed cull).
fn locked_state(actors: usize) -> StateV03 {
    let mut st = StateV03::default();
    for tag in 0..actors as u32 {
        st.locked.insert(leg_addr(tag), VERIFIER_MIN_LOCK);
        st.locked_since.insert(leg_addr(tag), 0);
    }
    st
}

/// A minimal chain block carrying exactly the given seal votes — the
/// only fields [`seal_vote_alive_set`] reads are `header.height` and
/// `body.seal_votes` (`pk` signer identity + `ok`).
fn vote_block(height: u64, votes: Vec<SealVoteV03>) -> BlockV03 {
    BlockV03 {
        header: HeaderV03 {
            height,
            prev: [0u8; 32],
            ts: 0,
            bits: 0,
            unit: tnet_core::v03::UnitV03 {
                seed: [0u8; 32],
                nonce: 0,
                prompt_sha: [0u8; 32],
                toks: vec![],
                logits_digest: [0u8; 32],
                pow_digest: [0u8; 32],
            },
            miner: [0u8; 33],
            tx_count: 0,
            tx_root: [0u8; 32],
            state_root: None,
            seals_count: 0,
            seals_root: [0u8; 32],
            vouches_count: 0,
            vouches_root: [0u8; 32],
            base_fee: 0,
            fee_burned: 0,
        },
        body: BodyV03 {
            txs: vec![],
            seals: vec![],
            vouches: vec![],
            service_vouches: vec![],
            seal_votes: votes,
        },
    }
}

/// A zero-field vote face cast by leg `tag`'s key at `height` — the
/// signer identity is `addr_bytes_of_pk(pk)` (the pure rule), `ok` marks
/// a valid verdict.
fn vote_for(tag: u32, height: u64, ok: bool) -> SealVoteV03 {
    let (_, pk) = leg_keys(tag);
    SealVoteV03 {
        pk,
        seed: [0u8; 32],
        nonce: 0,
        height,
        miner: [0u8; 33],
        ok,
        toks: [0; 4],
        logits_digest: [0u8; 32],
        pow_digest: [0u8; 32],
        prompt_sha: [0u8; 32],
        extras: vec![],
        duration_ms: 0,
        sig: vec![],
    }
}

/// The draw plan at `H_ARMED` with explicit flat floors (the ladder carry
/// face the transition steps is not under test here).
fn plan_at(st: &StateV03, h: u64, alive: Option<&BTreeSet<[u8; 33]>>) -> VerifierDraw {
    st.verifier_draw_plan_from(
        &DUMMY_PREV,
        h,
        tnet_core::v03::VERIFIER_MIN_LOCK_HEIGHT,
        VERIFY_DRAW_HEIGHT,
        None,
        FLOOR,
        FLOOR,
        alive,
    )
    .expect("draw plan")
}

// ---------------------------------------------------------------------------
// 1. the alive predicate: window edges, ok-face, determinism
// ---------------------------------------------------------------------------

#[test]
fn alive_set_window_edges_and_ok_face() {
    let lo = H_ARMED - SEAL_VOTE_ALIVE_WINDOW;
    let in_edge = vote_block(lo, vec![vote_for(1, lo, true)]);
    let in_recent = vote_block(H_ARMED - 1, vec![vote_for(2, H_ARMED - 1, true)]);
    let out_edge = vote_block(lo - 1, vec![vote_for(3, lo - 1, true)]);
    let rejected = vote_block(H_ARMED - 2, vec![vote_for(4, H_ARMED - 2, false)]);
    let blocks = vec![in_edge, in_recent, out_edge, rejected];
    let alive = seal_vote_alive_set(blocks.iter(), H_ARMED);
    // heights exactly at h-K (inclusive lower edge) and h-1 are alive;
    // h-K-1 is out; a carried rejection verdict is not service evidence
    assert_eq!(alive.len(), 2, "exactly the two in-window ok voters");
    assert!(alive.contains(&leg_addr(1)), "vote at exactly h-K is alive");
    assert!(alive.contains(&leg_addr(2)), "vote at h-1 is alive");
    assert!(!alive.contains(&leg_addr(3)), "vote below h-K is dead");
    assert!(!alive.contains(&leg_addr(4)), "ok=false is not service");
    // determinism: the same window yields the same set
    let again = seal_vote_alive_set(blocks.iter(), H_ARMED);
    assert_eq!(alive, again);
}

// ---------------------------------------------------------------------------
// 2. the mixed-pool draw: 36 dead + 3 alive -> n=3, q=2, one deterministic set
// ---------------------------------------------------------------------------

#[test]
fn mixed_pool_prunes_to_the_alive_three_deterministically() {
    let st = locked_state(39); // 36 dead + 3 alive
    let alive: BTreeSet<[u8; 33]> = [leg_addr(36), leg_addr(37), leg_addr(38)]
        .into_iter()
        .collect();
    let p1 = plan_at(&st, H_ARMED, Some(&alive));
    let p2 = plan_at(&st, H_ARMED, Some(&alive));
    assert!(!p1.fallback, "a three-leg pool draws, no wholesale fallback");
    assert_eq!(p1.eligible, 39, "the eligible count keeps the full face");
    let drawn = p1.drawn.as_ref().expect("drawn roster");
    assert_eq!(p1.size, 3, "n = min(committee_size_for(39), pool=3)");
    assert_eq!(drawn.len(), 3);
    assert_eq!(p1.required, quorum_for(3), "q = quorum_for(n)");
    assert_eq!(quorum_for(3), 2, "the two-of-three quorum the hotfix buys");
    for a in &alive {
        assert!(drawn.contains(a), "every alive leg is drawn");
    }
    for tag in 0..36u32 {
        assert!(!drawn.contains(&leg_addr(tag)), "dead legs are never drawn");
    }
    // three-node determinism: same inputs, same plan (field-wise — the
    // struct carries no PartialEq derive on purpose)
    assert_eq!(p1.size, p2.size);
    assert_eq!(p1.required, p2.required);
    assert_eq!(p1.eligible, p2.eligible);
    assert_eq!(p1.min_lock, p2.min_lock);
    assert_eq!(p1.fallback, p2.fallback);
    assert_eq!(p1.drawn, p2.drawn);
}

// ---------------------------------------------------------------------------
// 3. the amended valve: 2 passes, 1 falls back wholesale (never full pool)
// ---------------------------------------------------------------------------

#[test]
fn valve_two_leg_pool_draws_two_of_two() {
    let st = locked_state(10);
    let alive: BTreeSet<[u8; 33]> = [leg_addr(0), leg_addr(1)].into_iter().collect();
    let p = plan_at(&st, H_ARMED, Some(&alive));
    assert!(gate1_pool_floor_ok(2), "the amended floor passes a pool of 2");
    assert_eq!(GATE1_POOL_FLOOR_MIN, 2);
    let drawn = p.drawn.as_ref().expect("drawn roster");
    assert_eq!(p.size, 2, "n = min(9, pool=2)");
    assert_eq!(p.required, quorum_for(2), "q = 2");
    assert_eq!(drawn.len(), 2);
    assert!(!p.fallback);
}

#[test]
fn valve_one_leg_pool_takes_the_wholesale_fallback_exit() {
    let st = locked_state(10);
    let alive: BTreeSet<[u8; 33]> = [leg_addr(0)].into_iter().collect();
    let p = plan_at(&st, H_ARMED, Some(&alive));
    // the SAME legacy arm the eligible<3 trigger shares: drawn = None,
    // legacy quorum, fallback verdict true — NEVER a widened full pool
    assert!(p.fallback, "pool below the floor takes the wholesale exit");
    assert!(p.drawn.is_none(), "no roster is drawn from a shrunken pool");
    assert_eq!(p.required, VERIFY_SEAL_QUORUM, "the legacy quorum arm");
    assert_eq!(p.size, 0);
}

#[test]
fn no_alive_wiring_keeps_the_pre_hotfix_pool() {
    let st = locked_state(39);
    let p = plan_at(&st, H_ARMED, None);
    let drawn = p.drawn.as_ref().expect("drawn roster");
    assert_eq!(
        drawn.len(),
        committee_size_for(39),
        "alive = None keeps the unfiltered full-eligible pool"
    );
    assert_eq!(committee_size_for(39), 9);
    assert_eq!(p.required, quorum_for(9));
    assert!(!p.fallback);
}

// ---------------------------------------------------------------------------
// 4. pre-pin byte-identity: the whole filter rides the draw-active gate
// ---------------------------------------------------------------------------

#[test]
fn pre_pin_alive_is_inert_byte_identical() {
    let st = locked_state(39);
    let everyone: BTreeSet<[u8; 33]> = (0..39u32).map(leg_addr).collect();
    let with = plan_at(&st, H_BELOW, Some(&everyone));
    let without = plan_at(&st, H_BELOW, None);
    // below the draw pin the plan ignores the window entirely (field-wise
    // equality — the struct carries no PartialEq derive)
    assert!(with.drawn.is_none() && without.drawn.is_none());
    assert_eq!(with.size, without.size);
    assert_eq!(with.required, without.required);
    assert_eq!(with.eligible, without.eligible);
    assert_eq!(with.min_lock, without.min_lock);
    assert_eq!(with.fallback, without.fallback);
    assert!(with.drawn.is_none());
    assert!(!with.fallback);
    assert_eq!(with.required, VERIFY_SEAL_QUORUM);
}

// ---------------------------------------------------------------------------
// 5. the empty-window cold start at the pin: wholesale fallback, chain lives
// ---------------------------------------------------------------------------

#[test]
fn empty_window_at_the_pin_takes_the_legacy_exit() {
    // h = the pin itself: the window [6000-K, 6000) holds PRE-pin blocks;
    // a fixture with zero window votes (no legacy sealers recorded) must
    // fall back wholesale — the honest legacy beat, never a halt, never a
    // full-pool draw
    let st = locked_state(12);
    let empty: BTreeSet<[u8; 33]> = BTreeSet::new();
    let p = plan_at(&st, VERIFY_DRAW_HEIGHT.unwrap_or(0), Some(&empty));
    assert!(p.fallback);
    assert!(p.drawn.is_none());
    assert_eq!(p.required, VERIFY_SEAL_QUORUM);
}
