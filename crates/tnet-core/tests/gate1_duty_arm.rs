// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.

//! Gate-1 duty-arm ARMED-FACE pins (DEAD-LEG-DESIGN §9 tests 7/3/1/2/4/5/6,
//! TDD order 7 → 3 → 1/2/4/5 → 6).
//!
//! compile-pending: lands with the gate-1 duty arm. This file pins the
//! PLANNED post-arm API, so it CANNOT compile on the pre-arm tree — that
//! is the accepted TDD-inversion state, same convention as
//! `tests/p1c_ladder_pins.rs`. It runs the moment the duty arm fuses,
//! against the public API only.
//!
//! # Planned seams this file pins (design v3 `577c290e` §5, base
//! wf-draw-plan1@8d75868; line numbers per doc 137 — symbols are
//! authoritative, numbers drift)
//!
//! | # | seam | 8d75868 location | planned change |
//! |---|---|---|---|
//! | 0 | R1: duty sampling = THREE-arm | v03.rs:599-632 (`stake_gate_roster_eligible_at_floor`, armed call :630), v03.rs:697-741 (`stake_gate_roster_pool_at_floor`, maps call :732-740), state_v03.rs:2794-2798 | the two roster faces pass `duty_face = None` ALWAYS (before and after the arm) — the attendance-roster pool never runs the fourth arm |
//! | 1 | `eligible_pred_at_lock` | state_v03.rs:852-866 (three-arm closure, body 861-865) | trailing `duty_face: Option<&DutyFace>` after `locked_since`; body gains the fourth arm; `None` = byte-equivalent legacy closure |
//! | 2 | `eligible_count_at_lock_maps` / `eligible_table_at_lock_maps` | state_v03.rs:874 / :901 | thread `duty_face` into the one closure |
//! | 3 | `eligible_count_at_lock_from` / `eligible_table_at_lock_from` | v03.rs:1213 / state_v03.rs:936 | duty arm armed iff `verify_draw_active_from(VERIFY_DRAW_HEIGHT, h)` (v03.rs:723/:800); pre-arm passes `None` |
//! | 4 | verifier draw surfaces = FOUR-arm | state_v03.rs:1409 (`parent_min_lock_and_eligible`, parent read h-1), :1590 (`verifier_draw_plan_from`), :1013 (`draw_adjudicators_from`, ride h+1), v03.rs:1385/:1434/:1464 (fallback verdicts), :1320 (`MinLockCarry::step_from`), :1496 (alert family) | same duty face + anti-collapse valve (§5#8) |
//! | 5 | vidi-verify replay sync | vidi-verify/crates/vidi-verify/src/main.rs:1167/:1204/:1241 | closure call sites thread `duty_face` |
//!
//! Semantics under test (design §2.1, amended by G5-B 2026-12-23, branch
//! order written into the predicate): `d == 0` keeps (never sampled is no
//! evidence), `w >= 1` keeps (any one vouch/served/relief self-heals), and
//! `d >= 1 && w == 0` culls — a single sampled absence is a death verdict
//! (the sole removal branch). `d`/`w` are the trailing
//! `STAKE_GATE_WINDOW_W` (= 20, v03.rs:467) counts over
//! `st.duty_log`'s drawn/vouched∪served∪relief sets.
//!
//! The two adapter fns below are the ONLY call sites the implementation
//! batch should need to touch if the final signature or the `DutyFace`
//! path differs from this skeleton.

use std::collections::BTreeMap;

use tnet_core::state_v03::{eligible_table_at_lock_from, DutyBlock, DutyFace, StateV03};
use tnet_core::v03::{
    eligible_count_at_lock_from, gate1_duty_face_at, stake_gate_roster_eligible_at_floor,
    stake_gate_roster_pool_at_floor, STAKE_GATE_WINDOW_W, VERIFIER_MIN_LOCK, VERIFY_DRAW_HEIGHT,
};

const FLOOR: u128 = VERIFIER_MIN_LOCK as u128;
/// Armed world: at/above the shipped draw pin the duty branch is live.
const H_ARMED: u64 = match VERIFY_DRAW_HEIGHT {
    Some(v) => v + 100,
    None => 100,
};
/// Pre-pin world: strictly below the draw pin — the duty branch is dead.
const H_BELOW: u64 = match VERIFY_DRAW_HEIGHT {
    Some(v) => v.saturating_sub(1),
    None => 0,
};
/// The committee-minimum fixture size (design §5 #8 test anchor). The
/// ANTI-COLLAPSE FLOOR itself is now [`tnet_core::v03::GATE1_POOL_FLOOR_MIN`]
/// (= 2, B-prune amendment) — see the valve tests at the file tail.
const COMMITTEE_MIN: usize = 3;

fn fx_addr(tag: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    a[1] = tag;
    a
}

/// A locked fixture: every actor holds `VERIFIER_MIN_LOCK`, aged past
/// `LOCK_AGE_MIN` (64, v03.rs:1020) via `locked_since = 0` — the age arm
/// (armed at/above the draw pin) passes for every fixture leg.
fn locked_state(actors: usize) -> StateV03 {
    let mut st = StateV03::default();
    for tag in 0..actors as u8 {
        st.locked.insert(fx_addr(tag), VERIFIER_MIN_LOCK);
        st.locked_since.insert(fx_addr(tag), 0);
    }
    st
}

/// Mark duty history for `addr`: drawn at the `draws` heights just below
/// `h` (all inside the trailing window), vouching at the first `vouches`
/// of them. `draws` must not exceed the window so every entry is live.
fn mark_duty(st: &mut StateV03, addr: [u8; 33], h: u64, draws: u32, vouches: u32) {
    assert!(
        (draws as u64) <= STAKE_GATE_WINDOW_W,
        "fixture draws must fit the trailing window"
    );
    assert!(h >= draws as u64, "fixture heights must stay non-negative");
    for i in 0..draws {
        let hh = h - 1 - i as u64; // h-1 .. h-draws, all inside (h-W, h]
        let mut blk = DutyBlock::default();
        blk.drawn.insert(addr);
        if i < vouches {
            blk.vouched.insert(addr);
        }
        st.duty_log.insert(hh, blk);
    }
}

/// PLANNED (design §5 #2): `DutyFace` = a read-only aggregate of
/// `st.duty_log` and the window constant. Constructor owned by the
/// implementation batch (`DutyFace::new(log, read_h, window)`); the face
/// reads the fixture's own judgment height (the fixtures hug the top of
/// the trailing window).
fn face_of(st: &StateV03, h: u64) -> DutyFace<'_> {
    DutyFace::new(&st.duty_log, h, STAKE_GATE_WINDOW_W)
}

// --- the only two planned-signature call sites (see module header) ---

fn armed_count(st: &StateV03, h: u64, age_gate: bool, face: Option<&DutyFace>) -> usize {
    // Status arm left dormant (dispute `None`) so the duty arm is the
    // only armed branch in these fixtures; `age_gate` rides the draw
    // regime exactly as production callers pass it.
    eligible_count_at_lock_from(None, st, FLOOR, h, age_gate, face)
}

fn armed_table(
    st: &StateV03,
    h: u64,
    age_gate: bool,
    face: Option<&DutyFace>,
) -> BTreeMap<[u8; 33], u64> {
    eligible_table_at_lock_from(st, FLOOR, h, None, age_gate, face)
}

/// The legacy oracle WITHOUT the duty arm (the pre-arm closure, dispute
/// dormant; fixtures age every lock so the age arm passes for all legs):
/// pure floor filtering, re-derived here independently.
fn legacy_oracle(st: &StateV03) -> BTreeMap<[u8; 33], u64> {
    st.locked.clone()
}

/// §9 #7, below-pin face: the production seam — below the draw pin the
/// wrapper's arming line (`verify_draw_active_from(draw_pin, h)`)
/// answers false, so [`gate1_duty_face_at`] stands the duty arm down and
/// the caller hands the core `None`: the legacy closure answers (§6.3 —
/// arm-before-pin is byte-equivalent legacy). The raw core honors a
/// caller-forced `Some` face at any height (the wrapper owns arming) —
/// the inertness guarantee lives at THIS seam.
#[test]
fn below_the_draw_pin_the_face_is_inert_and_answers_the_legacy_closure() {
    let mut st = locked_state(4);
    let dead = fx_addr(0);
    mark_duty(&mut st, dead, H_BELOW, 19, 0); // maximal dead-leg shape
    let face = gate1_duty_face_at(None, &st, FLOOR, H_BELOW, false, H_BELOW);
    assert!(face.is_none());
    assert_eq!(armed_count(&st, H_BELOW, false, None), legacy_oracle(&st).len());
    assert_eq!(armed_table(&st, H_BELOW, false, None), legacy_oracle(&st));
}

/// §9 #7, None face: `duty_face = None` is byte-equivalent to the legacy
/// predicate at EVERY height — the structural zero-diff guarantee of §6.3
/// (arm before the pin, or no face handed in, no difference anywhere).
#[test]
fn duty_face_none_is_byte_equivalent_to_the_legacy_predicate() {
    let mut st = locked_state(4);
    mark_duty(&mut st, fx_addr(0), H_ARMED, 19, 0);
    assert_eq!(armed_count(&st, H_ARMED, true, None), legacy_oracle(&st).len());
    assert_eq!(armed_table(&st, H_ARMED, true, None), legacy_oracle(&st));
}

/// §9 #3 (counterexample): the 19.10%-heavy dead leg is culled from count
/// AND table, and the truth table pins the branch ORDER (design §4.3,
/// G5-B): `d == 0` keeps (never sampled), `w >= 1` keeps (self-heal), and
/// `d >= 1 && w == 0` culls (single sampled absence is a death verdict).
#[test]
fn heavy_dead_leg_is_culled_and_the_exemption_branch_is_unreachable_to_it() {
    // The 19.10% shape: one heavy leg at 8x the floor of three equal peers.
    let mut st = locked_state(4);
    let heavy = fx_addr(0);
    st.locked.insert(heavy, VERIFIER_MIN_LOCK * 8);
    mark_duty(&mut st, heavy, H_ARMED, 19, 0);
    let face = face_of(&st, H_ARMED);
    let want: BTreeMap<[u8; 33], u64> = st
        .locked
        .iter()
        .filter(|&(a, _)| *a != heavy)
        .map(|(a, &amt)| (*a, amt))
        .collect();
    // Culled, and no exemption path can resurrect it.
    assert_eq!(armed_count(&st, H_ARMED, true, Some(&face)), want.len());
    assert_eq!(armed_table(&st, H_ARMED, true, Some(&face)), want);

    // ORDER PIN — d == 0 keeps: a never-sampled leg is kept (no evidence)
    // even while a single sampled absence beside it culls.
    let mut never = locked_state(4);
    mark_duty(&mut never, fx_addr(1), H_ARMED, 1, 0);
    let never_face = face_of(&never, H_ARMED);
    assert_eq!(
        armed_count(&never, H_ARMED, true, Some(&never_face)),
        3
    );
    let never_table = armed_table(&never, H_ARMED, true, Some(&never_face));
    assert!(never_table.contains_key(&fx_addr(0)), "d == 0 keeps");
    assert!(!never_table.contains_key(&fx_addr(1)), "d == 1 culls");

    // ORDER PIN — d >= 1 && w == 0 culls: (d=1, w=0) is CULLED under G5-B
    // (a single sampled absence is a death verdict), exact equality.
    let mut single = locked_state(4);
    mark_duty(&mut single, fx_addr(0), H_ARMED, 1, 0);
    let single_face = face_of(&single, H_ARMED);
    assert_eq!(armed_count(&single, H_ARMED, true, Some(&single_face)), 3);
    let single_table = armed_table(&single, H_ARMED, true, Some(&single_face));
    assert_eq!(single_table.len(), 3);
    assert!(!single_table.contains_key(&fx_addr(0)));

    // ORDER PIN — self-heal branch: (d=2, w=1) is kept.
    let mut healed = locked_state(4);
    mark_duty(&mut healed, fx_addr(0), H_ARMED, 2, 1);
    assert_eq!(
        armed_count(&healed, H_ARMED, true, Some(&face_of(&healed, H_ARMED))),
        legacy_oracle(&healed).len()
    );
}

/// §9 9b (two-surface separation, R1 — doc 137 §3.2): the DUTY SAMPLING
/// faces (`stake_gate_roster_eligible_at_floor` /
/// `stake_gate_roster_pool_at_floor`, called from state_v03.rs:2794-2798)
/// always run the THREE-arm closure (`duty_face = None` at their shared
/// core call sites, before and after the arm). A leg the fourth arm
/// culls from the VERIFIER draw therefore stays in the attendance-roster
/// draw pool, keeps being sampled, and its `d` keeps accumulating —
/// the feedback oscillation (cull → not drawn → window slides →
/// readmit → recull, ~21 heights, 4.13-9.53% simulated dead weight) is
/// structurally dead. Red today on the four-arm half; the roster halves
/// are regression guards that must stay green after the arm fuses.
#[test]
fn culled_leg_stays_in_the_duty_roster_faces_and_d_does_not_reset() {
    let mut st = locked_state(4);
    let dead = fx_addr(0);
    mark_duty(&mut st, dead, H_ARMED, 19, 0);
    let face = face_of(&st, H_ARMED);
    // The VERIFIER draw face (four-arm) culls it from count and table.
    assert_eq!(armed_count(&st, H_ARMED, true, Some(&face)), 3);
    assert!(!armed_table(&st, H_ARMED, true, Some(&face)).contains_key(&dead));
    // The DUTY SAMPLING faces (three-arm core, duty_face = None — R1)
    // keep it: it stays sampleable, so d does NOT reset through absence.
    let pool =
        stake_gate_roster_pool_at_floor(None, None, VERIFY_DRAW_HEIGHT, &st, H_ARMED, FLOOR);
    assert!(pool.contains_key(&dead));
    let roster_count =
        stake_gate_roster_eligible_at_floor(None, None, VERIFY_DRAW_HEIGHT, &st, H_ARMED, FLOOR);
    assert_eq!(roster_count, 4);
}

/// §9 9c (served stays empty in production — doc 137 §4-①): production
/// never writes `served` (genesis.rs:3385 boot replay and :4515 live
/// transition both pass `served: &[]` on this line), so the production
/// `w` face is `vouched` alone. The predicate still reads the
/// vouched∪served union (design §2.1); this test pins that a vouch
/// alone self-heals with every served set empty, and documents the
/// union read with a served-only contrast production never writes
/// (enabling verify duty in `served` is a separate reviewed work item).
#[test]
fn production_served_stays_empty_and_vouch_alone_self_heals() {
    // Production shape: every DutyBlock carries served = ∅; one vouch
    // in the window is enough to keep the leg (w = vouched suffices).
    let mut st = locked_state(4);
    mark_duty(&mut st, fx_addr(0), H_ARMED, 3, 1);
    assert_eq!(armed_count(&st, H_ARMED, true, Some(&face_of(&st, H_ARMED))), 4);
    // Union read (design §2.1): a served-only block would count as
    // attendance too — production never writes it; documents semantics.
    let mut served_only = locked_state(4);
    for i in 0..3u64 {
        let mut blk = DutyBlock::default();
        blk.drawn.insert(fx_addr(0));
        if i == 2 {
            blk.served.insert(fx_addr(0)); // served once, never vouched
        }
        served_only.duty_log.insert(H_ARMED - 1 - i, blk);
    }
    assert_eq!(
        armed_count(&served_only, H_ARMED, true, Some(&face_of(&served_only, H_ARMED))),
        4
    );
}

/// §9 #1: three draws, zero attendance — culled from both the count and
/// the table; effective only in the armed world (h at/above the pin).
#[test]
fn three_draws_zero_attendance_is_culled_from_count_and_table() {
    let mut st = locked_state(4);
    let dead = fx_addr(0);
    mark_duty(&mut st, dead, H_ARMED, 3, 0);
    let face = face_of(&st, H_ARMED);
    assert_eq!(armed_count(&st, H_ARMED, true, Some(&face)), 3);
    let table = armed_table(&st, H_ARMED, true, Some(&face));
    assert!(!table.contains_key(&dead));
    assert_eq!(table.len(), 3);
}

/// §9 #2 (self-heal): the same dead leg with ONE vouched duty block is
/// bit-identical to a fixture that was never marked — any single
/// vouch/served returns the leg to the pool, no extra mechanism.
#[test]
fn one_vouch_self_heals_back_into_the_pool_bit_identically() {
    let healed = {
        let mut st = locked_state(4);
        mark_duty(&mut st, fx_addr(0), H_ARMED, 3, 1);
        st
    };
    let clean = locked_state(4);
    assert_eq!(
        armed_count(&healed, H_ARMED, true, Some(&face_of(&healed, H_ARMED))),
        armed_count(&clean, H_ARMED, true, Some(&face_of(&clean, H_ARMED)))
    );
    assert_eq!(
        armed_table(&healed, H_ARMED, true, Some(&face_of(&healed, H_ARMED))),
        armed_table(&clean, H_ARMED, true, Some(&face_of(&clean, H_ARMED)))
    );
}

/// §9 #4 (G5-B amendment): a single sampled absence (d=1, w=0) IS a death
/// verdict — the leg leaves the count and the table (exact equality).
#[test]
fn single_sample_absence_is_a_death_verdict() {
    let mut st = locked_state(4);
    mark_duty(&mut st, fx_addr(0), H_ARMED, 1, 0);
    let face = face_of(&st, H_ARMED);
    assert_eq!(armed_count(&st, H_ARMED, true, Some(&face)), 3);
    let table = armed_table(&st, H_ARMED, true, Some(&face));
    assert_eq!(table.len(), 3);
    assert!(!table.contains_key(&fx_addr(0)));
}

/// §9 #5: zero samples (d=0) are provisional — the leg stays; cold start
/// keeps every leg until evidence accumulates (design §8.1, the reversed
/// direction vs. the retired duty-active filter).
#[test]
fn zero_samples_are_provisional_and_kept() {
    // Another leg draws; the unmarked leg is never sampled.
    let mut st = locked_state(4);
    mark_duty(&mut st, fx_addr(1), H_ARMED, 3, 0);
    let face = face_of(&st, H_ARMED);
    assert!(armed_table(&st, H_ARMED, true, Some(&face)).contains_key(&fx_addr(0)));
    // And a state with no duty history at all keeps the full pool.
    let empty = locked_state(4);
    assert_eq!(
        armed_count(&empty, H_ARMED, true, Some(&face_of(&empty, H_ARMED))),
        4
    );
}

/// §9 #6 (anti-collapse valve, AMENDED by the B-prune hotfix 2026-12-23):
/// the floor is TWO ([`GATE1_POOL_FLOOR_MIN`]) — a pool of exactly 2
/// KEEPS the duty arm up (the draw proceeds n = min(9, 2), q = 2; the
/// prune valve may only tighten, never widen back), and only a pool
/// below 2 stands the arm down — the draw plan then takes the WHOLESALE
/// fallback exit on its own prune-valve floor (see
/// tests/b6000_prune_tests.rs), never a full-pool draw. The counter face
/// for the fire-once discipline stays with the in-file unit suite.
#[test]
fn pool_floor_amended_two_leg_pool_keeps_the_duty_arm() {
    // Three legs, one dead: the cull leaves exactly 2 >= the amended floor.
    let mut st = locked_state(COMMITTEE_MIN);
    mark_duty(&mut st, fx_addr(0), H_ARMED, 19, 0);
    let face = gate1_duty_face_at(None, &st, FLOOR, H_ARMED, true, H_ARMED);
    assert!(face.is_some(), "a two-leg pool clears the amended floor");
    let face = face.expect("armed face");
    assert_eq!(armed_count(&st, H_ARMED, true, Some(&face)), 2);
    assert_eq!(armed_table(&st, H_ARMED, true, Some(&face)).len(), 2);
}

#[test]
fn pool_below_the_amended_floor_stands_the_duty_arm_down() {
    // Two legs, both dead: the cull would leave 0 < 2 — the arm stands
    // down for the height (fail-safe; the draw plan's prune valve takes
    // the wholesale fallback exit on its own count).
    let mut st = locked_state(2);
    mark_duty(&mut st, fx_addr(0), H_ARMED, 19, 0);
    mark_duty(&mut st, fx_addr(1), H_ARMED, 19, 0);
    let face = gate1_duty_face_at(None, &st, FLOOR, H_ARMED, true, H_ARMED);
    assert!(face.is_none());
    assert_eq!(armed_count(&st, H_ARMED, true, None), 2);
    assert_eq!(armed_table(&st, H_ARMED, true, None).len(), 2);
}
