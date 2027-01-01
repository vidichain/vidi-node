// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.

//! Gate-1 duty-arm ZERO-DIFF harness (DEAD-LEG-DESIGN §6 hard gate, §9 #7).
//!
//! These pins compile and run on the PRE-ARM tree (base 8d75868, the
//! wf-draw-plan1 delivery line — three pins Some(6000), 298626f6 in
//! place). They lock the invariant the coming duty arm must never break:
//! while the duty
//! gate is dormant (dispute pin `None`, or height below the shipped pins)
//! every duty fact already folded into state (`duty_log`, `miss_log`)
//! must leave the eligibility count, the draw-weight table, the
//! [`MinLockCarry`] floor and the fallback verdict bit-for-bit untouched.
//!
//! Expected values come from an in-test integer oracle (the floor-only
//! predicate; fixtures age every lock with `locked_since = 0`, so the
//! age arm passes for every leg and the oracle stays exact), not from
//! magic literals, so the file is self-contained and deterministic
//! without a recorded golden run.
//!
//! The planned duty arm (design §5) threads a `duty_face: Option<&DutyFace>`
//! parameter through these same wrappers; when it lands, `None` must keep
//! every assertion here green with no edit beyond the added argument.

use std::collections::BTreeMap;

use tnet_core::state_v03::{eligible_table_at_lock_from, DutyBlock, StateV03};
use tnet_core::v03::{
    eligible_count_at_lock_from, verifier_fallback_governs_at_floor, MinLockCarry,
    STAKE_GATE_WINDOW_W, VERIFIER_MIN_LOCK, VERIFIER_MIN_LOCK_HEIGHT, VERIFY_DISPUTE_HEIGHT,
    VERIFY_DRAW_HEIGHT,
};

/// Deterministic stand-in addresses (the count/table/carry faces involve
/// no signatures, so synthetic keys are sufficient and stable).
fn fx_addr(tag: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    a[1] = tag;
    a
}

const ACTORS: usize = 5;
const FLOOR: u128 = VERIFIER_MIN_LOCK as u128;
/// Well above the shipped pins (all three = Some(6000), owner "follow the
/// actual" ruling 2027-01-01 19:48) so both pin faces are exercisable.
const H_LATE: u64 = 7_100;
/// Strictly below the shipped pins (6000): wholesale pre-pin regime.
const H_EARLY: u64 = match VERIFY_DISPUTE_HEIGHT {
    Some(v) => v.saturating_sub(1),
    None => 0,
};

/// A locked fixture: every actor holds `VERIFIER_MIN_LOCK`, aged past
/// `LOCK_AGE_MIN` (64, v03.rs:1020) via `locked_since = 0` — the age arm
/// (armed at/above the draw pin) passes for every fixture leg.
fn locked_state() -> StateV03 {
    let mut st = StateV03::default();
    for tag in 0..ACTORS as u8 {
        st.locked.insert(fx_addr(tag), VERIFIER_MIN_LOCK);
        st.locked_since.insert(fx_addr(tag), 0);
    }
    st
}

/// Maximal dead-leg duty noise: `addr` drawn at every height of the
/// trailing window (h-19..=h-1 for W=20), never vouching, never serving
/// — the (d = W-1, w = 0) shape the planned arm would cull — plus the
/// matching miss_log entries. Pure folded facts: nothing else in state
/// differs from [`locked_state`].
fn with_dead_leg_noise(mut st: StateV03, addr: [u8; 33], h: u64) -> StateV03 {
    let w = STAKE_GATE_WINDOW_W;
    assert!(h >= w, "fixture needs h >= W so the window fits below h");
    for i in 0..(w - 1) {
        let hh = h - (w - 1) + i; // h-19 ..= h-1, all inside (h-W, h]
        let mut blk = DutyBlock::default();
        blk.drawn.insert(addr);
        st.duty_log.insert(hh, blk);
        st.miss_log.entry(addr).or_default().push(hh);
    }
    st
}

/// The independent oracle: the floor-only eligibility count (arm 1 alone;
/// fixtures age every lock so the age arm passes, status faces dormant).
/// Integer logic re-derived here, never copied from the closure under test.
fn floor_only_count(st: &StateV03, floor: u128) -> usize {
    st.locked
        .values()
        .filter(|&&amt| (amt as u128) >= floor)
        .count()
}

/// Dormant dispute pin (`None`): the maximal dead-leg duty facts must not
/// move the eligible count off the floor-only oracle.
#[test]
fn dormant_dispute_pin_duty_facts_do_not_move_the_eligible_count() {
    let clean = locked_state();
    let noisy = with_dead_leg_noise(locked_state(), fx_addr(0), H_LATE);
    let want = floor_only_count(&clean, FLOOR);
    assert_eq!(want, ACTORS);
    assert_eq!(
        eligible_count_at_lock_from(None, &clean, FLOOR, H_LATE, false, None),
        want
    );
    // THE zero-diff property: the dead-leg noise changes nothing.
    assert_eq!(
        eligible_count_at_lock_from(None, &noisy, FLOOR, H_LATE, false, None),
        want
    );
}

/// Heights strictly below the shipped pins answer the pure legacy
/// threshold face regardless of any duty facts in state.
#[test]
fn below_the_shipped_pins_the_count_stays_the_legacy_threshold_face() {
    let clean = locked_state();
    let noisy = with_dead_leg_noise(locked_state(), fx_addr(0), H_LATE);
    let want = floor_only_count(&clean, FLOOR);
    assert_eq!(
        eligible_count_at_lock_from(VERIFY_DISPUTE_HEIGHT, &clean, FLOOR, H_EARLY, false, None),
        want
    );
    assert_eq!(
        eligible_count_at_lock_from(VERIFY_DISPUTE_HEIGHT, &noisy, FLOOR, H_EARLY, false, None),
        want
    );
}

/// The draw-weight table is equally inert to dormant-world duty facts.
#[test]
fn dormant_faces_duty_facts_do_not_move_the_eligible_table() {
    let clean = locked_state();
    let noisy = with_dead_leg_noise(locked_state(), fx_addr(0), H_LATE);
    let want: BTreeMap<[u8; 33], u64> = clean.locked.clone();
    assert_eq!(
        eligible_table_at_lock_from(&clean, FLOOR, H_LATE, None, false, None),
        want
    );
    assert_eq!(
        eligible_table_at_lock_from(&noisy, FLOOR, H_LATE, None, false, None),
        want
    );
}

/// The carry and fallback faces ignore duty facts: two states differing
/// only in `duty_log`/`miss_log` step the [`MinLockCarry`] identically
/// and answer [`verifier_fallback_governs`] identically.
#[test]
fn carry_and_fallback_faces_ignore_duty_facts() {
    let clean = locked_state();
    let noisy = with_dead_leg_noise(locked_state(), fx_addr(0), H_LATE);
    let mut c_clean = MinLockCarry::default();
    let mut c_noisy = MinLockCarry::default();
    // All heights DORMANT (below the draw pin 6000): the armed world
    // legitimately lets duty facts move the ladder and the verdict
    // (design §5#4 v3 — four-arm consumers); the zero-diff property is
    // the dormant-world face only.
    for hh in [H_EARLY, 5_000, 5_500, 5_999] {
        c_clean.step_from(None, None, &clean, hh);
        c_noisy.step_from(None, None, &noisy, hh);
    }
    assert_eq!(c_clean, c_noisy);
    assert_eq!(
        verifier_fallback_governs_at_floor(
            VERIFIER_MIN_LOCK_HEIGHT,
            VERIFY_DISPUTE_HEIGHT,
            VERIFY_DRAW_HEIGHT,
            &clean,
            FLOOR,
            H_EARLY
        ),
        verifier_fallback_governs_at_floor(
            VERIFIER_MIN_LOCK_HEIGHT,
            VERIFY_DISPUTE_HEIGHT,
            VERIFY_DRAW_HEIGHT,
            &noisy,
            FLOOR,
            H_EARLY
        )
    );
    assert_eq!(
        verifier_fallback_governs_at_floor(
            VERIFIER_MIN_LOCK_HEIGHT,
            VERIFY_DISPUTE_HEIGHT,
            VERIFY_DRAW_HEIGHT,
            &clean,
            FLOOR,
            H_LATE
        ),
        verifier_fallback_governs_at_floor(
            VERIFIER_MIN_LOCK_HEIGHT,
            VERIFY_DISPUTE_HEIGHT,
            VERIFY_DRAW_HEIGHT,
            &noisy,
            FLOOR,
            H_LATE
        )
    );
}

/// §9 #8 subset: with the status arm armed, suspended and blacklisted
/// legs drop from BOTH the count and the table — one closure, no drift.
#[test]
fn count_and_table_walk_one_closure_when_the_status_arm_is_armed() {
    let h = H_LATE; // at/above the shipped pins (7000)
    let mut st = locked_state();
    st.suspended_until.insert(fx_addr(1), 8_000); // still serving: excluded
    st.blacklist.insert(fx_addr(2)); // banned: excluded
    let n = eligible_count_at_lock_from(VERIFY_DISPUTE_HEIGHT, &st, FLOOR, h, true, None);
    let table = eligible_table_at_lock_from(&st, FLOOR, h, VERIFY_DISPUTE_HEIGHT, true, None);
    assert_eq!(n, ACTORS - 2);
    assert_eq!(table.len(), n);
    assert!(!table.contains_key(&fx_addr(1)));
    assert!(!table.contains_key(&fx_addr(2)));
}
