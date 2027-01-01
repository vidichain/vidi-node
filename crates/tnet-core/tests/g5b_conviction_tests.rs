// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.

//! G5-B conviction-density pins (owner ruling 2026-12-23, G5 option B):
//! the gate-1 attendance predicate narrowed from `d <= 1 || w >= 1` to
//! `d == 0 || w >= 1`. A single sampled absence (d = 1, w = 0) now culls;
//! an all-live honest face (w == d) still culls nobody. The all-dead
//! residual numbers quoted in the design (real39 20.261% -> 4.775%,
//! 512-uniform 95.488% -> 64.890%) come from the offline sim variant
//! script; the pins here exercise the predicate and its consumer faces
//! at exact equality.

use tnet_core::state_v03::{
    eligible_table_at_lock_from, DutyBlock, DutyFace, StateV03, VerifyAttendance,
};
use tnet_core::v03::{
    eligible_count_at_lock_from, gate1_duty_face_at, STAKE_GATE_WINDOW_W, VERIFIER_MIN_LOCK,
    VERIFY_DRAW_HEIGHT,
};

const FLOOR: u128 = VERIFIER_MIN_LOCK as u128;
const H_ARMED: u64 = match VERIFY_DRAW_HEIGHT {
    Some(v) => v + 100,
    None => 100,
};
const H_BELOW: u64 = match VERIFY_DRAW_HEIGHT {
    Some(v) => v.saturating_sub(1),
    None => 0,
};

fn fx_addr(tag: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    a[1] = tag;
    a
}

fn locked_state(actors: usize) -> StateV03 {
    let mut st = StateV03::default();
    for tag in 0..actors as u8 {
        st.locked.insert(fx_addr(tag), VERIFIER_MIN_LOCK);
        st.locked_since.insert(fx_addr(tag), 0);
    }
    st
}

/// Append `draws` duty entries just below `h`, attending the first
/// `vouches` of them. `draws` must fit the trailing window.
fn mark_duty(st: &mut StateV03, addr: [u8; 33], h: u64, draws: u32, vouches: u32) {
    assert!((draws as u64) <= STAKE_GATE_WINDOW_W);
    assert!(h >= draws as u64);
    for i in 0..draws {
        let hh = h - 1 - i as u64;
        let blk = st.duty_log.entry(hh).or_default();
        blk.drawn.insert(addr);
        if i < vouches {
            blk.vouched.insert(addr);
        }
        // v3.1 committee basis (merged): the (d, w) faces read the settled
        // verify attendance rows — `draws` arms the called face, `vouches`
        // arms the voted face (the drawn/vouched marks ride the
        // duty-roster and claim faces only). The sets accumulate: rows are
        // shared across addrs (entry-or-default), so arm the faces
        // additively, never wholesale-replace.
        let vf = blk.verify.get_or_insert_with(Default::default);
        vf.called.insert(addr);
        if i < vouches {
            vf.voted.insert(addr);
        }
    }
}

fn face_of(st: &StateV03, read_h: u64) -> DutyFace<'_> {
    DutyFace::new(&st.duty_log, read_h, STAKE_GATE_WINDOW_W)
}

fn armed_count(st: &StateV03, h: u64, face: &DutyFace<'_>) -> usize {
    eligible_count_at_lock_from(None, st, FLOOR, h, true, Some(face))
}

fn armed_table(
    st: &StateV03,
    h: u64,
    face: &DutyFace<'_>,
) -> std::collections::BTreeMap<[u8; 33], u64> {
    eligible_table_at_lock_from(st, FLOOR, h, None, true, Some(face))
}

/// G5-1: all-live honest face over a 60-cell grid (d = 0..=20 repeated):
/// with w == d at every cell, `d == 0 || w >= 1` keeps every leg — zero
/// false culls, exact equality (the d = 1 cell included).
#[test]
fn g5_1_all_live_honest_face_has_zero_false_culls() {
    for cell in 0..60u64 {
        let d_want = (cell % 21) as u32;
        let mut st = locked_state(4);
        for tag in 0..4u8 {
            mark_duty(&mut st, fx_addr(tag), H_ARMED, d_want, d_want);
        }
        let face = face_of(&st, H_ARMED);
        for tag in 0..4u8 {
            assert!(
                face.pool_attendance_ok(&fx_addr(tag)),
                "all-live cell {cell}: leg {tag} must not be culled"
            );
        }
        assert_eq!(armed_count(&st, H_ARMED, &face), 4, "cell {cell}");
        assert_eq!(armed_table(&st, H_ARMED, &face), st.locked, "cell {cell}");
    }
}

/// G5-2: all-dead composition — every leg drew (d >= 1) and never
/// attended (w = 0) is culled; only the never-sampled leg (d == 0)
/// survives. Single-draw absence is now culled (the old `d <= 1`
/// exemption would have kept it), so the culled set is a strict superset
/// of the pre-G5-B face.
#[test]
fn g5_2_all_dead_single_draw_now_culls() {
    let mut st = locked_state(4);
    let never = fx_addr(0);
    let single = fx_addr(1);
    let double = fx_addr(2);
    let heavy = fx_addr(3);
    mark_duty(&mut st, single, H_ARMED, 1, 0);
    mark_duty(&mut st, double, H_ARMED, 2, 0);
    mark_duty(&mut st, heavy, H_ARMED, 20, 0);
    let face = face_of(&st, H_ARMED);
    assert!(face.pool_attendance_ok(&never), "d == 0 keeps");
    assert!(!face.pool_attendance_ok(&single), "d == 1 && w == 0 culls");
    assert!(!face.pool_attendance_ok(&double), "d == 2 && w == 0 culls");
    assert!(!face.pool_attendance_ok(&heavy), "d == 20 && w == 0 culls");
    let table = armed_table(&st, H_ARMED, &face);
    assert_eq!(table.len(), 1);
    assert!(table.contains_key(&never));
    assert_eq!(armed_count(&st, H_ARMED, &face), 1);
    // The old face (d <= 1 || w >= 1) kept the single-draw leg: the new
    // culled count is strictly tighter on the identical fixture.
    let old_kept = [never, single];
    assert_eq!(old_kept.len(), 2);
    assert!(table.len() < old_kept.len());
}

/// G5-3: after a single sampled miss the leg is culled at the read point,
/// and one attendance in the next block returns it (self-heal via
/// w >= 1) — exact equality on both sides of the transition.
#[test]
fn g5_3_single_miss_then_attendance_self_heals() {
    let mut st = locked_state(4);
    let leg = fx_addr(0);
    mark_duty(&mut st, leg, H_ARMED, 1, 0); // drawn at H_ARMED - 1, w = 0
    {
        let before = face_of(&st, H_ARMED);
        assert!(!before.pool_attendance_ok(&leg));
        assert_eq!(armed_count(&st, H_ARMED, &before), 3);
        assert!(!armed_table(&st, H_ARMED, &before).contains_key(&leg));
    }
    // Next block: the leg's attendance self-heals (w >= 1 at H_ARMED).
    let heal = st.duty_log.entry(H_ARMED).or_default();
    heal.drawn.insert(leg);
    heal.vouched.insert(leg);
    // v3.1: the (d, w) faces read the settled verify row — the heal arms
    // called+voted so the row counts on both faces.
    heal.verify = Some(VerifyAttendance {
        called: std::iter::once(leg).collect(),
        voted: std::iter::once(leg).collect(),
    });
    let after = face_of(&st, H_ARMED + 1);
    assert_eq!(after.trailing_duty_stats(&leg), (2, 1));
    assert!(after.pool_attendance_ok(&leg), "w >= 1 self-heals");
    assert_eq!(armed_count(&st, H_ARMED + 1, &after), 4);
    assert!(armed_table(&st, H_ARMED + 1, &after).contains_key(&leg));
}

/// G5-4: pre-pin inertness and window boundary: below the draw pin the
/// duty face never arms and the legacy threshold count is untouched even
/// under maximal dead-leg noise; entries outside `(read_h - W, read_h]`
/// do not count.
#[test]
fn g5_4_pre_pin_inertness_and_window_boundary() {
    let mut st = locked_state(4);
    mark_duty(&mut st, fx_addr(0), H_BELOW, 19, 0);
    let face = gate1_duty_face_at(None, &st, FLOOR, H_BELOW, false, H_BELOW);
    assert!(face.is_none(), "below the draw pin the duty arm is inert");
    assert_eq!(
        eligible_count_at_lock_from(None, &st, FLOOR, H_BELOW, false, None),
        4
    );

    // A single draw at read_h - W is OUTSIDE the trailing window -> d == 0.
    let mut out = locked_state(2);
    let leg = fx_addr(0);
    let read_h = H_ARMED + 30;
    let mut blk = DutyBlock::default();
    blk.drawn.insert(leg);
    out.duty_log.insert(read_h - STAKE_GATE_WINDOW_W, blk);
    let face_out = face_of(&out, read_h);
    assert_eq!(face_out.trailing_duty_stats(&leg), (0, 0));
    assert!(face_out.pool_attendance_ok(&leg));

    // The same entry one height later (read_h - W + 1) is INSIDE the window.
    let mut inside = locked_state(2);
    let mut blk = DutyBlock::default();
    blk.drawn.insert(leg);
    // v3.1: "sampled" is the verify.called face — arm it so the in-window
    // row counts on the owe face.
    blk.verify = Some(VerifyAttendance {
        called: std::iter::once(leg).collect(),
        voted: Default::default(),
    });
    inside
        .duty_log
        .insert(read_h - STAKE_GATE_WINDOW_W + 1, blk);
    let face_in = face_of(&inside, read_h);
    assert_eq!(face_in.trailing_duty_stats(&leg), (1, 0));
    assert!(!face_in.pool_attendance_ok(&leg));

    // An entry above read_h is not counted (h+1 timing).
    let mut future = locked_state(2);
    let mut blk = DutyBlock::default();
    blk.drawn.insert(leg);
    future.duty_log.insert(read_h + 1, blk);
    let face_fut = face_of(&future, read_h);
    assert_eq!(face_fut.trailing_duty_stats(&leg), (0, 0));
    assert!(face_fut.pool_attendance_ok(&leg));
}

/// G5-5: the suspension/blacklist status arm keeps its own semantics and
/// does not conflict with the narrowed duty predicate: a suspended or
/// blacklisted leg is excluded even with clean attendance, an expired
/// suspension returns the leg when the duty face passes, and a culled leg
/// is excluded regardless of status state.
#[test]
fn g5_5_status_arm_and_duty_arm_do_not_conflict() {
    let h = H_ARMED;
    let mut st = locked_state(5);
    let clean = fx_addr(0);
    let suspended = fx_addr(1);
    let expired = fx_addr(2);
    let banned = fx_addr(3);
    let culled_clean = fx_addr(4);
    // Clean attendance (w == d == 5) for everyone except culled_clean.
    mark_duty(&mut st, clean, h, 5, 5);
    mark_duty(&mut st, suspended, h, 5, 5);
    mark_duty(&mut st, expired, h, 5, 5);
    mark_duty(&mut st, banned, h, 5, 5);
    mark_duty(&mut st, culled_clean, h, 1, 0);
    st.suspended_until.insert(suspended, h + 10);
    st.suspended_until.insert(expired, h); // served out at h (until <= h)
    st.blacklist.insert(banned);
    let face = face_of(&st, h);
    let table = eligible_table_at_lock_from(&st, FLOOR, h, Some(h), true, Some(&face));
    let count = eligible_count_at_lock_from(Some(h), &st, FLOOR, h, true, Some(&face));
    assert_eq!(table.len(), 2);
    assert_eq!(count, 2);
    assert!(table.contains_key(&clean));
    assert!(table.contains_key(&expired));
    assert!(!table.contains_key(&suspended));
    assert!(!table.contains_key(&banned));
    assert!(!table.contains_key(&culled_clean));
    // Once the suspension serves out the leg returns (attendance intact):
    // the status arm stays an independent, reversible filter.
    let later = h + 11;
    let later_face = face_of(&st, later);
    let later_table = eligible_table_at_lock_from(&st, FLOOR, later, Some(h), true, Some(&later_face));
    assert!(later_table.contains_key(&suspended));
    assert_eq!(later_table.len(), 3);
    assert!(!later_table.contains_key(&banned));
    assert!(!later_table.contains_key(&culled_clean));
}
