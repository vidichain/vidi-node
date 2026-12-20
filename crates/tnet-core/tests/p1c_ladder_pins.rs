// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! compile-pending: lands with the P1a/P1b fusion.
//!
//! P1c blind pins for the lifetime miss-ladder redesign (doc 61 face 5,
//! phase-2): the fifth state leaf `trigger_count: BTreeMap<[u8; 33], u64>`,
//! the escalation `D(c) = 64 << min(c-1, 6)` derived through
//! `suspension_duration_for_triggers`, and the three-pin same-window init
//! predicate `verify_schedule_pins_consistent()`. These tests CANNOT compile on the
//! P1c tree — that is the accepted TDD-inversion state; they run the moment
//! the P1a node face fuses, against the public API only.
//!
//! Scenario idioms mirror the in-file B4 suite
//! (`state_v03.rs::verifier_attendance_tests`): `actor(tag)` keypairs,
//! `aged_state` locked fixtures, `settle_verifier_attendance` as the single
//! pub write point, and `state_root_v03` / `state_root_v03_legacy` for the
//! fold faces. The full-transition wiring faces
//! (`advance_block_v03_duty_with_pins`, `verifier_draw_plan_from`) are
//! private, so these pins drive the pub attendance face directly — the
//! transition-level gating regression stays with the in-file suite.

use std::collections::BTreeSet;
use tnet_core::keys;
use tnet_core::state_v03::{state_root_v03, state_root_v03_from, state_root_v03_legacy, StateV03};
use tnet_core::v03::{
    addr_bytes_of_pk, seal_vote_sign, verify_schedule_pins_consistent,
    verify_schedule_pins_consistent_from, VERIFIER_MIN_LOCK, VERIFIER_MIN_LOCK_HEIGHT,
    VERIFY_DISPUTE_HEIGHT, VERIFY_DRAW_HEIGHT,
};

fn fx_addr(tag: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    a[1] = tag;
    a
}

struct Actor {
    sk: Vec<u8>,
    pk: Vec<u8>,
    addr: [u8; 33],
}

fn actor(tag: u8) -> Actor {
    let (sk, pk) = keys::keypair_from_seed(&[tag; 32]);
    let addr = addr_bytes_of_pk(&pk);
    Actor { sk, pk, addr }
}

/// A draw-eligible fixture: `VERIFIER_MIN_LOCK` locked per actor, the lock
/// establishment aged far past `LOCK_AGE_MIN`, and a seeded balance so the
/// fixed fine has something to take.
fn aged_state(actors: &[&Actor], fund: Option<u64>) -> StateV03 {
    let mut st = StateV03::default();
    for a in actors {
        st.locked.insert(a.addr, VERIFIER_MIN_LOCK);
        st.locked_since.insert(a.addr, 0);
        if let Some(bal) = fund {
            st.balances.insert(a.addr, bal);
        }
    }
    st
}

fn roster(actors: &[&Actor]) -> BTreeSet<[u8; 33]> {
    actors.iter().map(|a| a.addr).collect()
}

/// One honest ok=true vote cast by `a` for height `h` — the same
/// well-formed shape the in-file B4 suite signs.
fn vote(a: &Actor, h: u64) -> tnet_core::v03::SealVoteV03 {
    seal_vote_sign(
        &a.sk,
        &a.pk,
        [a.addr[1]; 32],
        a.addr[1] as u64,
        h,
        fx_addr(0x40),
        true,
        [1, 2, 3, 4],
        [a.addr[1]; 32],
        [a.addr[1]; 32],
        [a.addr[1]; 32],
        vec![],
        3_000,
    )
    .expect("vote signs")
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The lifetime count CONTINUES across two separate suspension windows:
/// the first window's three misses arm trigger 1 at D(1) = 64; the misses
/// then age out of the 20-block window (the prune drops them on the next
/// push) while the count persists, and the second window's three fresh
/// misses fire trigger 2 at D(2) = 128 — the escalation crosses windows
/// because the count never resets.
#[test]
fn lifetime_count_continues_across_windows_and_escalates() {
    let a = actor(1);
    let mut st = aged_state(&[&a], Some(5_000_000_000));
    let r = roster(&[&a]);

    // window 1: misses at 100, 101, 102 -> trigger 1
    assert!(
        st.settle_verifier_attendance(100, &r, &[])
            .unwrap()
            .is_empty()
    );
    assert!(
        st.settle_verifier_attendance(101, &r, &[])
            .unwrap()
            .is_empty()
    );
    let fired1 = st.settle_verifier_attendance(102, &r, &[]).unwrap();
    assert_eq!(fired1.len(), 1, "the third miss fires trigger 1");
    assert_eq!(st.trigger_count[&a.addr], 1, "the lifetime count is born at 1");
    assert_eq!(fired1[0].duration, 64, "D(1) = 64");
    assert_eq!(fired1[0].until, 102 + 64, "suspension end = h + D(c)");
    assert_eq!(st.suspended_until[&a.addr], 102 + 64);

    // quiet gap 103..199: the trigger-1 window ages out (at the 200 push
    // the prune drops every entry < 181), the suspension lifts at 166
    // (until > h bars; a lift at exactly h does not)

    // window 2: fresh misses at 200, 201, 202 -> trigger 2
    assert!(
        st.settle_verifier_attendance(200, &r, &[])
            .unwrap()
            .is_empty()
    );
    assert!(
        st.settle_verifier_attendance(201, &r, &[])
            .unwrap()
            .is_empty()
    );
    let fired2 = st.settle_verifier_attendance(202, &r, &[]).unwrap();
    assert_eq!(fired2.len(), 1, "the third fresh miss fires trigger 2");
    assert_eq!(
        st.trigger_count[&a.addr], 2,
        "the count CONTINUES across the two windows - never reset"
    );
    assert_eq!(
        fired2[0].duration, 128,
        "D(2) = 128 > D(1) = 64: the escalation crosses windows"
    );
    assert_eq!(fired2[0].until, 202 + 128);
    assert_eq!(
        st.suspended_until[&a.addr],
        202 + 128,
        "the punishing-only max holds the longest active suspension"
    );
}

/// The lifetime count NEVER resets: inert misses below the trigger, the
/// window sliding underneath them, honest attendance and many quiet
/// heights all leave it untouched; only a real trigger moves it.
#[test]
fn lifetime_count_never_resets_across_intervening_heights() {
    let a = actor(1);
    let mut st = aged_state(&[&a], Some(5_000_000_000));
    let r = roster(&[&a]);

    // trigger 1 at 102: count = 1, suspended until 166
    for h in 100..=101u64 {
        st.settle_verifier_attendance(h, &r, &[]).unwrap();
    }
    st.settle_verifier_attendance(102, &r, &[]).unwrap();
    assert_eq!(st.trigger_count[&a.addr], 1);

    // two INERT misses at 150/151 (below the trigger): they slide the
    // trigger-1 window out (the 150 push prunes everything < 131) and
    // must not touch the count
    st.settle_verifier_attendance(150, &r, &[]).unwrap();
    st.settle_verifier_attendance(151, &r, &[]).unwrap();
    assert_eq!(st.miss_log[&a.addr], vec![150, 151], "the window slid");
    assert_eq!(
        st.trigger_count[&a.addr], 1,
        "inert misses never move the lifetime count"
    );

    // the offender serves one duty: attendance writes no miss
    st.settle_verifier_attendance(152, &r, &[vote(&a, 152)])
        .unwrap();
    assert_eq!(
        st.miss_log[&a.addr],
        vec![150, 151],
        "an attended height writes no miss event"
    );
    assert_eq!(st.trigger_count[&a.addr], 1);

    // many quiet heights pass with nothing drawn (the chain moved on
    // without settle calls) - the count survives unattended heights too

    // trigger 2 burst at 171..173: the 171 push prunes everything < 152,
    // dropping the two inert 150/151 misses with the trigger-1 window, so
    // the window carries exactly the three fresh misses (the burst cannot
    // start before 171 — at 151+19=170 the window still reaches 151, and
    // any miss at 166+ would complete a fresh triple out of the inert
    // misses, arming early)
    st.settle_verifier_attendance(171, &r, &[]).unwrap();
    st.settle_verifier_attendance(172, &r, &[]).unwrap();
    let fired2 = st.settle_verifier_attendance(173, &r, &[]).unwrap();
    assert_eq!(fired2.len(), 1);
    assert_eq!(
        st.trigger_count[&a.addr], 2,
        "the count continued through the slide, the attendance and the quiet stretch"
    );
    assert_eq!(fired2[0].duration, 128, "D(2) - the count never reset to re-derive 64");
    assert_eq!(st.suspended_until[&a.addr], 173 + 128);
}

/// The fifth leaf folds into the CANONICAL root from the draw pin on
/// (the migration gate, observer ruling 2026-12-20) and the LEGACY face
/// excludes it at every height: below the pin mutating a `trigger_count`
/// entry leaves the root byte-identical (the gate is closed — the
/// existing ledger's roots never moved), at/after the pin it moves
/// (value-binding, not presence-only), and `state_root_v03_legacy` —
/// which historical replay faces bind — stays byte-identical under the
/// same mutation in both regimes. The heightless `state_root_v03` face
/// rides the shipped pin's tip posture (evaluated at u64::MAX): armed
/// now that the pin ships, so its row is an armed row; the pre-pin rows
/// drive the shipped pin at pin-1 through the injectable core.
#[test]
fn trigger_count_leaf_folds_into_canonical_root_and_legacy_excludes_it() {
    // The exact hex the canonical face derives for the pristine empty-map
    // genesis `StateV03::default()` BELOW the shipped draw pin: the
    // old-canonical capture (the value the existing ledger and the
    // genesis anchor pin; identical at every pre-pin height).
    const PRISTINE_GENESIS_ROOT_HEX: &str =
        "3241af1dbd0649f9f0db525cb57bfb6fb1a46d357398b70ee5d110dc8a28020b";
    // the armed world's pristine root: the same state with the fifth-leaf
    // component scalar folded in (the A-case capture)
    const ARMED_GENESIS_ROOT_HEX: &str =
        "6bdadf808673d8043e14a587b97fca79717b0ccfd1209b3bf1206372198d9520";
    // the shipped pin, unwrapped once for the boundary rows (the pin
    // ships Some — a retarget is a value edit on the same Some, and the
    // rows below re-derive from the constant)
    let pin = VERIFY_DRAW_HEIGHT.expect("the draw pin ships armed");

    let mut st = StateV03::default();
    let legacy_before = state_root_v03_legacy(&st);
    // pre-pin (h = pin - 1): the gate keeps the fifth leaf out — the
    // old-canonical pristine hex
    assert_eq!(
        to_hex(&state_root_v03_from(&st, VERIFY_DRAW_HEIGHT, pin - 1)),
        PRISTINE_GENESIS_ROOT_HEX,
        "genesis empty-map root equals the pristine hex below the pin"
    );
    // the heightless face rides the tip posture: armed now that the pin
    // ships
    assert_eq!(
        to_hex(&state_root_v03(&st)),
        ARMED_GENESIS_ROOT_HEX,
        "armed: the empty map folds the fifth-leaf component scalar"
    );

    // mutate the fifth leaf: one entry, then a different value
    let key = fx_addr(0xAA);
    st.trigger_count.insert(key, 1);
    // pre-pin the root stays byte-identical under the mutation (the gate
    // is closed below the pin — the existing ledger's roots never moved)
    assert_eq!(
        state_root_v03_from(&st, VERIFY_DRAW_HEIGHT, pin - 1),
        state_root_v03_from(
            &StateV03::default(),
            VERIFY_DRAW_HEIGHT,
            pin - 1
        ),
        "pre-pin: the gate keeps the fifth leaf inert (the root never moves)"
    );
    let armed_one = state_root_v03_from(&st, VERIFY_DRAW_HEIGHT, pin);
    assert_ne!(
        to_hex(&armed_one),
        ARMED_GENESIS_ROOT_HEX,
        "armed: the fifth fold entry binds trigger_count into the canonical root"
    );
    st.trigger_count.insert(key, 7);
    assert_ne!(
        state_root_v03_from(&st, VERIFY_DRAW_HEIGHT, pin),
        armed_one,
        "armed: the fold binds the VALUE, not just the entry's presence"
    );

    // the legacy face excludes the fifth leaf: byte-identical under the
    // same mutations
    assert_eq!(
        state_root_v03_legacy(&st),
        legacy_before,
        "the legacy root stays byte-identical under trigger_count mutations"
    );
}

/// The three-pin same-window init predicate table: Ok iff all three of
/// VERIFIER_MIN_LOCK_HEIGHT / VERIFY_DRAW_HEIGHT / VERIFY_DISPUTE_HEIGHT
/// are None, or all three are Some and EQUAL; Err with a distinct English
/// string otherwise. The shipped-constant row goes through the pinned
/// no-arg face; the injected rows go through the `*_from` parameterized
/// core — the codebase's `verify_committee_active_from` convention.
#[test]
fn three_pin_same_window_predicate_table() {
    // the shipped-constant row through the pinned face: whatever the
    // shipped pins are, the predicate must agree with the table's own
    // arithmetic on them
    let shipped_ok = match (
        VERIFIER_MIN_LOCK_HEIGHT,
        VERIFY_DRAW_HEIGHT,
        VERIFY_DISPUTE_HEIGHT,
    ) {
        (None, None, None) => true,
        (a, b, c) => a == b && b == c,
    };
    assert_eq!(
        verify_schedule_pins_consistent().is_ok(),
        shipped_ok,
        "the no-arg face evaluates exactly the shipped constants"
    );

    // injected rows through the parameterized core — the pinned NAME this
    // test guards is `verify_schedule_pins_consistent` (the fused P1a
    // spelling).
    assert!(
        verify_schedule_pins_consistent_from(None, None, None).is_ok(),
        "all-None -> Ok"
    );
    assert!(
        verify_schedule_pins_consistent_from(Some(750), None, None).is_err(),
        "one Some + two None -> Err"
    );
    assert!(
        verify_schedule_pins_consistent_from(Some(750), Some(750), Some(750)).is_ok(),
        "all three equal Some -> Ok"
    );
    assert!(
        verify_schedule_pins_consistent_from(Some(750), Some(750), Some(751)).is_err(),
        "differing Some values -> Err"
    );
    let e = verify_schedule_pins_consistent_from(Some(1), Some(2), Some(3))
        .unwrap_err();
    assert!(
        !e.is_empty(),
        "the Err face is a distinct English string, never empty"
    );
}
