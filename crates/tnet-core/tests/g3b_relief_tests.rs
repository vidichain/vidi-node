// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.

//! G3-B claim-relief pins (owner ruling 2026-12-23): a culled leg's
//! carried self-signed claim enters the gate-1-only `relief` set (inside
//! its vouch window, base admission passing, currently culled) and the
//! duty read point counts it in `w` for self-heal — without touching R1's
//! roster-gated `vouched`, compliance or payout faces. Empty below the
//! draw pin, so every pre-pin byte is untouched; the fold and snapshot
//! codec are presence-gated on the empty set.

use std::collections::{BTreeMap, BTreeSet};

use tnet_core::committee::select_committee;
use tnet_core::state_v03::{
    duty_relief_set, eligible_table_at_lock_from, BlockDuty, DutyBlock, DutyFace, SealGateMode,
    StateV03, VerifyAttendance,
};
use tnet_core::v03::{
    eligible_count_at_lock_from, lock_age_ok_at, stake_gate_roster_eligible_at, stake_gate_roster_floor_at,
    stake_gate_roster_pool_at, stake_gate_roster_size, vouch_window_at, STAKE_GATE_ACTIVATION_HEIGHT,
    STAKE_GATE_WINDOW_W, VERIFIER_MIN_LOCK, VERIFIER_MIN_LOCK_HEIGHT, VERIFY_DISPUTE_HEIGHT,
    VERIFY_DRAW_HEIGHT,
};

const AMT: u64 = 64_000_000_000; // 64 tVIDI: clears every ladder rung this fixture reaches
const H: u64 = match VERIFY_DRAW_HEIGHT {
    Some(v) => v + 50,
    None => 100,
};
const H_PRE: u64 = match STAKE_GATE_ACTIVATION_HEIGHT {
    Some(v) => v + 10,
    None => 10,
};

fn actor(tag: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    a[1] = tag;
    a
}

fn locked_state(n: u8, amount: u64) -> StateV03 {
    let mut st = StateV03::default();
    for tag in 0..n {
        st.locked.insert(actor(tag), amount);
        st.locked_since.insert(actor(tag), 0);
    }
    st
}

/// Parent-state clone with the carry stepped exactly as the transition
/// steps it, so the settle roster draw can be simulated to pick a
/// `prev_hash` that excludes the named legs (roster miss).
fn probe_at_carry(st: &StateV03, h: u64) -> StateV03 {
    let mut probe = st.clone();
    let mut carry = probe.min_lock_carry;
    carry.step_from(VERIFIER_MIN_LOCK_HEIGHT, VERIFY_DRAW_HEIGHT, &probe, h);
    probe.min_lock_carry = carry;
    probe
}

fn settle_roster(st: &StateV03, h: u64) -> (BTreeMap<[u8; 33], u64>, usize, u64) {
    let probe = probe_at_carry(st, h);
    let floor = stake_gate_roster_floor_at(&probe, h).expect("roster floor");
    let size = stake_gate_roster_size(stake_gate_roster_eligible_at(&probe, h));
    let pool = stake_gate_roster_pool_at(&probe, h);
    (pool, size, floor)
}

fn pick_prev_excluding(
    pool: &BTreeMap<[u8; 33], u64>,
    h: u64,
    size: usize,
    floor: u64,
    exclude: &BTreeSet<[u8; 33]>,
) -> [u8; 32] {
    for i in 0..10_000u64 {
        let mut prev = [0u8; 32];
        prev[..8].copy_from_slice(&i.to_le_bytes());
        let roster = select_committee(pool, &prev, h, size, floor).expect("draw");
        if roster.iter().all(|a| !exclude.contains(a)) {
            return prev;
        }
    }
    panic!("no prev_hash excludes the target set in 10_000 tries");
}

fn run_block(
    st: &mut StateV03,
    h: u64,
    prev: [u8; 32],
    pairs: &[([u8; 33], u64)],
) -> Result<(), String> {
    let miner = actor(240);
    st.advance_block_v03_duty_seam(
        h,
        miner,
        &[],
        0,
        &[],
        &BlockDuty {
            prev_hash: prev,
            vouches: pairs,
            served: &[],
            seal_votes: &[],
        },
        VERIFIER_MIN_LOCK_HEIGHT,
        VERIFY_DRAW_HEIGHT,
        VERIFY_DISPUTE_HEIGHT,
        SealGateMode::DEFERRED,
        None,
        None,
    )
}

/// v3.1 settle-at-h+1: production writes the settled verify face one block
/// later (called = the block's drawn roster, voted = the carried ok voters
/// — none here, the fixture carries no seal votes). The fixture arms that
/// face directly so the read points see settled rows (a None row
/// contributes zero on BOTH faces under the merged gate).
fn arm_settled_verify(st: &mut StateV03, h: u64) {
    let called = st.duty_log[&h].drawn.clone();
    st.duty_log.get_mut(&h).unwrap().verify = Some(VerifyAttendance {
        called,
        voted: Default::default(),
    });
}

/// Pure rule table for [`duty_relief_set`]: window arithmetic, base_ok,
/// culled — exact equality on every combination and boundary.
#[test]
fn g3_relief_set_pure_rule_table() {
    let a = actor(1);
    let b = actor(2);
    let c = actor(3);
    let pairs = [(a, 100u64), (b, 100), (c, 100)];
    let base_ok = |x: &[u8; 33]| *x != b; // b fails base admission
    let culled = |x: &[u8; 33]| *x != c; // c is not culled
    // h=105, k=8: anchor 100 is inside (distance 5); base_ok and culled
    // both pass only for a.
    let got = duty_relief_set(105, 8, base_ok, culled, &pairs);
    let want: BTreeSet<[u8; 33]> = [a].into_iter().collect();
    assert_eq!(got, want);
    // Window boundaries: h - k counts, h - k - 1 does not; anchor >= h does
    // not; underflowing anchors never count.
    let k = 8u64;
    let h = 100u64;
    let in_set = duty_relief_set(h, k, |_| true, |_| true, &[(a, h - k)]);
    assert_eq!(in_set, [a].into_iter().collect::<BTreeSet<_>>());
    assert!(duty_relief_set(h, k, |_| true, |_| true, &[(a, h - k - 1)]).is_empty());
    assert!(duty_relief_set(h, k, |_| true, |_| true, &[(a, h)]).is_empty());
    assert!(duty_relief_set(h, k, |_| true, |_| true, &[(a, h + 1)]).is_empty());
    // Duplicate carried pairs dedup by construction (BTreeSet signer key).
    assert_eq!(
        duty_relief_set(
            h,
            k,
            |_| true,
            |_| true,
            &[(a, h - 1), (a, h - 2), (a, h - 3)]
        )
        .len(),
        1
    );
}

/// G3-1: culled leg (d=1, w=0 at the parent read point), roster miss on
/// the settle draw, self-signed carried claim -> `relief` contains the
/// leg and the next read point's `pool_attendance_ok` is true. The
/// baseline with the identical block minus the claim stays culled. Also
/// G3-5: R1 `vouched` is empty in both (claim never reaches R1) and the
/// payment/burn counters are bit-identical across the two transitions.
#[test]
fn g3_1_culled_roster_miss_self_claim_relieves_next_read() {
    let mut st = locked_state(20, AMT);
    let target = actor(0);
    let mut seed = DutyBlock::default();
    seed.drawn.insert(target);
    // v3.1 committee basis (merged): "sampled and absent" is the settled
    // verify row — called arms the owe face, the empty voted set leaves w
    // at zero (G5-B reads these rows, None rows contribute zero).
    seed.verify = Some(VerifyAttendance {
        called: std::iter::once(target).collect(),
        voted: Default::default(),
    });
    st.duty_log.insert(H - 1, seed);

    let (pool, size, floor) = settle_roster(&st, H);
    let exclude: BTreeSet<[u8; 33]> = [target].into_iter().collect();
    let prev = pick_prev_excluding(&pool, H, size, floor, &exclude);

    // Baseline: same block, no carried claim.
    let mut without = st.clone();
    run_block(&mut without, H, prev, &[]).expect("baseline transition");
    arm_settled_verify(&mut without, H);
    let without_entry = &without.duty_log[&H];
    assert!(without_entry.relief.is_empty(), "no claim -> no relief");
    assert!(without_entry.drawn.contains(&target) == false, "roster miss");
    assert!(without_entry.vouched.is_empty());
    let without_face = DutyFace::new(&without.duty_log, H, STAKE_GATE_WINDOW_W);
    assert!(!without_face.pool_attendance_ok(&target), "still culled");

    // With the claimed face.
    let mut with = st.clone();
    let pairs = [(target, H - 1)];
    run_block(&mut with, H, prev, &pairs).expect("relief transition");
    arm_settled_verify(&mut with, H);
    let entry = &with.duty_log[&H];
    assert_eq!(entry.relief, exclude, "relief carries the culled signer");
    assert!(!entry.drawn.contains(&target), "roster miss preserved");
    assert!(entry.vouched.is_empty(), "R1 vouched untouched by relief");
    assert!(entry.served.is_empty());

    // Next read point: w counts the relief entry at H -> self-heal.
    for read_h in [H, H + 1] {
        let face = DutyFace::new(&with.duty_log, read_h, STAKE_GATE_WINDOW_W);
        let (d, w) = face.trailing_duty_stats(&target);
        assert!(w >= 1, "relief contributes to w at read_h={read_h}: ({d}, {w})");
        assert!(face.pool_attendance_ok(&target), "self-heal at read_h={read_h}");
    }
    let floor_now = with.min_lock_carry.value;
    let face_h = DutyFace::new(&with.duty_log, H, STAKE_GATE_WINDOW_W);
    let table_with = eligible_table_at_lock_from(&with, floor_now, H, Some(H), true, Some(&face_h));
    let count_with = eligible_count_at_lock_from(Some(H), &with, floor_now, H, true, Some(&face_h));
    let face_no = DutyFace::new(&without.duty_log, H, STAKE_GATE_WINDOW_W);
    let table_without =
        eligible_table_at_lock_from(&without, floor_now, H, Some(H), true, Some(&face_no));
    let count_without =
        eligible_count_at_lock_from(Some(H), &without, floor_now, H, true, Some(&face_no));
    // At read point H the block's own drawn roster (17 seats, w=0 at this
    // instant) is d=1-and-culled under G5-B; the two never-drawn non-target
    // legs (d=0) survive, and the relief entry is the +1 that saves the
    // target (`count_with - count_without == 1`).
    assert_eq!(count_without, 2);
    assert_eq!(count_with, 3);
    assert!(table_with.contains_key(&target));
    assert!(!table_without.contains_key(&target));

    // G3-5: payment/compliance faces are bit-identical across the two
    // transitions (R1 vouched empty both; same balances, burns, pool).
    assert_eq!(with.vouched_absent_in_duty_entries(&without), true);
    assert_eq!(with.balances, without.balances);
    assert_eq!(with.burned, without.burned);
    assert_eq!(with.pool, without.pool);
    assert_eq!(with.pending_verifier_pay, without.pending_verifier_pay);
    // The fold commits `relief`: the two roots differ by the relief leaf.
    assert_ne!(
        tnet_core::state_v03::state_root_v03_at(&with, H),
        tnet_core::state_v03::state_root_v03_at(&without, H),
        "relief is a committed duty-leaf member when non-empty"
    );
}

/// Helper on StateV03 so the assertion above reads plainly: true when the
/// settled block H's `vouched` set is empty in `self` and in `other`.
trait VouchedAbsent {
    fn vouched_absent_in_duty_entries(&self, other: &StateV03) -> bool;
}

impl VouchedAbsent for StateV03 {
    fn vouched_absent_in_duty_entries(&self, other: &StateV03) -> bool {
        self.duty_log[&H].vouched.is_empty() && other.duty_log[&H].vouched.is_empty()
    }
}

/// G3-2: a non-culled leg's carried claim never enters `relief` (only a
/// currently culled leg may be relieved). Roster miss on purpose so the
/// claim cannot land in `vouched` either.
#[test]
fn g3_2_non_culled_claim_never_enters_relief() {
    let mut st = locked_state(20, AMT);
    let target = actor(0);
    let (pool, size, floor) = settle_roster(&st, H);
    let exclude: BTreeSet<[u8; 33]> = [target].into_iter().collect();
    let prev = pick_prev_excluding(&pool, H, size, floor, &exclude);
    let pairs = [(target, H - 1)];
    run_block(&mut st, H, prev, &pairs).expect("transition");
    let entry = &st.duty_log[&H];
    assert!(entry.relief.is_empty(), "non-culled signer is not relieved");
    assert!(!entry.drawn.contains(&target));
    assert!(entry.vouched.is_empty());
    let face = DutyFace::new(&st.duty_log, H, STAKE_GATE_WINDOW_W);
    assert!(face.pool_attendance_ok(&target), "d == 0 keeps");
}

/// G3-3: base-admission failures refuse relief even when the leg is culled
/// and the claim is inside its window: suspended, blacklisted, lock-age
/// too young, lock below the floor all stay out; the clean culled control
/// is the only relievable signer.
#[test]
fn g3_3_base_admission_failures_refuse_relief() {
    let mut st = locked_state(30, AMT);
    let suspended = actor(0);
    let banned = actor(1);
    let young = actor(2);
    let low = actor(3);
    let control = actor(4);
    // low: below the admission floor; young: age 10 < LOCK_AGE_MIN at H;
    // suspended/blacklisted: status arm refuses at H.
    st.locked.insert(low, 1_000_000_000);
    st.locked_since.insert(young, H - 10);
    st.suspended_until.insert(suspended, H + 100);
    st.blacklist.insert(banned);
    assert!(!lock_age_ok_at(H, st.locked_since.get(&young).copied()));

    // All five were drawn once with zero attendance at the parent read
    // point (d=1, w=0) -> culled.
    let mut seed = DutyBlock::default();
    for a in [suspended, banned, young, low, control] {
        seed.drawn.insert(a);
    }
    // v3.1 committee basis (merged): the culled face reads the settled
    // verify rows — all five sampled (called), none attended (voted).
    seed.verify = Some(VerifyAttendance {
        called: seed.drawn.clone(),
        voted: Default::default(),
    });
    st.duty_log.insert(H - 1, seed);

    let (pool, size, floor) = settle_roster(&st, H);
    let exclude: BTreeSet<[u8; 33]> = [suspended, banned, young, low, control]
        .into_iter()
        .collect();
    // suspended/banned/young/low are already outside the R1 roster pool;
    // only the clean culled control must be kept off the roster.
    assert!(!pool.contains_key(&suspended));
    assert!(!pool.contains_key(&banned));
    assert!(!pool.contains_key(&young));
    assert!(!pool.contains_key(&low));
    let prev = pick_prev_excluding(&pool, H, size, floor, &exclude);
    let pairs = [
        (suspended, H - 1),
        (banned, H - 1),
        (young, H - 1),
        (low, H - 1),
        (control, H - 1),
    ];
    run_block(&mut st, H, prev, &pairs).expect("transition");
    let entry = &st.duty_log[&H];
    let want: BTreeSet<[u8; 33]> = [control].into_iter().collect();
    assert_eq!(entry.relief, want, "only the clean culled signer is relieved");
    assert!(entry.vouched.is_empty());
}

/// G3-4a: pre-pin claim never records relief (the gate is dormant below
/// the draw pin), so a pre-pin state carrying claims stays byte-identical
/// in its `relief` face.
#[test]
fn g3_4_pre_pin_relief_stays_empty() {
    let mut st = locked_state(3, AMT);
    let target = actor(0);
    // A pre-pin parent duty entry (stake gate is active from 300) makes
    // the leg culled in the duty face; the draw gate is still dormant at
    // H_PRE, so the claim must not enter relief.
    let mut seed = DutyBlock::default();
    seed.drawn.insert(target);
    st.duty_log.insert(H_PRE - 1, seed);
    let prev = [0x55u8; 32];
    let pairs = [(target, H_PRE - 1)];
    run_block(&mut st, H_PRE, prev, &pairs).expect("pre-pin transition");
    let entry = &st.duty_log[&H_PRE];
    assert!(entry.relief.is_empty(), "below the draw pin relief stays empty");
    assert!(
        !tnet_core::v03::verify_draw_active_from(VERIFY_DRAW_HEIGHT, H_PRE),
        "fixture must sit below the draw pin"
    );
}

/// G3-4b: fold membership — the relief set joins the duty-leaf member
/// union (one leaf per relief-only address, flag bit3). Adding a relief
/// member changes the state root even when the drawn/vouched/served sets
/// are identical; an empty relief set changes nothing.
#[test]
fn g3_4_fold_commits_relief_members() {
    let a = actor(1);
    let b = actor(2);
    let mut base = StateV03::default();
    base.balances.insert(actor(9), 1);
    let mut blk = DutyBlock::default();
    blk.drawn.insert(a);
    base.duty_log.insert(10, blk.clone());
    let mut with_relief = base.clone();
    with_relief.duty_log.get_mut(&10).unwrap().relief.insert(b);
    let root_base = tnet_core::state_v03::state_root_v03_at(&base, 10);
    let root_relief = tnet_core::state_v03::state_root_v03_at(&with_relief, 10);
    assert_ne!(root_base, root_relief, "relief-only member is committed");
    // Empty relief (Default) is identical to the field absent.
    let mut same = base.clone();
    same.duty_log.get_mut(&10).unwrap().relief = Default::default();
    assert_eq!(
        tnet_core::state_v03::state_root_v03_at(&same, 10),
        root_base
    );
    // Relief on the already-drawn member changes its flags too (a new
    // leaf value, not just a new key).
    let mut with_relief_on_drawn = base.clone();
    with_relief_on_drawn.duty_log.get_mut(&10).unwrap().relief.insert(a);
    assert_ne!(
        tnet_core::state_v03::state_root_v03_at(&with_relief_on_drawn, 10),
        root_base
    );
    // And the window length / claim window constants are untouched.
    assert_eq!(vouch_window_at(H), tnet_core::v03::VOUCH_BATCH_K);
    assert_eq!(STAKE_GATE_WINDOW_W, 20);
    assert_eq!(VERIFIER_MIN_LOCK, 10_000_000_000);
}
