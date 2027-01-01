//! Semantics under test (design §2.1, amended by G5-B 2026-12-23, branch
//! order written into the predicate; basis switched to the v3.1 verify
//! committee): `d == 0` keeps (never sampled is no evidence), `w >= 1`
//! keeps (any one vote/vouch/served/relief self-heals), and
//! `d >= 1 && w == 0` culls — a single sampled absence is a death verdict
//! (the sole removal branch). `d` = the trailing `STAKE_GATE_WINDOW_W`
//! (= 20, v03.rs:467) count of settled `verify.called` rows; `w` = the
//! trailing count of `verify.voted` ∪ vouched ∪ served ∪ relief on those
//! same settled rows (rows without a settled verify face contribute
//! zero — the None-height fallback).
//!
//! The two adapter fns below are the ONLY call sites the implementation
//! batch should need to touch if the final signature or the `DutyFace`
//! path differs from this skeleton.

use std::collections::BTreeMap;

use tnet_core::state_v03::{
    eligible_table_at_lock_from, DutyBlock, DutyFace, StateV03, VerifyAttendance,
};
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
        // v3.1 committee basis (merged): the (d, w) faces read the
        // settled verify attendance rows — `draws` arms the called face,
        // `vouches` arms the voted face (the drawn/vouched marks ride the
        // duty-roster and claim faces only).
        blk.verify = Some(VerifyAttendance {
            called: {
                let mut s = std::collections::BTreeSet::new();
                s.insert(addr);
                s
            },
            voted: {
                let mut s = std::collections::BTreeSet::new();
                if i < vouches {
                    s.insert(addr);
                }
                s
            },
        });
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
/// `w` face rides the voted/vouched/relief arms of the settled verify
/// rows. The predicate still reads the voted∪vouched∪served union
/// (design §2.1, v3.1 basis); this test pins that a vouch alone
/// self-heals with every served set empty, and documents the
/// union read with a served-only contrast production never writes
/// (enabling verify duty in `served` is a separate reviewed work item).
#[test]
fn production_served_stays_empty_and_vouch_alone_self_heals() {
    // Production shape: every DutyBlock carries served = ∅; one vouch
    // in the window is enough to keep the leg (w = vouched suffices).
    let mut st = locked_state(4);
    mark_duty(&mut st, fx_addr(0), H_ARMED, 3, 1);
    assert_eq!(armed_count(&st, H_ARMED, true, Some(&face_of(&st, H_ARMED))), 4);
    // Union read (design §2.1, v3.1 basis): the served arm counts on a
    // settled verify row — a called row carrying `served` (never voted,
    // never vouched) still self-heals. Production never writes it;
    // documents semantics.
    let mut served_only = locked_state(4);
    for i in 0..3u64 {
        let mut blk = DutyBlock::default();
        blk.drawn.insert(fx_addr(0));
        blk.verify = Some(VerifyAttendance {
            called: {
                let mut s = std::collections::BTreeSet::new();
                s.insert(fx_addr(0));
                s
            },
            voted: std::collections::BTreeSet::new(),
        });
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
/// the discrimination pin under the FLEET-CERTIFIED basis
/// (the wire-sync unification): an account drawn by the DUTY roster with NO settled
/// verify face is a SAMPLED ABSENCE — trailing_duty_stats counts drawn
/// marks into d even when the verify face never landed, so the
/// duty-roster drawn marks alone DO cull (the cull predicate d >= 1 &&
/// w == 0). The replay-parity evidence: the mainnet boot recomputes the
/// era pools only under this basis (the h10005 roster-mismatch class).
#[test]
fn roster_drawn_but_never_called_is_a_sampled_absence_under_the_certified_basis() {
    let mut st = locked_state(4);
    let leg = fx_addr(0);
    // duty-roster drawn marks only (no verify face ever settles)
    for i in 0..5u64 {
        let mut blk = DutyBlock::default();
        blk.drawn.insert(leg);
        st.duty_log.insert(H_ARMED - 1 - i, blk);
    }
    assert_eq!(
        armed_count(&st, H_ARMED, true, Some(&face_of(&st, H_ARMED))),
        3,
        "the drawn-but-never-called leg is a sampled absence and culls"
    );
}

/// S13 (discrimination): the w=d property for an honest voter (every
/// called height carries a valid vote) vs the suppression shape
/// (called without votes) — the two fixtures MUST answer differently,
/// giving the (d,w) faces discriminating power.
#[test]
fn honest_voter_and_suppressed_voter_discriminate() {
    // honest: called twice, voted twice -> w=d -> kept
    let mut honest = locked_state(4);
    mark_duty(&mut honest, fx_addr(0), H_ARMED, 2, 2);
    assert_eq!(
        armed_count(&honest, H_ARMED, true, Some(&face_of(&honest, H_ARMED))),
        4
    );
    // suppressed: called twice, both votes withheld -> d=2, w=0 -> culled
    let mut suppressed = locked_state(4);
    mark_duty(&mut suppressed, fx_addr(0), H_ARMED, 2, 0);
    assert_eq!(
        armed_count(&suppressed, H_ARMED, true, Some(&face_of(&suppressed, H_ARMED))),
        3,
        "the suppression shape culls the called-but-unvoted leg"
    );
    // the union single-count ruling (doc 145 §4 P1): a row carrying BOTH
    // voted and vouched marks counts ONE earn hit, not two — the w face
    // counts HEIGHTS with attendance, not events
    let mut double_hit = locked_state(4);
    {
        let vf = VerifyAttendance {
            called: {
                let mut s = std::collections::BTreeSet::new();
                s.insert(fx_addr(0));
                s
            },
            voted: {
                let mut s = std::collections::BTreeSet::new();
                s.insert(fx_addr(0));
                s
            },
        };
        let mut blk = DutyBlock::default();
        blk.vouched.insert(fx_addr(0));
        blk.verify = Some(vf);
        double_hit.duty_log.insert(H_ARMED - 1, blk);
    }
    let face_dh = face_of(&double_hit, H_ARMED);
    let (d_dh, w_dh) = face_dh.trailing_duty_stats(&fx_addr(0));
    assert_eq!(
        (d_dh, w_dh),
        (1, 1),
        "the same-row voted+vouched double hit still counts w=1"
    );
    assert_eq!(
        armed_count(&double_hit, H_ARMED, true, Some(&face_dh)),
        4,
        "the double-hit row keeps the leg (w=1 suffices)"
    );
}

/// S10 (vote suppression, v3.1 MINOR⑤): the censored-voter shape — called
/// at every height of the window, valid votes signed but omitted from the
/// carry (the proposer's quorum headroom makes omission structurally
/// free, quorum_for(9)=6) — the gate culls the honest voter; the
/// registered mitigations are the claim redundancy (a roster-gated claim
/// on a post-pin row re-admits — the contrast arm) and the ~20-height
/// window decay re-entry. The suppression PREMISE is registered in
/// §8.1; this test pins the behavior the premise describes.
#[test]
fn vote_suppression_culls_and_the_claim_contrast_re_admits() {
    // suppression: called 5x, all votes omitted -> culled
    let mut st = locked_state(4);
    mark_duty(&mut st, fx_addr(0), H_ARMED, 5, 0);
    assert_eq!(armed_count(&st, H_ARMED, true, Some(&face_of(&st, H_ARMED))), 3);
    // contrast arm: one roster-gated claim lands on a post-pin row -> w>=1
    // -> re-admitted (the claim fixture forces the roster coupling by
    // writing the vouched mark on the same height, mirroring
    // duty_vouched_set's drawn.contains gate)
    let mut rescued = locked_state(4);
    mark_duty(&mut rescued, fx_addr(0), H_ARMED, 5, 0);
    // the claim contrast fixture precondition (doc 145 §4 P1): the claim
    // credit is roster-gated (duty_vouched_set counts a carried claim only
    // when drawn.contains(signer), state_v03.rs:464) — the claim row MUST
    // also carry the drawn mark, or the face is an unreachable production
    // state
    let mut blk = rescued
        .duty_log
        .get_mut(&(H_ARMED - 1))
        .expect("the marked height exists");
    blk.drawn.insert(fx_addr(0));
    blk.vouched.insert(fx_addr(0));
    assert_eq!(
        armed_count(&rescued, H_ARMED, true, Some(&face_of(&rescued, H_ARMED))),
        4,
        "one roster-gated claim re-admits the suppressed leg"
    );
}
