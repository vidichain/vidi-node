//! Hotfix 2026-12-24 red tests — the h=6000 stand-down incident class.
//!
//! Three faces, per the incident root-cause report (analyses dir on the
//! private monorepo, 2026-12-24 report, 2-of-2 reviewed):
//! 1. valve-down IS the fallback trigger — a duty-culled pool at a
//!    draw-active height takes the wholesale legacy arm (drawn = None,
//!    legacy quorum), never a draw the resolved seats cannot seat;
//! 2. the shipped activation pins moved forward to 7000 (owner ruling,
//!    forward activation): strictly-below stays the pre-pin face, the
//!    pin and the height after it exercise the draw regime faces;
//! 3. the challenger seat is QUOTA-NEUTRAL — it adds a possible vote,
//!    never a vote requirement, so no seat-composition pathology
//!    (unresolvable challenger, dead legs inside the alive table) can
//!    raise the quota above the alive seats' own quorum.

use tnet_core::state_v03::{DutyBlock, StateV03, VerifyAttendance};
use tnet_core::v03::{
    eligible_count_at_lock_from, gate1_duty_face_at, gate1_pool_floor_ok,
    verifier_fallback_governs_at_floor, verify_draw_active_from, VERIFY_DISPUTE_HEIGHT,
    VERIFY_DRAW_HEIGHT, VERIFY_SEAL_QUORUM, VERIFIER_MIN_LOCK, VERIFIER_MIN_LOCK_HEIGHT,
};

fn fx_addr(tag: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    a[1] = tag;
    a
}

const ACTORS: usize = 5;
const FLOOR: u128 = VERIFIER_MIN_LOCK as u128;
const PIN: u64 = match VERIFY_DRAW_HEIGHT {
    Some(v) => v,
    None => 0,
};

/// Every actor locked at the admission floor, aged past LOCK_AGE_MIN via
/// `locked_since = 0`.
fn locked_state() -> StateV03 {
    let mut st = StateV03::default();
    for tag in 0..ACTORS as u8 {
        st.locked.insert(fx_addr(tag), VERIFIER_MIN_LOCK);
        st.locked_since.insert(fx_addr(tag), 0);
    }
    st
}

/// The h=6000 production shape: EVERY pool member was drawn-sampled in
/// the trailing window (d >= 1) with zero attendance credit (w == 0) —
/// the duty face culls the whole pool and the valve stands down.
fn wounded_state() -> StateV03 {
    let mut st = locked_state();
    let w = tnet_core::v03::STAKE_GATE_WINDOW_W;
    let h = PIN + 10;
    // one DutyBlock per height (the map is keyed by height): the block
    // holds ALL actors in its drawn set, and — per the shipped v3.1
    // duty-stats encoding (ATTENDANCE-SIGNAL-DESIGN §3.3, the write
    // point) — the sampling evidence rides the settled verify face:
    // `called` = everyone, `voted` = nobody. (The stats read `called`
    // for d and `voted`/vouched/served/relief for w; a `verify: None`
    // row contributes nothing, so the old drawn-only encoding would
    // read as d == 0 and never wound the pool.)
    for i in 0..(w - 1) {
        let hh = h - (w - 1) + i;
        let mut blk = DutyBlock::default();
        let mut vf = VerifyAttendance::default();
        for tag in 0..ACTORS as u8 {
            blk.drawn.insert(fx_addr(tag));
            vf.called.insert(fx_addr(tag));
        }
        blk.verify = Some(vf);
        st.duty_log.insert(hh, blk);
    }
    st
}

/// Face 1 — the incident regression pin: a wounded pool (d >= 1, w == 0
/// for everyone) at a draw-active height must take the wholesale
/// fallback arm. On the pre-fix tree the fallback verdict consumed the
/// empty armed set as `None` and re-counted the UNfiltered pool
/// (4 >= 3 -> false), sliding the block into a draw with an unreachable
/// quorum — the honest stall that halted h=6000.
#[test]
fn valve_stand_down_takes_the_wholesale_fallback_arm() {
    let st = wounded_state();
    let h = PIN + 10;
    // armed = 0: the duty-filtered count is empty, the valve stands down.
    let age = verify_draw_active_from(VERIFY_DRAW_HEIGHT, h);
    assert!(age, "the fixture height must be draw-active");
    let face = gate1_duty_face_at(VERIFY_DISPUTE_HEIGHT, &st, FLOOR, h, age, h);
    assert!(face.is_none(), "the wounded pool must stand the arm down");
    assert!(!gate1_pool_floor_ok(0));
    // the fallback verdict IS the valve-down verdict (this line is the
    // hotfix: pre-fix it returned false on the unfiltered 5-pool).
    assert!(
        verifier_fallback_governs_at_floor(
            VERIFIER_MIN_LOCK_HEIGHT,
            VERIFY_DISPUTE_HEIGHT,
            VERIFY_DRAW_HEIGHT,
            &st,
            FLOOR,
            h,
        ),
        "valve-down must govern the wholesale fallback arm"
    );
    // the draw plan the block will run: legacy arm, no draw, legacy
    // quorum — never a draw the resolved seats cannot seat.
    let plan = st
        .verifier_draw_plan_from(
            &[0; 32],
            h,
            VERIFIER_MIN_LOCK_HEIGHT,
            VERIFY_DRAW_HEIGHT,
            VERIFY_DISPUTE_HEIGHT,
            FLOOR,
            FLOOR,
            None,
            None,
        )
        .expect("plan derives");
    assert!(plan.fallback, "the wounded height must be a legacy block");
    assert!(plan.drawn.is_none());
    assert_eq!(plan.required, VERIFY_SEAL_QUORUM);
}

/// Face 2 — forward activation three-needle: strictly below the shipped
/// pin keeps the pre-pin face; the pin and the height after it are the
/// draw regime. The pre-pin face must stay byte-identical to the
/// pre-hotfix shipped behavior (owner ruling 2026-12-23).
#[test]
fn forward_activation_three_needle_below_pin_and_pin() {
    let st = locked_state();
    let h_pre = PIN - 1;
    let h_pin = PIN;
    let h_post = PIN + 1;
    assert!(!verify_draw_active_from(VERIFY_DRAW_HEIGHT, h_pre));
    assert!(verify_draw_active_from(VERIFY_DRAW_HEIGHT, h_pin));
    assert!(verify_draw_active_from(VERIFY_DRAW_HEIGHT, h_post));
    // pre-pin: wholesale face, no draw, no fallback verdict, legacy quorum.
    for h in [h_pre, h_pin.saturating_sub(2)] {
        let plan = st
            .verifier_draw_plan_from(
                &[0; 32],
                h,
                VERIFIER_MIN_LOCK_HEIGHT,
                VERIFY_DRAW_HEIGHT,
                VERIFY_DISPUTE_HEIGHT,
                FLOOR,
                FLOOR,
                None,
                None,
            )
            .expect("plan derives");
        assert!(!plan.fallback, "pre-pin is not a fallback block");
        assert!(plan.drawn.is_none());
        assert_eq!(plan.required, VERIFY_SEAL_QUORUM);
    }
    // pin and after: draw-active. On the clean pool (no duty rows: the
    // arm-4 predicate keeps every cold address) the valve stays up and
    // the plan is a draw with no fallback.
    for h in [h_pin, h_post, h_pin + 10] {
        let plan = st
            .verifier_draw_plan_from(
                &[0; 32],
                h,
                VERIFIER_MIN_LOCK_HEIGHT,
                VERIFY_DRAW_HEIGHT,
                VERIFY_DISPUTE_HEIGHT,
                FLOOR,
                FLOOR,
                None,
                None,
            )
            .expect("plan derives");
        assert!(
            !plan.fallback,
            "clean pool at draw-active h={h} draws (no fallback)"
        );
        assert!(plan.drawn.is_some(), "clean pool at h={h} draws a roster");
    }
    // the wounded pool at the SAME heights: valve down -> fallback arm
    // at every draw-active height (the face-1 behavior holds across the
    // whole draw regime, not just one height).
    let wounded = wounded_state();
    for h in [h_pin, h_post, h_pin + 10] {
        assert!(
            verifier_fallback_governs_at_floor(
                VERIFIER_MIN_LOCK_HEIGHT,
                VERIFY_DISPUTE_HEIGHT,
                VERIFY_DRAW_HEIGHT,
                &wounded,
                FLOOR,
                h,
            ),
            "wounded pool at h={h} must take the fallback arm"
        );
    }
    // pre-pin heights keep the count face the shipped build had: the
    // duty face is inert below the pin (age gate off), so the wounded
    // and clean pools count identically there.
    for h in [h_pre, h_pre.saturating_sub(1)] {
        let clean = eligible_count_at_lock_from(
            VERIFY_DISPUTE_HEIGHT,
            &st,
            FLOOR,
            h,
            false,
            None,
        );
        let noisy = eligible_count_at_lock_from(
            VERIFY_DISPUTE_HEIGHT,
            &wounded,
            FLOOR,
            h,
            false,
            None,
        );
        assert_eq!(clean, noisy, "pre-pin duty facts must not move the count");
    }
}

/// Face 3 — the challenger seat is quota-neutral (the adversarial-read
/// composite edge): a challenger drawn from ANY complement table —
/// including a table of addresses no endpoint can ever resolve — raises
/// n_total but never the required face. The alive seats alone always
/// seat the quota.
#[test]
fn challenger_seat_is_quota_neutral() {
    let mut st = locked_state();
    // lock one extra address far above the floor so it tops the
    // complement table by lock weight (the challenger draw is
    // lock-weighted like every seat).
    st.locked.insert(fx_addr(9), VERIFIER_MIN_LOCK * 8);
    st.locked_since.insert(fx_addr(9), 0);
    let h = PIN + 10;
    // alive set covers every actor EXCEPT the heavyweight: the challenger
    // seat is drawn from the complement, and the complement here stands
    // for any unreachable-address table (phantom endpoints).
    let mut alive = std::collections::BTreeSet::new();
    for tag in 0..ACTORS as u8 {
        alive.insert(fx_addr(tag));
    }
    let plan = st
        .verifier_draw_plan_from(
            &[0; 32],
            h,
            VERIFIER_MIN_LOCK_HEIGHT,
            VERIFY_DRAW_HEIGHT,
            VERIFY_DISPUTE_HEIGHT,
            FLOOR,
            FLOOR,
            Some(&alive),
            None,
        )
        .expect("plan derives");
    let drawn = plan.drawn.as_ref().expect("clean pool draws");
    let n_total = plan.size;
    assert_eq!(drawn.len(), n_total, "the roster is exactly N_total");
    assert!(
        drawn.contains(&fx_addr(9)),
        "the lock-weight top of the complement is the challenger seat"
    );
    // QUOTA-NEUTRAL: required is the alive seats' own quorum
    // (quorum_for(n_alive)), never quorum_for(n_total).
    let n_alive = n_total - 1;
    assert_eq!(plan.required, tnet_core::v03::quorum_for(n_alive));
    assert!(
        plan.required <= n_alive,
        "the alive seats alone seat the quota (liveness lemma, enforced)"
    );
    // and the same face with a LARGER alive table (challenger still
    // drawn, quota still alive-only).
    let mut alive2 = alive.clone();
    alive2.insert(fx_addr(9));
    let plan2 = st
        .verifier_draw_plan_from(
            &[0; 32],
            h,
            VERIFIER_MIN_LOCK_HEIGHT,
            VERIFY_DRAW_HEIGHT,
            VERIFY_DISPUTE_HEIGHT,
            FLOOR,
            FLOOR,
            Some(&alive2),
            None,
        )
        .expect("plan derives");
    assert!(plan2.drawn.is_some());
    assert_eq!(
        plan2.required,
        tnet_core::v03::quorum_for(plan2.size),
        "no challenger drawn from an empty complement: quota = quorum_for(N)"
    );
}

/// Face 4b — the armed-empty vs dormant-empty branch difference, asserted
/// explicitly: the SAME wounded pool at a height strictly below the draw
/// pin must NOT take the hotfix fallback branch (the draw machinery is
/// dormant there — the pre-pin face is the normal regime, not a fallback
/// verdict), while the pin+ height must. This is the boundary the
/// misjudged-empty-pool stall lived on: the two empty sets look alike,
/// the branches must not be.
#[test]
fn dormant_empty_pool_stays_the_pre_pin_face_armed_empty_takes_fallback() {
    let st = wounded_state();
    let below = PIN - 1;
    let above = PIN + 10;
    assert!(
        !verify_draw_active_from(VERIFY_DRAW_HEIGHT, below),
        "PIN-1 must be pre-pin (dormant draw machinery)"
    );
    assert!(
        verify_draw_active_from(VERIFY_DRAW_HEIGHT, above),
        "PIN+ must be draw-active"
    );
    // dormant: the fallback verdict stays FALSE — the valve branch is
    // unreachable below the pin by construction (age_gate false), the
    // wounded pool is simply the normal pre-pin regime.
    assert!(
        !verifier_fallback_governs_at_floor(
            VERIFIER_MIN_LOCK_HEIGHT,
            VERIFY_DISPUTE_HEIGHT,
            VERIFY_DRAW_HEIGHT,
            &st,
            FLOOR,
            below,
        ),
        "the dormant empty set must not read as a fallback verdict"
    );
    // armed: the same wounded pool takes the wholesale fallback arm.
    assert!(
        verifier_fallback_governs_at_floor(
            VERIFIER_MIN_LOCK_HEIGHT,
            VERIFY_DISPUTE_HEIGHT,
            VERIFY_DRAW_HEIGHT,
            &st,
            FLOOR,
            above,
        ),
        "the armed empty set must take the wholesale fallback arm"
    );
    // the metric counts the honest arm: our armed verdict deterministically
    // walks the valve-down branch, so the counter must ADVANCE (>= 1; the
    // counter is process-global and parallel siblings may also hit the
    // branch inside the window, so exact attribution is not assertable).
    let before = tnet_core::v03::verifier_fallback_activations();
    assert!(
        verifier_fallback_governs_at_floor(
            VERIFIER_MIN_LOCK_HEIGHT,
            VERIFY_DISPUTE_HEIGHT,
            VERIFY_DRAW_HEIGHT,
            &st,
            FLOOR,
            above,
        ),
        "armed re-verdict must keep governing"
    );
    assert!(
        tnet_core::v03::verifier_fallback_activations() > before,
        "the honest-fallback metric must advance on an armed valve-down verdict"
    );
}

/// Face 3 — a pk registered into the duty faces (drawn in the trailing
/// window, the attended/alive pools) but with NO locked stake is
/// structurally refused from the verifier pool: the eligible closure
/// walks `st.locked` and nothing else, so a zero-lock leg can never be
/// counted or drawn (the h2150 leg-6 shape — registered pk, no lock
/// seat — is rejected from the pool, never silently admitted). The
/// exclusion is the chain-side refuse-unregistered face; the loud log
/// for a preset reconciliation lives with the preset face (reported
/// separately).
/// Pool-preset ruling (dispatch 2026-12-24, owner chain): the preset
/// list has ONE source of truth — the on-chain registry, reconciled by
/// pre-window ops reads; no env preset face is built (no second-truth
/// drift). Tonight's window expectation is FOUR legs all in pool
/// (9131/9132/9123/9121 re-locked), zero rejections; this test pins the
/// semantic face with a synthetic zero-lock target so a leg that loses
/// its lock can never enter silently.
#[test]
fn zero_lock_registered_pk_is_refused_from_the_pool_not_silently_admitted() {
    let mut st = locked_state();
    let ghost = fx_addr(9);
    // the ghost leg rides every duty face the pool members ride
    let w = tnet_core::v03::STAKE_GATE_WINDOW_W;
    let h = PIN + 10;
    for i in 0..(w - 1) {
        let hh = h - (w - 1) + i;
        st.duty_log
            .entry(hh)
            .or_default()
            .drawn
            .insert(ghost);
    }
    // ...but it holds no lock (absent from st.locked — locked=0 shape).
    let age = verify_draw_active_from(VERIFY_DRAW_HEIGHT, h);
    let count = eligible_count_at_lock_from(
        VERIFY_DISPUTE_HEIGHT,
        &st,
        FLOOR,
        h,
        age,
        None,
    );
    assert_eq!(
        count,
        ACTORS,
        "the zero-lock ghost must not raise the eligible count"
    );
    let table = tnet_core::state_v03::eligible_table_at_lock_from(
        &st,
        FLOOR,
        h,
        VERIFY_DISPUTE_HEIGHT,
        age,
        None,
    );
    assert!(
        !table.contains_key(&ghost),
        "the zero-lock ghost must never enter the draw-weight table"
    );
    for tag in 0..ACTORS as u8 {
        assert!(
            table.contains_key(&fx_addr(tag)),
            "locked members stay in the table"
        );
    }
}

// ===========================================================================
// Hotfix 2 (2026-12-24) — the h=7015 stale-alive stall: the SEAT face is
// DELIVERABLE.
//
// Root cause: the draw consumed the 128-block warm set (`alive`), which
// keeps seating legs whose latest ok vote is up to 127 blocks old. At
// h=7015 the committee drew its seats onto legs gone silent mid-window
// and the required=2 drawn votes delivered zero answering keys — an
// honest stall. The fix tightens ONE layer, WHO may occupy a seat: the
// caller hands the draw plan the DELIVERABLE set (latest ok vote inside
// SEAL_VOTE_DELIVERABLE_WINDOW = 20, scanned off the same K = 128 tail
// face). Wire bytes, quorum arithmetic (quorum_for(n_alive), the
// quota-neutral challenger) and the pool-floor fallback are untouched;
// a deliverable pool below GATE1_POOL_FLOOR_MIN takes the existing
// wholesale fallback arm (honest degradation, no new dead face), and
// both sides of the draw-pin boundary stay asymmetric-safe (below the
// pin no caller wires the set at all).
// ===========================================================================

use std::collections::BTreeSet;
use tnet_core::state_v03::VerifierDraw;
use tnet_core::v03::{
    addr_bytes_of_pk, committee_size_for, in_seal_vote_deliverable_window, quorum_for,
    seal_vote_alive_set, seal_vote_deliverable_set, seal_vote_deliverable_window_lo,
    BlockV03, BodyV03, HeaderV03, SealVoteV03,
    SEAL_VOTE_DELIVERABLE_WINDOW, SEAL_VOTE_ALIVE_WINDOW,
};

/// The 7015 shape: nine armed legs, the draw regime live, seal votes only
/// from the stale tail of the window (or none at all).
const STALE_ACTORS: usize = 9;
const H7015: u64 = PIN + 15;
const DUMMY_PREV: [u8; 32] = [0x5A; 32];

/// Fixture legs are REAL keypairs: the signer identity is the pure
/// `addr_bytes_of_pk(pk)` rule (one impl with the node).
fn seat_leg_keys(tag: u32) -> (Vec<u8>, Vec<u8>) {
    let mut seed = [0xB7u8; 32];
    seed[1] = tag as u8;
    tnet_core::keys::keypair_from_seed(&seed)
}

fn seat_leg_addr(tag: u32) -> [u8; 33] {
    let (_, pk) = seat_leg_keys(tag);
    addr_bytes_of_pk(&pk)
}

/// Nine armed legs (locked at the floor, aged, empty duty log) — the
/// "armed flips to 9" face of the incident.
fn armed_nine_state() -> StateV03 {
    let mut st = StateV03::default();
    for tag in 0..STALE_ACTORS as u32 {
        st.locked.insert(seat_leg_addr(tag), VERIFIER_MIN_LOCK);
        st.locked_since.insert(seat_leg_addr(tag), 0);
    }
    st
}

/// A minimal chain block carrying exactly the given seal votes (the only
/// fields the alive/deliverable scans read: `header.height` and
/// `body.seal_votes`).
fn seat_vote_block(height: u64, votes: Vec<SealVoteV03>) -> BlockV03 {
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

fn seat_vote(tag: u32, height: u64, ok: bool) -> SealVoteV03 {
    let (_, pk) = seat_leg_keys(tag);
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

/// Stale ok votes: leg i last voted at `h - 127 + i` — inside the K = 128
/// warm window, all of them 21+ blocks old against h = H7015.
fn stale_window_blocks() -> Vec<BlockV03> {
    (0..STALE_ACTORS as u32)
        .map(|i| {
            let bh = H7015 - (SEAL_VOTE_ALIVE_WINDOW - 1) + i as u64;
            seat_vote_block(bh, vec![seat_vote(i, bh, true)])
        })
        .collect()
}

fn seat_plan(st: &StateV03, h: u64, alive: Option<&BTreeSet<[u8; 33]>>) -> VerifierDraw {
    st.verifier_draw_plan_from(
        &DUMMY_PREV,
        h,
        VERIFIER_MIN_LOCK_HEIGHT,
        VERIFY_DRAW_HEIGHT,
        VERIFY_DISPUTE_HEIGHT,
        FLOOR,
        FLOOR,
        alive,
        None,
    )
    .expect("draw plan derives")
}

/// Face 7015-A — the incident regression pin: the 128-window warm set
/// still answers "all nine legs warm" (that is the pre-fix seat face,
/// and handing it to the plan draws a nine-seat roster with quorum six
/// the silent legs cannot deliver — the stall), while the deliverable
/// seat face answers EMPTY; an empty deliverable pool takes the
/// wholesale fallback arm, never a stall draw.
#[test]
fn stale_alive_window_never_seats_a_silent_leg() {
    let st = armed_nine_state();
    let blocks = stale_window_blocks();
    let warm = seal_vote_alive_set(blocks.iter(), H7015);
    let deliverable = seal_vote_deliverable_set(blocks.iter(), H7015);
    assert_eq!(warm.len(), STALE_ACTORS, "the warm 128-window keeps all nine");
    assert!(
        deliverable.is_empty(),
        "the deliverable seat face drops every leg silent 21+ blocks"
    );
    // Pre-fix face (documented, not exercised in production anymore):
    // the warm set draws the full pool — committee 9, quorum 6, zero
    // deliverable votes: the stall.
    let pre = seat_plan(&st, H7015, Some(&warm));
    assert!(pre.drawn.is_some(), "the stale-alive face drew (the bug)");
    assert_eq!(pre.size, committee_size_for(STALE_ACTORS));
    assert_eq!(pre.required, quorum_for(pre.size));
    // Post-fix: the node hands the deliverable set — pool under the
    // floor takes the wholesale fallback (honest), not a draw.
    let post = seat_plan(&st, H7015, Some(&deliverable));
    assert!(post.fallback, "empty deliverable pool takes the fallback arm");
    assert!(post.drawn.is_none());
    assert_eq!(post.required, VERIFY_SEAL_QUORUM);
}

/// Face 7015-B — deliverable seating with a live minority: two fresh legs
/// (ok votes inside the near window) take the only alive seats, the
/// seven silent legs move to the challenger complement, the quota stays
/// quorum_for(2) = 2 (quota-neutral challenger), and the roster is the
/// two fresh seats plus exactly one challenger drawn from the stale side.
#[test]
fn fresh_legs_seat_deliverable_and_stale_legs_go_challenger() {
    let st = armed_nine_state();
    let fresh_tags = [7u32, 8u32];
    let mut blocks = stale_window_blocks();
    // fresh votes inside W = 20 (the stale vote of legs 7/8 is
    // overwritten by a LATEST vote inside the near window)
    blocks.push(seat_vote_block(H7015 - 1, vec![seat_vote(fresh_tags[0], H7015 - 1, true)]));
    blocks.push(seat_vote_block(H7015 - 2, vec![seat_vote(fresh_tags[1], H7015 - 2, true)]));
    let deliverable = seal_vote_deliverable_set(blocks.iter(), H7015);
    let fresh_set: BTreeSet<[u8; 33]> = fresh_tags.iter().map(|t| seat_leg_addr(*t)).collect();
    assert_eq!(deliverable, fresh_set, "deliverable = the two fresh legs only");
    let plan = seat_plan(&st, H7015, Some(&deliverable));
    assert!(!plan.fallback, "a deliverable pool at the floor draws");
    assert_eq!(plan.size, 3, "2 alive seats + 1 challenger seat");
    assert_eq!(
        plan.required, quorum_for(2),
        "quota-neutral: the challenger never raises the quota above the alive seats' own quorum"
    );
    let roster = plan.drawn.expect("drawn roster");
    assert_eq!(roster.len(), 3);
    for a in &fresh_set {
        assert!(roster.contains(a), "every deliverable leg takes an alive seat");
    }
    let challengers: Vec<_> = roster.difference(&fresh_set).collect();
    assert_eq!(challengers.len(), 1, "exactly one challenger seat");
    assert!(
        !deliverable.contains(challengers[0]),
        "the challenger seat comes from the non-deliverable complement"
    );
}

/// Face 7015-C — the deliverable pool floor: exactly one deliverable leg
/// (< GATE1_POOL_FLOOR_MIN) takes the wholesale fallback arm — the same
/// honest degradation the empty pool takes, never a draw the seats
/// cannot deliver.
#[test]
fn deliverable_pool_of_one_takes_the_wholesale_fallback() {
    let st = armed_nine_state();
    let mut blocks = stale_window_blocks();
    blocks.push(seat_vote_block(H7015 - 1, vec![seat_vote(3, H7015 - 1, true)]));
    let deliverable = seal_vote_deliverable_set(blocks.iter(), H7015);
    assert_eq!(deliverable.len(), 1);
    assert!(!gate1_pool_floor_ok(deliverable.len()));
    let plan = seat_plan(&st, H7015, Some(&deliverable));
    assert!(plan.fallback, "pool below the floor takes the fallback arm");
    assert!(plan.drawn.is_none());
    assert_eq!(plan.required, VERIFY_SEAL_QUORUM);
}

/// Face 7015-D — the near-window predicate edges and the draw-pin
/// boundary asymmetry: `[h-W, h)` half-open on both ends; and the same
/// wired set that takes the wholesale fallback above the pin is INERT
/// below it (byte-identical pre-pin face) — no dead face on either side.
#[test]
fn deliverable_window_edges_and_pin_boundary_asymmetry() {
    let h = 8000u64;
    assert!(in_seal_vote_deliverable_window(h, h - 1));
    assert!(in_seal_vote_deliverable_window(h, h - SEAL_VOTE_DELIVERABLE_WINDOW));
    assert!(
        !in_seal_vote_deliverable_window(h, h - SEAL_VOTE_DELIVERABLE_WINDOW - 1),
        "21 blocks old is outside the near window"
    );
    assert!(!in_seal_vote_deliverable_window(h, h), "strict upper edge");
    assert!(!in_seal_vote_deliverable_window(h, h + 1));
    assert_eq!(
        seal_vote_deliverable_window_lo(h),
        h - SEAL_VOTE_DELIVERABLE_WINDOW
    );
    // Boundary asymmetry: below the draw pin the wired set is ignored —
    // the pre-pin wholesale face with the legacy quorum; above the pin
    // the same empty deliverable pool takes the wholesale fallback arm.
    // Neither side produces a draw the seats cannot deliver.
    let st = armed_nine_state();
    let empty = BTreeSet::new();
    let below = seat_plan(&st, PIN.saturating_sub(500), Some(&empty));
    assert!(!below.fallback, "pre-pin is not a fallback block");
    assert!(below.drawn.is_none());
    assert_eq!(below.required, VERIFY_SEAL_QUORUM);
    let above = seat_plan(&st, H7015, Some(&empty));
    assert!(above.fallback, "above the pin: the honest wholesale arm");
    assert!(above.drawn.is_none());
    assert_eq!(above.required, VERIFY_SEAL_QUORUM);
}
